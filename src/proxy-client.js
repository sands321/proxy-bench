/**
 * Zero-dependency HTTP proxy, HTTPS CONNECT TLS tunnel, direct baseline client,
 * and anti-bot WAF response signature detector for proxy-bench.
 */

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import zlib from 'node:zlib';

import { getProxyAuthHeader, redactProxySecrets } from './parser.js';
import { validateTargetUrl, resolveAndValidateHost } from './ssrf.js';

const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_BYTES = 262_144; // 256 KB cap per probe response
const DEFAULT_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export function detectTargetShields(status, headers = {}, bodyText = '') {
  const h = Object.create(null);
  for (const [k, v] of Object.entries(headers || {})) {
    const lk = String(k).toLowerCase();
    if (lk === '__proto__' || lk === 'constructor' || lk === 'prototype') continue;
    h[lk] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
  }

  const server = (h['server'] || '').toLowerCase();
  const body = String(bodyText || '').slice(0, 65_536);
  const bodyLower = body.toLowerCase();
  const shields = [];
  const signals = [];

  const hasCfRay = Boolean(h['cf-ray']);
  const cfMitigated = (h['cf-mitigated'] || '').toLowerCase();
  const hasCfChallengeBody =
    /just a moment|cf-browser-verification|challenges\.cloudflare\.com\/turnstile|__cf_chl_/i.test(body);

  if (cfMitigated === 'challenge' || hasCfChallengeBody) {
    shields.push('Cloudflare Challenge / Turnstile');
    signals.push(cfMitigated ? `header:cf-mitigated=${cfMitigated}` : 'body:cf_challenge');
  } else if ((hasCfRay || server.includes('cloudflare')) && (status === 403 || status === 429 || status === 503)) {
    shields.push('Cloudflare WAF');
    signals.push(`header:cf-ray+http_${status}`);
  }

  if (h['x-datadome'] || h['x-dd-b'] || /geo\.captcha-delivery\.com|datadome/i.test(bodyLower)) {
    shields.push('DataDome');
    signals.push(h['x-datadome'] ? 'header:x-datadome' : 'body:datadome');
  }

  if (
    (h['x-akamai-transformed'] || server.includes('akamai') || /ak_bmsc/i.test(h['set-cookie'] || '')) &&
    (status === 403 || status === 429 || /access denied/i.test(bodyLower))
  ) {
    shields.push('Akamai Bot Manager');
    signals.push('signature:akamai');
  }

  if (h['x-px-cd'] || /_pxhd|_px3|perimeterx|human\s*challenge/i.test(bodyLower + ' ' + (h['set-cookie'] || ''))) {
    shields.push('PerimeterX / HUMAN');
    signals.push('signature:perimeterx');
  }

  if (h['x-amzn-waf-action'] || /awswaf|captcha\.awswaf/i.test(bodyLower)) {
    shields.push('AWS WAF');
    signals.push('signature:aws_waf');
  }

  const blocked =
    shields.length > 0 || status === 403 || status === 407 || status === 429 || status === 503;

  if (status === 429 && !signals.includes('http_429')) signals.push('http_429');
  if (status === 403 && signals.length === 0) signals.push('http_403');
  if (status === 407) signals.push('http_407_proxy_auth');

  return {
    blocked,
    shields: Array.from(new Set(shields)),
    signals: Array.from(new Set(signals)),
    cfRay: h['cf-ray'] || null,
    cfMitigated: h['cf-mitigated'] || null,
    server: h['server'] || null,
  };
}

function decompressBody(buf, contentEncoding) {
  const enc = String(contentEncoding || '').toLowerCase().trim();
  try {
    if (enc === 'gzip') return zlib.gunzipSync(buf);
    if (enc === 'deflate') return zlib.inflateSync(buf);
    if (enc === 'br') return zlib.brotliDecompressSync(buf);
  } catch {
    return buf;
  }
  return buf;
}

function decodeChunked(rawBuf) {
  const chunks = [];
  let offset = 0;
  let sawTerminator = false;
  while (offset < rawBuf.length) {
    const crlf = rawBuf.indexOf('\r\n', offset);
    if (crlf === -1) break;
    const sizeHex = rawBuf.subarray(offset, crlf).toString('ascii').split(';')[0].trim();
    const size = parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size < 0) break;
    if (size === 0) {
      sawTerminator = true;
      break;
    }
    const start = crlf + 2;
    const end = Math.min(rawBuf.length, start + size);
    chunks.push(rawBuf.subarray(start, end));
    offset = end + 2;
  }
  return chunks.length || sawTerminator ? Buffer.concat(chunks) : rawBuf;
}

function parseRawHttpResponse(rawBuf) {
  const sep = rawBuf.indexOf('\r\n\r\n');
  if (sep === -1) {
    const err = new Error('Malformed HTTP response over proxy tunnel');
    err.code = 'BAD_TUNNEL_RESPONSE';
    throw err;
  }
  const headText = rawBuf.subarray(0, sep).toString('latin1');
  const lines = headText.split('\r\n');
  const statusMatch = (lines[0] || '').match(/^HTTP\/\d\.\d\s+(\d{3})/i);
  if (!statusMatch) {
    const err = new Error('Invalid HTTP status line from proxied target');
    err.code = 'BAD_TUNNEL_RESPONSE';
    throw err;
  }
  const status = Number(statusMatch[1]);
  const headers = Object.create(null);
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(':');
    if (idx <= 0) continue;
    const k = lines[i].slice(0, idx).trim().toLowerCase();
    const v = lines[i].slice(idx + 1).trim();
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    headers[k] = headers[k] ? `${headers[k]}, ${v}` : v;
  }
  let bodyBuf = rawBuf.subarray(sep + 4);
  if (String(headers['transfer-encoding'] || '').toLowerCase().includes('chunked')) {
    bodyBuf = decodeChunked(bodyBuf);
  }
  bodyBuf = decompressBody(bodyBuf, headers['content-encoding']);
  return { status, headers, body: bodyBuf.toString('utf8'), bytes: bodyBuf.length };
}

/**
 * Direct baseline GET (SSRF-hardened DNS pinning).
 */
export async function fetchDirect(rawUrl, options = {}) {
  const {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBytes = DEFAULT_MAX_BYTES,
    allowPrivate = false,
    lookup,
    tlsRejectUnauthorized = true,
  } = options;

  const target = validateTargetUrl(rawUrl, { allowPrivate });
  const resolved = await resolveAndValidateHost(target.hostname, { lookup, allowPrivate });
  const isHttps = target.url.protocol === 'https:';
  const mod = isHttps ? https : http;
  const startedAt = Date.now();

  return new Promise((resolve, reject) => {
    let settled = false;
    let ttfbMs = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (err) reject(err);
      else resolve(val);
    };

    const req = mod.request(
      {
        agent: false,
        protocol: target.url.protocol,
        hostname: target.hostname,
        port: target.port,
        path: `${target.url.pathname}${target.url.search}`,
        method: 'GET',
        headers: {
          Host: target.url.host,
          'User-Agent': DEFAULT_UA,
          Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
          'Accept-Encoding': 'gzip, deflate, br',
          Connection: 'close',
        },
        lookup: (_h, opts, cb) => {
          if (typeof opts === 'function') return opts(null, resolved.ip, resolved.family);
          if (opts && opts.all) return cb(null, [{ address: resolved.ip, family: resolved.family }]);
          return cb(null, resolved.ip, resolved.family);
        },
        servername: isHttps && !net.isIP(target.hostname) ? target.hostname : undefined,
        rejectUnauthorized: isHttps ? tlsRejectUnauthorized : undefined,
        timeout: timeoutMs,
      },
      (res) => {
        ttfbMs = Date.now() - startedAt;
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          const rem = maxBytes - total;
          if (rem <= 0) {
            res.destroy();
            return;
          }
          chunks.push(chunk.length > rem ? chunk.subarray(0, rem) : chunk);
          total += Math.min(chunk.length, rem);
          if (total >= maxBytes) res.destroy();
        });
        const finishRes = () => {
          const rawBuf = Buffer.concat(chunks);
          const bodyBuf = decompressBody(rawBuf, res.headers['content-encoding']);
          const totalMs = Date.now() - startedAt;
          const headers = Object.assign(Object.create(null), res.headers);
          const body = bodyBuf.toString('utf8');
          done(null, {
            ok: res.statusCode >= 200 && res.statusCode < 400,
            status: res.statusCode || 0,
            headers,
            body,
            bytes: bodyBuf.length,
            ttfbMs,
            totalMs,
            shieldInfo: detectTargetShields(res.statusCode || 0, headers, body),
          });
        };
        res.on('end', finishRes);
        res.on('close', () => {
          if (!settled && chunks.length > 0) finishRes();
        });
        res.on('error', (err) => done(err));
      }
    );

    const hardTimer = setTimeout(() => {
      req.destroy();
      const err = new Error(`Direct request timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      done(err);
    }, timeoutMs + 500);

    req.on('timeout', () => {
      req.destroy();
      const err = new Error(`Direct request timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      done(err);
    });
    req.on('error', (err) => done(err));
    req.end();
  });
}

/**
 * Fetch a target HTTP or HTTPS URL through an HTTP/HTTPS proxy (using real HTTP CONNECT for HTTPS).
 */
export async function fetchViaProxy(proxyObj, rawUrl, options = {}) {
  const {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBytes = DEFAULT_MAX_BYTES,
    allowPrivate = false,
    lookup,
    secrets = [],
    tlsRejectUnauthorized = true,
  } = options;

  const target = validateTargetUrl(rawUrl, { allowPrivate });
  const proxyResolved = await resolveAndValidateHost(proxyObj.host, { lookup, allowPrivate });
  const authHeader = getProxyAuthHeader(proxyObj);
  const startedAt = Date.now();

  try {
    if (target.url.protocol === 'http:') {
      return await httpForwardViaProxy(proxyObj, proxyResolved, target, authHeader, {
        timeoutMs,
        maxBytes,
        startedAt,
        tlsRejectUnauthorized,
      });
    }
    return await httpsConnectViaProxy(proxyObj, proxyResolved, target, authHeader, {
      timeoutMs,
      maxBytes,
      startedAt,
      tlsRejectUnauthorized,
    });
  } catch (err) {
    const cleanErr = new Error(redactProxySecrets(err?.message || 'Proxy request failed', secrets));
    cleanErr.code = err?.code || 'PROXY_ERROR';
    cleanErr.status = err?.status || 0;
    throw cleanErr;
  }
}

function httpForwardViaProxy(proxyObj, proxyResolved, target, authHeader, opts) {
  const mod = proxyObj.protocol === 'https' ? https : http;
  const { timeoutMs, maxBytes, startedAt, tlsRejectUnauthorized } = opts;

  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (err) reject(err);
      else resolve(val);
    };

    const headers = {
      Host: target.url.host,
      'User-Agent': DEFAULT_UA,
      Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
      'Accept-Encoding': 'gzip, deflate, br',
      Connection: 'close',
    };
    if (authHeader) headers['Proxy-Authorization'] = authHeader;

    const req = mod.request(
      {
        agent: false,
        host: proxyResolved.ip,
        port: proxyObj.port,
        method: 'GET',
        path: target.url.toString(),
        headers,
        servername: proxyObj.protocol === 'https' && !net.isIP(proxyObj.host) ? proxyObj.host : undefined,
        rejectUnauthorized: proxyObj.protocol === 'https' ? tlsRejectUnauthorized : undefined,
        timeout: timeoutMs,
      },
      (res) => {
        const ttfbMs = Date.now() - startedAt;
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          const rem = maxBytes - total;
          if (rem <= 0) {
            res.destroy();
            return;
          }
          chunks.push(chunk.length > rem ? chunk.subarray(0, rem) : chunk);
          total += Math.min(chunk.length, rem);
          if (total >= maxBytes) res.destroy();
        });
        const finishRes = () => {
          const rawBuf = Buffer.concat(chunks);
          const bodyBuf = decompressBody(rawBuf, res.headers['content-encoding']);
          const totalMs = Date.now() - startedAt;
          const resHeaders = Object.assign(Object.create(null), res.headers);
          const body = bodyBuf.toString('utf8');
          done(null, {
            ok: res.statusCode >= 200 && res.statusCode < 400,
            status: res.statusCode || 0,
            headers: resHeaders,
            body,
            bytes: bodyBuf.length,
            connectMs: ttfbMs,
            ttfbMs,
            totalMs,
            shieldInfo: detectTargetShields(res.statusCode || 0, resHeaders, body),
          });
        };
        res.on('end', finishRes);
        res.on('close', () => {
          if (!settled && chunks.length > 0) finishRes();
        });
        res.on('error', (err) => done(err));
      }
    );

    const hardTimer = setTimeout(() => {
      req.destroy();
      const err = new Error(`Proxy timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      done(err);
    }, timeoutMs + 500);

    req.on('timeout', () => {
      req.destroy();
      const err = new Error(`Proxy timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      done(err);
    });
    req.on('error', (err) => done(err));
    req.end();
  });
}

function httpsConnectViaProxy(proxyObj, proxyResolved, target, authHeader, opts) {
  const mod = proxyObj.protocol === 'https' ? https : http;
  const { timeoutMs, maxBytes, startedAt, tlsRejectUnauthorized } = opts;

  return new Promise((resolve, reject) => {
    let settled = false;
    let activeSocket = null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (activeSocket && !activeSocket.destroyed) activeSocket.destroy();
      if (err) reject(err);
      else resolve(val);
    };

    const connectHost = target.hostname.includes(':') ? `[${target.hostname}]` : target.hostname;
    const authority = `${connectHost}:${target.port}`;
    const connectHeaders = { Host: authority };
    if (authHeader) connectHeaders['Proxy-Authorization'] = authHeader;

    const req = mod.request({
      agent: false,
      host: proxyResolved.ip,
      port: proxyObj.port,
      method: 'CONNECT',
      path: authority,
      headers: connectHeaders,
      servername: proxyObj.protocol === 'https' && !net.isIP(proxyObj.host) ? proxyObj.host : undefined,
      rejectUnauthorized: proxyObj.protocol === 'https' ? tlsRejectUnauthorized : undefined,
      timeout: timeoutMs,
    });

    const hardTimer = setTimeout(() => {
      req.destroy();
      const err = new Error(`Proxy CONNECT timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      done(err);
    }, timeoutMs + 500);

    req.on('connect', (res, socket, head) => {
      activeSocket = socket;
      const connectMs = Date.now() - startedAt;

      if (res.statusCode !== 200) {
        const err = new Error(
          res.statusCode === 407
            ? 'Proxy authentication failed (HTTP 407)'
            : `Proxy CONNECT rejected with HTTP ${res.statusCode}`
        );
        err.code = res.statusCode === 407 ? 'PROXY_AUTH_FAILED' : 'PROXY_CONNECT_FAILED';
        err.status = res.statusCode || 0;
        done(err);
        return;
      }

      // Push any pre-TLS bytes buffered with CONNECT response back onto raw socket BEFORE TLS handshake
      if (head && head.length > 0) {
        socket.unshift(head);
      }

      const tlsSocket = tls.connect({
        socket,
        servername: !net.isIP(target.hostname) ? target.hostname : undefined,
        rejectUnauthorized: tlsRejectUnauthorized,
      });
      activeSocket = tlsSocket;

      const chunks = [];
      let totalBytes = 0;
      let ttfbMs = null;

      tlsSocket.setTimeout(timeoutMs);
      tlsSocket.on('timeout', () => {
        const err = new Error(`TLS request through proxy timed out after ${timeoutMs}ms`);
        err.code = 'ETIMEDOUT';
        done(err);
      });

      tlsSocket.on('secureConnect', () => {
        const reqPath = `${target.url.pathname}${target.url.search}` || '/';
        const httpReq =
          `GET ${reqPath} HTTP/1.1\r\n` +
          `Host: ${target.url.host}\r\n` +
          `User-Agent: ${DEFAULT_UA}\r\n` +
          `Accept: text/html,application/json;q=0.9,*/*;q=0.8\r\n` +
          `Accept-Encoding: gzip, deflate, br\r\n` +
          `Connection: close\r\n\r\n`;
        tlsSocket.write(httpReq);
      });

      tlsSocket.on('data', (chunk) => {
        if (ttfbMs === null) ttfbMs = Date.now() - startedAt;
        const rem = maxBytes + 16_384 - totalBytes;
        if (rem <= 0) {
          tlsSocket.end();
          return;
        }
        chunks.push(chunk.length > rem ? chunk.subarray(0, rem) : chunk);
        totalBytes += Math.min(chunk.length, rem);
      });

      const finishTunnel = () => {
        if (settled) return;
        try {
          const rawBuf = Buffer.concat(chunks);
          const parsed = parseRawHttpResponse(rawBuf);
          const totalMs = Date.now() - startedAt;
          done(null, {
            ok: parsed.status >= 200 && parsed.status < 400,
            status: parsed.status,
            headers: parsed.headers,
            body: parsed.body,
            bytes: parsed.bytes,
            connectMs,
            ttfbMs: ttfbMs ?? totalMs,
            totalMs,
            shieldInfo: detectTargetShields(parsed.status, parsed.headers, parsed.body),
          });
        } catch (parseErr) {
          done(parseErr);
        }
      };

      tlsSocket.on('end', finishTunnel);
      tlsSocket.on('close', () => {
        if (!settled && chunks.length > 0) finishTunnel();
        else if (!settled) {
          const err = new Error('Proxy tunnel closed before returning HTTP response');
          err.code = 'ECONNRESET';
          done(err);
        }
      });
      tlsSocket.on('error', (err) => done(err));
    });

    req.on('timeout', () => {
      req.destroy();
      const err = new Error(`Proxy CONNECT timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      done(err);
    });
    req.on('error', (err) => done(err));
    req.end();
  });
}
