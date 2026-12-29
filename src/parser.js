/**
 * Proxy list parser & strict credential redaction engine for proxy-bench.
 *
 * Supported real-world proxy formats:
 *   1. http://user:pass@host:port  |  https://user:pass@host:port
 *   2. http://host:port            |  https://host:port
 *   3. user:pass@host:port
 *   4. host:port                   |  host:port:user:pass  (Webshare / Bright Data / Oxylabs export)
 *
 * Security invariant:
 *   - Raw username, password, and Basic Authorization header are stored strictly behind a private Symbol
 *     so accidental JSON.stringify(proxy) or console printing NEVER leaks credentials.
 *   - redactProxySecrets() scrubs raw credentials, URL-encoded forms, Base64 Basic tokens, and
 *     embedded URL user:pass@ substrings from any error or diagnostic text.
 */

import crypto from 'node:crypto';
import { validateProxyHost } from './ssrf.js';

const CRED_SYM = Symbol('proxy_credentials');
const UNSUPPORTED_SCHEMES = /^(socks4a?|socks5h?|ftp|file|javascript|data|gopher|ssh):\/\//i;

export function getProxyCredentials(proxyObj) {
  return proxyObj && typeof proxyObj === 'object' ? proxyObj[CRED_SYM] || null : null;
}

export function getProxyAuthHeader(proxyObj) {
  const creds = getProxyCredentials(proxyObj);
  if (!creds || (!creds.username && !creds.password)) return null;
  const token = Buffer.from(`${creds.username}:${creds.password}`, 'utf8').toString('base64');
  return `Basic ${token}`;
}

export function collectProxySecrets(proxies) {
  const secrets = new Set();
  for (const p of proxies || []) {
    const creds = getProxyCredentials(p);
    if (!creds) continue;
    if (creds.username && creds.username.length >= 2) {
      secrets.add(creds.username);
      secrets.add(encodeURIComponent(creds.username));
    }
    if (creds.password && creds.password.length >= 2) {
      secrets.add(creds.password);
      secrets.add(encodeURIComponent(creds.password));
    }
    const hdr = getProxyAuthHeader(p);
    if (hdr) {
      secrets.add(hdr);
      secrets.add(hdr.replace(/^Basic\s+/i, ''));
    }
  }
  return Array.from(secrets).sort((a, b) => b.length - a.length);
}

export function redactProxySecrets(text, secrets = []) {
  let s = String(text ?? '');
  if (!s) return s;

  // 1. Scrub any explicit known secret substrings (longest first)
  for (const sec of secrets) {
    if (!sec || sec.length < 2) continue;
    s = s.split(sec).join('[REDACTED]');
  }

  // 2. Scrub generic URL credentials for ANY scheme (http/https/socks5/ftp/etc.), including unencoded @ or / in passwords
  s = s.replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^\s]+)@(\[[^\]]+\](?::\d+)?|[a-z0-9.-]+(?::\d+)?)/gi, '$1***:***@' + '$3');

  // 3. Scrub bare user:pass@host:port (including IPv6 bracket hosts, / in pass, arbitrary port length)
  s = s.replace(/(^|[\s"'(])([^\s"']+)@(\[[^\]]+\]:\d+|[a-z0-9.-]+:\d+)\b/gi, '$1***:***@' + '$3');

  // 4. Scrub bare host:port:user:pass (Webshare / Bright Data export format; covers single-label hosts, >5-digit ports, / in user)
  s = s.replace(
    /(^|[\s"'(])(\[[^\]]+\]|[a-z0-9][a-z0-9._-]*):(\d+):([^\s"':]+):([^\s"']+)/gi,
    (match, pre, host, port, user) => {
      if (!host.startsWith('[') && /^[0-9a-f]{1,4}$/i.test(host) && /^[0-9a-f]{1,4}$/i.test(port) && /^[0-9a-f]{1,4}$/i.test(user)) {
        return match;
      }
      return `${pre}${host}:${port}:***:REDACTED`;
    }
  );

  // 5. Scrub Proxy-Authorization / Authorization Basic or Bearer tokens
  s = s.replace(/\b((?:Proxy-)?Authorization\s*:\s*)(?:Basic|Bearer)\s+[A-Za-z0-9+/=._-]+/gi, '$1[REDACTED]');
  s = s.replace(/\b(Basic\s+)[A-Za-z0-9+/]{8,}={0,2}\b/g, '$1[REDACTED]');

  return s;
}

function summarizeInvalidProxy(raw) {
  const s = String(raw || '').trim();
  if (!s) return '[empty]';

  // Defense-in-depth: NEVER echo raw credential segments from rejected lines (including spaces, /, long Base64)
  const lastAt = s.lastIndexOf('@');
  if (lastAt !== -1) {
    const schemeMatch = s.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    const schemePrefix = schemeMatch ? `${schemeMatch[1].toLowerCase()}://` : '';
    const hostTail = s.slice(lastAt + 1).replace(/[\s/].*$/, '').slice(0, 48);
    if (hostTail && /^(\[[^\]]+\]|[a-z0-9._-]+)(?::\d+)?$/i.test(hostTail)) {
      return `${schemePrefix}***@${hostTail}`;
    }
    return '[redacted-proxy-entry]';
  }

  const ipv6HostPort = s.match(/^(\[[^\]]+\]):(\d+):/);
  if (ipv6HostPort) {
    return `${ipv6HostPort[1]}:${ipv6HostPort[2]}:***:REDACTED`;
  }

  const colonCount = (s.match(/:/g) || []).length;
  if (colonCount >= 3) {
    const parts = s.split(':');
    const host = parts[0].trim();
    const port = parts[1].trim();
    if (/^[a-z0-9._-]+$/i.test(host) && /^\d+$/.test(port)) {
      return `${host.slice(0, 40)}:${port.slice(0, 10)}:***:REDACTED`;
    }
    return '[redacted-proxy-entry]';
  }

  return redactProxySecrets(s).slice(0, 64);
}

function safeDecodeComponent(str) {
  if (!str) return '';
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

export function parseProxyLine(rawLine, { allowPrivate = false } = {}) {
  const line = String(rawLine || '').trim();
  if (!line || line.startsWith('#') || line.startsWith('//')) {
    return null;
  }

  if (UNSUPPORTED_SCHEMES.test(line)) {
    const scheme = line.split('://')[0].toLowerCase();
    const err = new Error(
      scheme.startsWith('socks')
        ? `Unsupported proxy scheme "${scheme}://" (proxy-bench currently supports HTTP/HTTPS proxies only)`
        : `Blocked proxy scheme "${scheme}://"`
    );
    err.code = 'UNSUPPORTED_SCHEME';
    throw err;
  }

  let protocol = 'http';
  let host = '';
  let port = 0;
  let username = '';
  let password = '';

  const hasHttpScheme = /^https?:\/\//i.test(line);

  if (hasHttpScheme || line.includes('@')) {
    const schemeMatch = line.match(/^(https?):\/\//i);
    protocol = schemeMatch && schemeMatch[1].toLowerCase() === 'https' ? 'https' : 'http';
    const rest = schemeMatch ? line.slice(schemeMatch[0].length) : line;

    const slashIdx = rest.indexOf('/');
    const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const tail = slashIdx === -1 ? '' : rest.slice(slashIdx);
    if (!authority || (tail && tail !== '/')) {
      const err = new Error('Malformed proxy entry (expected http(s)://[user:pass@]host:port or host:port[:user:pass])');
      err.code = 'INVALID_PROXY';
      throw err;
    }

    const lastAt = authority.lastIndexOf('@');
    let hostPortPart = authority;
    if (lastAt !== -1) {
      const authPart = authority.slice(0, lastAt);
      hostPortPart = authority.slice(lastAt + 1);
      const colonIdx = authPart.indexOf(':');
      if (colonIdx === -1) {
        username = safeDecodeComponent(authPart);
        password = '';
      } else {
        username = safeDecodeComponent(authPart.slice(0, colonIdx));
        password = safeDecodeComponent(authPart.slice(colonIdx + 1));
      }
    }

    let parsed;
    try {
      parsed = new URL(`${protocol}://${hostPortPart}`);
    } catch {
      const err = new Error('Malformed proxy entry (expected http(s)://[user:pass@]host:port or host:port[:user:pass])');
      err.code = 'INVALID_PROXY';
      throw err;
    }
    if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
      const err = new Error('Malformed proxy entry (unexpected path or query in proxy address)');
      err.code = 'INVALID_PROXY';
      throw err;
    }
    host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    port = parsed.port ? Number(parsed.port) : protocol === 'https' ? 443 : 80;
  } else {
    // Handle IPv6 [::1]:8080 or host:port or host:port:user:pass
    const ipv6Match = line.match(/^\[([^\]]+)\]:(\d+)(?::([^:]+):(.+))?$/);
    if (ipv6Match) {
      host = ipv6Match[1].toLowerCase();
      port = Number(ipv6Match[2]);
      username = ipv6Match[3] || '';
      password = ipv6Match[4] || '';
    } else {
      const parts = line.split(':');
      if (parts.length === 2) {
        host = parts[0].trim().toLowerCase();
        port = Number(parts[1].trim());
      } else if (parts.length >= 4) {
        // host:port:user:pass (password itself may contain colons)
        host = parts[0].trim().toLowerCase();
        port = Number(parts[1].trim());
        username = parts[2];
        password = parts.slice(3).join(':');
      } else {
        const err = new Error('Malformed proxy line (expected host:port, user:pass@host:port, or host:port:user:pass)');
        err.code = 'INVALID_PROXY';
        throw err;
      }
    }
  }

  const validated = validateProxyHost(host, port, { allowPrivate });
  const hasAuth = Boolean(username || password);
  const hostDisplay = validated.host.includes(':') ? `[${validated.host}]` : validated.host;
  const label = `${protocol}://${hasAuth ? '***@' : ''}${hostDisplay}:${validated.port}`;

  // Deterministic deduplication key (hashes creds so raw creds never appear even in keys)
  const credFingerprint = hasAuth
    ? crypto.createHash('sha256').update(`${username}\0${password}`).digest('hex').slice(0, 12)
    : 'noauth';
  const dedupeKey = `${protocol}://${validated.host}:${validated.port}#${credFingerprint}`;
  const id = `px_${crypto.createHash('sha256').update(dedupeKey).digest('hex').slice(0, 8)}`;

  const obj = {
    id,
    protocol,
    host: validated.host,
    port: validated.port,
    hasAuth,
    label,
  };

  Object.defineProperty(obj, CRED_SYM, {
    value: hasAuth ? Object.freeze({ username, password }) : null,
    enumerable: false,
    writable: false,
    configurable: false,
  });

  Object.defineProperty(obj, 'dedupeKey', {
    value: dedupeKey,
    enumerable: false,
    writable: false,
    configurable: false,
  });

  return obj;
}

export function parseProxyList(input, { allowPrivate = false, maxProxies = 500 } = {}) {
  const rawLines = Array.isArray(input)
    ? input.flatMap((x) => String(x || '').split(/\r?\n/))
    : String(input || '').split(/\r?\n/);

  const proxies = [];
  const invalid = [];
  const seen = new Set();
  let duplicatesSkipped = 0;
  let truncatedCount = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('//')) continue;

    try {
      const parsed = parseProxyLine(raw, { allowPrivate });
      if (!parsed) continue;
      if (seen.has(parsed.dedupeKey)) {
        duplicatesSkipped += 1;
        continue;
      }
      if (proxies.length >= maxProxies) {
        truncatedCount += 1;
        continue;
      }
      seen.add(parsed.dedupeKey);
      proxies.push(parsed);
    } catch (err) {
      invalid.push({
        line: i + 1,
        sample: summarizeInvalidProxy(raw),
        code: err?.code || 'INVALID_PROXY',
        error: redactProxySecrets(err?.message || 'Invalid proxy entry'),
      });
    }
  }

  return {
    proxies,
    invalid,
    duplicatesSkipped,
    truncatedCount,
  };
}
