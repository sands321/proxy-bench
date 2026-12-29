import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs/promises';
import os from 'node:os';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  parseProxyLine,
  parseProxyList,
  getProxyCredentials,
  getProxyAuthHeader,
  redactProxySecrets,
} from '../../src/parser.js';
import { fetchViaProxy } from '../../src/proxy-client.js';
import { isBlockedIp, validateTargetUrl, validateProxyHost } from '../../src/ssrf.js';
import { classifyAsnAndOrg, lookupIpRdap } from '../../src/asn-db.js';
import { compareProxyProviders, PROXY_PROVIDERS } from '../../src/providers.js';
import {
  auditProxies,
  computePercentiles,
  detectProxyLeak,
  diagnoseBlockCause,
} from '../../src/auditor.js';
import { formatAuditMarkdown, formatAuditText } from '../../src/format.js';
import { handleMcpMessage, MCP_TOOLS } from '../../src/mcp.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../../bin/proxy-bench.js');

test('Parser supports all 4 proxy formats, special-char passwords, deduplicates, blocks unsupported schemes & hides credentials behind Symbol', () => {
  const sample = [
    '# Comment line',
    'http://alice:S3cr3tP@ss!@gate1.example.net:8000',
    'https://bob:Pass:With:Colon#?%ZZ@gate2.example.net:8443',
    'gate3.example.net:3128:charlie:MySecret99',
    '93.184.216.34:8080',
    '93.184.216.34:8080',
    'socks5://socks_usr:SocksSecret88@socks.example.net:1080',
    '127.0.0.1:8080:priv_usr:PrivSecret77',
    'http://169.254.169.254:80',
    'not-a-proxy',
  ].join('\n');

  const res = parseProxyList(sample);
  assert.equal(res.proxies.length, 4);
  assert.equal(res.duplicatesSkipped, 1);
  assert.equal(res.invalid.length, 4);

  // Verify JSON.stringify NEVER leaks raw credentials (including rejected/unsupported lines!)
  const serialized = JSON.stringify(res);
  for (const secret of [
    'alice',
    'S3cr3tP@ss!',
    'bob',
    'Pass:With:Colon#?%ZZ',
    'charlie',
    'MySecret99',
    'socks_usr',
    'SocksSecret88',
    'priv_usr',
    'PrivSecret77',
  ]) {
    assert.equal(serialized.includes(secret), false, `Credential leaked in serialized parser output: ${secret}`);
  }

  // Verify special characters (@, :, #, ?, literal %) survive intact behind Symbol
  assert.deepEqual(getProxyCredentials(res.proxies[0]), { username: 'alice', password: 'S3cr3tP@ss!' });
  assert.deepEqual(getProxyCredentials(res.proxies[1]), { username: 'bob', password: 'Pass:With:Colon#?%ZZ' });
  // Percent-encoded valid hex (%40) still decodes cleanly
  const pEnc = parseProxyLine('http://u:p%40ss@gate5.example.net:8080');
  assert.deepEqual(getProxyCredentials(pEnc), { username: 'u', password: 'p@ss' });

  // Verify Symbol auth header still works internally for real requests
  const hdr = getProxyAuthHeader(res.proxies[2]);
  assert.equal(hdr, `Basic ${Buffer.from('charlie:MySecret99').toString('base64')}`);
  assert.equal(res.proxies[2].label, 'http://***@gate3.example.net:3128');

  // Verify colon inside password in host:port:user:pass format
  const pColon = parseProxyLine('gate4.example.net:8080:usr:p:a:s:s');
  assert.equal(getProxyAuthHeader(pColon), `Basic ${Buffer.from('usr:p:a:s:s').toString('base64')}`);
});

test('redactProxySecrets scrubs raw secrets, URL-encoded forms, URL user:pass@, and Basic auth headers', () => {
  const raw = 'Error connecting to http://userA:Top$ecret123@proxy.example:8080 Proxy-Authorization: Basic dXNlckE6VG9wJGVjcmV0MTIz';
  const cleaned = redactProxySecrets(raw, ['userA', 'Top$ecret123', encodeURIComponent('Top$ecret123')]);
  assert.equal(cleaned.includes('userA'), false);
  assert.equal(cleaned.includes('Top$ecret123'), false);
  assert.equal(cleaned.includes('dXNlckE6VG9wJGVjcmV0MTIz'), false);
});

test('SSRF defense blocks private, loopback, octal/hex/int, IPv6 local, metadata, and non-http schemes', () => {
  for (const ip of [
    '127.0.0.1',
    '0.0.0.0',
    '10.0.0.1',
    '172.16.5.1',
    '192.168.1.1',
    '100.64.0.1',
    '169.254.169.254',
    '198.18.0.5',
    '0x7f000001',
    '2130706433',
    '0177.0.0.1',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    'fe80::1',
    'fc00::1',
  ]) {
    assert.equal(isBlockedIp(ip), true, `Expected blocked IP: ${ip}`);
  }
  assert.equal(isBlockedIp('93.184.216.34'), false);
  assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);

  assert.throws(() => validateTargetUrl('file:///etc/passwd'), /Blocked protocol/);
  assert.throws(() => validateTargetUrl('https://user:pass@example.com/'), /credentials/);
  assert.throws(() => validateTargetUrl('http://169.254.169.254/latest/meta-data/'), /blocked/i);
  // Cloud metadata stays permanently blocked even with allowPrivate=true
  assert.throws(() => validateProxyHost('169.254.169.254', 80, { allowPrivate: true }), /cloud metadata/);
});

test('ASN classifier & mocked RDAP accurately distinguish datacenter vs residential ISP vs unknown', async () => {
  const aws = classifyAsnAndOrg({ asn: 'AS16509' });
  assert.equal(aws.classification, 'datacenter');
  assert.equal(aws.confidence, 'high');

  const hetzner = classifyAsnAndOrg({ org: 'Hetzner Online GmbH' });
  assert.equal(hetzner.classification, 'datacenter');

  const comcast = classifyAsnAndOrg({ asn: 7922 });
  assert.equal(comcast.classification, 'residential_likely');

  const unk = classifyAsnAndOrg({ asn: 'AS999999' });
  assert.equal(unk.classification, 'unknown');
  assert.equal(unk.confidence, 'low');

  const rdapRes = await lookupIpRdap('198.51.100.77', {
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return { name: 'DO-DROPLET', arin_originas0_originautnums: [14061], country: 'US' };
      },
    }),
  });
  // 198.51.100.77 is TEST-NET-2 (blocked non-public), should return non_public without hitting RDAP
  assert.equal(rdapRes.classification, 'non_public');

  const rdapPub = await lookupIpRdap('8.8.4.4', {
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return { name: 'DIGITALOCEAN-ASN', arin_originas0_originautnums: [14061], country: 'US' };
      },
    }),
  });
  assert.equal(rdapPub.classification, 'datacenter');
  assert.equal(rdapPub.asn, 'AS14061');
});

test('Percentiles, leak detection, WAF block attribution & provider FTC link discipline', () => {
  const p = computePercentiles([100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]);
  assert.equal(p.min, 100);
  assert.equal(p.p50, 500);
  assert.equal(p.p95, 1000);
  assert.equal(p.p99, 1000);

  const leakTrans = detectProxyLeak({ 'X-Forwarded-For': '198.51.100.5', Via: '1.1 squid' }, '203.0.113.9', '198.51.100.5');
  assert.equal(leakTrans.level, 'transparent');
  assert.equal(leakTrans.originIpExposed, true);

  const leakAnon = detectProxyLeak({ Via: '1.1 node-eu' }, '203.0.113.9', '198.51.100.5');
  assert.equal(leakAnon.level, 'anonymous');

  const leakElite = detectProxyLeak({ 'User-Agent': 'Chrome' }, '203.0.113.9', '198.51.100.5');
  assert.equal(leakElite.level, 'elite');

  const dirty = diagnoseBlockCause({
    proxyStatus: 403,
    proxyHeaders: { 'cf-ray': 'abc-SJC', server: 'cloudflare' },
    directStatus: 200,
    directHeaders: {},
  });
  assert.equal(dirty.attribution, 'dirty_proxy_ip');

  const waf = diagnoseBlockCause({
    proxyStatus: 403,
    proxyHeaders: { 'cf-mitigated': 'challenge', 'cf-ray': 'abc-SJC' },
    directStatus: 403,
    directHeaders: { 'cf-mitigated': 'challenge', 'cf-ray': 'def-SJC' },
  });
  assert.equal(waf.attribution, 'target_shield_or_fingerprint');

  // Verify FTC affiliate discipline: ONLY ScraperAPI & Apify are marked partner links; Webshare & Bright Data are clean
  const cmp = compareProxyProviders({ type: 'residential', volume: 50 });
  assert.ok(cmp.providers.length >= 4);
  for (const prov of PROXY_PROVIDERS) {
    if (prov.id === 'scraperapi') {
      assert.equal(prov.isPartner, true);
      assert.match(prov.url, /fp_ref=cheng-b117c2/);
    } else if (prov.id === 'apify') {
      assert.equal(prov.isPartner, true);
      assert.match(prov.url, /fpr=i58xv4/);
    } else {
      assert.equal(prov.isPartner, false);
      assert.equal(prov.url.includes('ref=') || prov.url.includes('fpr=') || prov.url.includes('fp_ref='), false);
    }
  }
});

test('End-to-end auditProxies over real local Mock HTTP proxy + Echo server + HTTP CONNECT tunnel with 0 credential leak', async () => {
  const validAuth = `Basic ${Buffer.from('qa_user:SuperSecretPass!42').toString('base64')}`;

  // 1. Target + Echo mock HTTP origin server
  const targetServer = http.createServer((req, res) => {
    if (req.url === '/echo') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ip: req.headers['x-mock-exit-ip'] || '198.51.100.1',
          asn: req.headers['x-mock-asn'] || 'AS7922',
          org: req.headers['x-mock-org'] || 'Comcast Xfinity',
          headers: req.headers,
        })
      );
      return;
    }
    if (req.headers['x-mock-dirty'] === '1') {
      res.writeHead(403, { Server: 'cloudflare', 'cf-ray': 'mock999-LAX' });
      res.end('<html>Just a moment... cf-browser-verification</html>');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body><h1>Clean Target OK</h1></body></html>');
  });

  // 2. Elite authenticated proxy (passes cleanly, residential ASN)
  const eliteProxy = http.createServer((req, res) => {
    if (req.headers['proxy-authorization'] !== validAuth) {
      res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="mock"' });
      res.end('Proxy Auth Required');
      return;
    }
    const target = new URL(req.url);
    const fwd = http.request(
      {
        host: target.hostname,
        port: target.port,
        path: target.pathname,
        headers: {
          Host: target.host,
          'x-mock-exit-ip': '73.162.45.12',
          'x-mock-asn': 'AS7922',
          'x-mock-org': 'Comcast Xfinity',
        },
      },
      (up) => {
        res.writeHead(up.statusCode, up.headers);
        up.pipe(res);
      }
    );
    fwd.end();
  });

  // 3. Dirty datacenter transparent proxy (gets CF 403 + leaks X-Forwarded-For + AWS AS16509)
  const dirtyProxy = http.createServer((req, res) => {
    const target = new URL(req.url);
    const fwd = http.request(
      {
        host: target.hostname,
        port: target.port,
        path: target.pathname,
        headers: {
          Host: target.host,
          'X-Forwarded-For': '198.51.100.1',
          Via: '1.1 dirty-dc-squid',
          'x-mock-dirty': '1',
          'x-mock-exit-ip': '34.117.59.81',
          'x-mock-asn': 'AS16509',
          'x-mock-org': 'Amazon AWS',
        },
      },
      (up) => {
        res.writeHead(up.statusCode, up.headers);
        up.pipe(res);
      }
    );
    fwd.end();
  });

  // Also test real CONNECT handler on eliteProxy (returns 407 on bad auth, tunnels TCP on valid auth)
  eliteProxy.on('connect', (req, clientSocket) => {
    if (req.headers['proxy-authorization'] !== validAuth) {
      clientSocket.write('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
      clientSocket.destroy();
      return;
    }
    const [h, p] = req.url.split(':');
    const upstream = net.connect(Number(p), h, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on('error', () => clientSocket.destroy());
  });

  await Promise.all([
    new Promise((r) => targetServer.listen(0, '127.0.0.1', r)),
    new Promise((r) => eliteProxy.listen(0, '127.0.0.1', r)),
    new Promise((r) => dirtyProxy.listen(0, '127.0.0.1', r)),
  ]);

  try {
    const tPort = targetServer.address().port;
    const ePort = eliteProxy.address().port;
    const dPort = dirtyProxy.address().port;

    const proxiesInput = [
      `http://qa_user:SuperSecretPass!42@127.0.0.1:${ePort}`,
      `http://wrong_user:WrongSecret99@127.0.0.1:${ePort}`,
      `127.0.0.1:${dPort}`,
    ];

    const report = await auditProxies(proxiesInput, {
      targetUrl: `http://127.0.0.1:${tPort}/page`,
      echoUrl: `http://127.0.0.1:${tPort}/echo`,
      includeDirectBaseline: true,
      runs: 2,
      concurrency: 3,
      timeoutMs: 3000,
      enableRdap: false,
      allowPrivate: true,
    });

    assert.equal(report.summary.totalTested, 3);
    assert.equal(report.directBaseline.status, 200);
    assert.equal(report.summary.healthyCount, 1);
    assert.equal(report.summary.dirtyIpCount, 1);
    assert.equal(report.summary.datacenterCount, 1);
    assert.equal(report.summary.transparentLeakCount, 1);
    assert.equal(report.recommendations.triggered, true);

    const [rElite, rAuthFail, rDirty] = report.results;
    assert.equal(rElite.passRatePct, 100);
    assert.equal(rElite.leak.level, 'elite');
    assert.equal(rElite.asn.classification, 'residential_likely');
    assert.equal(rElite.diagnosis.attribution, 'clean_pass');
    assert.ok(rElite.score >= 90);

    assert.equal(rAuthFail.passRatePct, 0);
    assert.equal(rAuthFail.diagnosis.attribution, 'proxy_auth_failed');

    assert.equal(rDirty.passRatePct, 0);
    assert.equal(rDirty.leak.level, 'transparent');
    assert.equal(rDirty.asn.classification, 'datacenter');
    assert.equal(rDirty.diagnosis.attribution, 'dirty_proxy_ip');

    // P0 Credential Redaction Audit across JSON, ANSI text, and Markdown outputs!
    const textOut = formatAuditText(report, { color: false });
    const mdOut = formatAuditMarkdown(report);
    const jsonOut = JSON.stringify(report);
    const mdWithoutCode = mdOut.replace(/`[^`]*`/g, '');
    assert.equal(mdWithoutCode.includes('**'), false, 'Markdown report outside code spans must not contain ** bold');

    for (const payload of [textOut, mdOut, jsonOut]) {
      for (const secret of ['qa_user', 'SuperSecretPass!42', 'wrong_user', 'WrongSecret99']) {
        assert.equal(payload.includes(secret), false, `P0 LEAK: found "${secret}" in output!`);
      }
    }

    // 4. Real HTTPS CONNECT TLS tunnel verification (ephemeral self-signed cert in tmpdir)
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pb-tls-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    let tlsTarget = null;
    try {
      await execFileAsync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath, '-out', certPath,
        '-days', '1', '-subj', '/CN=127.0.0.1',
      ]);
      const [key, cert] = await Promise.all([fs.readFile(keyPath), fs.readFile(certPath)]);
      tlsTarget = https.createServer({ key, cert }, (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Tunnel': 'verified' });
        res.end('HTTPS_CONNECT_TUNNEL_OK');
      });
      await new Promise((r) => tlsTarget.listen(0, '127.0.0.1', r));
      const tlsPort = tlsTarget.address().port;

      const okProxy = parseProxyLine(`http://qa_user:SuperSecretPass!42@127.0.0.1:${ePort}`, { allowPrivate: true });
      const tunnelRes = await fetchViaProxy(okProxy, `https://127.0.0.1:${tlsPort}/secure`, {
        allowPrivate: true,
        tlsRejectUnauthorized: false,
        timeoutMs: 3000,
      });
      assert.equal(tunnelRes.status, 200);
      assert.equal(tunnelRes.body, 'HTTPS_CONNECT_TUNNEL_OK');
      assert.equal(tunnelRes.headers['x-tunnel'], 'verified');

      const badProxy = parseProxyLine(`http://wrong_user:WrongSecret99@127.0.0.1:${ePort}`, { allowPrivate: true });
      await assert.rejects(
        () => fetchViaProxy(badProxy, `https://127.0.0.1:${tlsPort}/secure`, {
          allowPrivate: true,
          tlsRejectUnauthorized: false,
          timeoutMs: 3000,
          secrets: ['wrong_user', 'WrongSecret99'],
        }),
        (err) => err.code === 'PROXY_AUTH_FAILED' && !err.message.includes('WrongSecret99')
      );
    } finally {
      if (tlsTarget) tlsTarget.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  } finally {
    targetServer.close();
    eliteProxy.close();
    dirtyProxy.close();
  }
});

test('MCP protocol & stdio child-process E2E (--mcp and mcp alias) handle tools, notifications & SSRF cleanly', async () => {
  // Direct handler checks
  const list = await handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.equal(list.result.tools.length, 3);
  assert.deepEqual(
    MCP_TOOLS.map((t) => t.name),
    ['audit_proxies', 'check_proxy_purity', 'diagnose_block']
  );

  const purity = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'check_proxy_purity',
      arguments: { asn: 'AS16509', headers: { 'X-Forwarded-For': '198.51.100.7' }, directIp: '198.51.100.7' },
    },
  });
  assert.equal(purity.result.isError, false);
  const purityData = JSON.parse(purity.result.content[0].text);
  assert.equal(purityData.asnPurity.classification, 'datacenter');
  assert.equal(purityData.leakAnalysis.level, 'transparent');

  const diag = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'diagnose_block',
      arguments: {
        proxyStatus: 403,
        proxyHeaders: { 'cf-ray': '1234-LAX', server: 'cloudflare' },
        directStatus: 200,
        monthlyGb: 30,
      },
    },
  });
  assert.equal(diag.result.isError, false);
  const diagData = JSON.parse(diag.result.content[0].text);
  assert.equal(diagData.diagnosis.attribution, 'dirty_proxy_ip');
  assert.ok(diagData.costComparison.providers.length >= 4);

  // Real stdio child-process test for both --mcp and mcp alias
  async function runStdio(args) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_PATH, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => { stdout += d.toString(); });
      child.stderr.on('data', (d) => { stderr += d.toString(); });
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stdout, stderr }));

      const frames = [
        'bad json frame',
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
        JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {
            name: 'audit_proxies',
            arguments: {
              proxies: ['http://mcp_u:McpSecret!77@127.0.0.1:8080', 'http://169.254.169.254:80'],
              targetUrl: 'http://127.0.0.1:80/',
              includeDirectBaseline: false,
            },
          },
        }),
      ];
      child.stdin.write(`${frames.join('\n')}\n`);
      child.stdin.end();
    });
  }

  for (const args of [['--mcp'], ['mcp']]) {
    const { code, stdout, stderr } = await runStdio(args);
    assert.equal(code, 0, `stderr=${stderr}`);
    assert.equal(stderr, '');
    // Verify raw secrets never appear anywhere in stdout
    assert.equal(stdout.includes('McpSecret!77'), false);
    assert.equal(stdout.includes('mcp_u'), false);
    const lines = stdout.trim().split('\n').filter(Boolean);
    assert.equal(lines.length, 5);
    const parsed = lines.map((l) => JSON.parse(l));
    assert.equal(parsed[0].error.code, -32700);
    assert.equal(parsed[1].result.serverInfo.name, 'proxy-bench');
    assert.deepEqual(parsed[2].result, {});
    assert.equal(parsed[3].result.tools.length, 3);
    // All private proxies rejected -> summary.totalTested === 0 & invalidEntries === 2
    const auditPayload = JSON.parse(parsed[4].result.content[0].text);
    assert.equal(auditPayload.summary.totalTested, 0);
    assert.equal(auditPayload.summary.invalidEntries, 2);
  }
});

test('CLI flags --version, --help, --check-asn, --compare, and missing file exit 2', async () => {
  const v = await execFileAsync(process.execPath, [CLI_PATH, '--version']);
  assert.equal(v.stdout.trim(), '0.1.0');

  const h = await execFileAsync(process.execPath, [CLI_PATH, '--help']);
  assert.match(h.stdout, /proxy-bench v0\.1\.0/);
  assert.match(h.stdout, /--mcp/);

  const asn = await execFileAsync(process.execPath, [CLI_PATH, '--check-asn', 'AS24940']);
  const asnJson = JSON.parse(asn.stdout);
  assert.equal(asnJson.classification, 'datacenter');

  const cmp = await execFileAsync(process.execPath, [CLI_PATH, '--compare', '--type', 'residential', '--gb', '50']);
  const cmpJson = JSON.parse(cmp.stdout);
  assert.equal(cmpJson.volume, 50);
  assert.ok(cmpJson.providers.length >= 4);

  await assert.rejects(
    () => execFileAsync(process.execPath, [CLI_PATH, '/nonexistent/proxies.txt']),
    (err) => err.code === 2
  );
});
