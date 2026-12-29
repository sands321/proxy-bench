import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseProxyList, redactProxySecrets } from '../../src/parser.js';
import { isBlockedIp, validateProxyHost, validateTargetUrl } from '../../src/ssrf.js';
import { auditProxies } from '../../src/auditor.js';
import { formatAuditMarkdown, formatAuditText } from '../../src/format.js';
import { handleMcpMessage } from '../../src/mcp.js';
import { compareProxyProviders, PROXY_PROVIDERS } from '../../src/providers.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../../bin/proxy-bench.js');

test('QA-1 [P0]: Zero credential leakage across passwords with /, spaces, long Base64, single-label hosts & invalid ports', async () => {
  const secrets = [
    'SlashPass/Base64+99==',
    'SocksSlash/Secret88',
    'PrivSlash/Secret77',
    'OverPortSecret66',
    'SingleHostSecret55',
    'UserSlashSecret44',
    'SpacePass Secret33',
    'SuperLongSecretToken_' + 'X'.repeat(80),
  ];

  const dirtyList = [
    `http://u1:${secrets[0]}@gate.example.net:8000`,
    `socks5://u2:${secrets[1]}@socks.example.net:1080`,
    `http://u3:${secrets[2]}@127.0.0.1:8080`,
    `gate.example.net:999999:u4:${secrets[3]}`,
    `internalnode:8080:u5:${secrets[4]}`,
    `127.0.0.1:8080:u6/team:${secrets[5]}`,
    `127.0.0.1:8080:u7:${secrets[6]}`,
    `http://u8:${secrets[7]}@169.254.169.254:80`,
    `http://validUser:ValidPass!99@93.184.216.34:8080`,
  ].join('\n');

  const parsed = parseProxyList(dirtyList);
  const serialized = JSON.stringify(parsed);
  for (const s of [...secrets, 'ValidPass!99', 'validUser']) {
    assert.equal(serialized.includes(s), false, `P0 LEAK in parseProxyList JSON: ${s}`);
    // Also verify partial prefix before '/' did not leak
    if (s.includes('/')) {
      const prefix = s.split('/')[0];
      assert.equal(serialized.includes(prefix), false, `P0 PARTIAL LEAK before '/': ${prefix}`);
    }
    if (s.includes(' ')) {
      const suffix = s.split(' ')[1];
      assert.equal(serialized.includes(suffix), false, `P0 PARTIAL LEAK after space: ${suffix}`);
    }
  }

  // Verify redactProxySecrets directly on tricky error strings
  const errStr = `Failed on http://admin:${secrets[0]}@127.0.0.1:8080 and internalnode:8080:admin:${secrets[4]} and proxy.io:999999:u:${secrets[3]}`;
  const scrubbed = redactProxySecrets(errStr);
  for (const s of [secrets[0], secrets[0].split('/')[0], secrets[4], secrets[3]]) {
    assert.equal(scrubbed.includes(s), false, `P0 LEAK in redactProxySecrets: ${s} -> ${scrubbed}`);
  }

  // Verify CLI stderr never leaks credential with '/' when passed as unexpected extra arg
  let cliStderr = '';
  try {
    await execFileAsync(process.execPath, [CLI_PATH, 'a.txt', `http://admin:${secrets[0]}@gate.example.net:8080`]);
  } catch (e) {
    cliStderr = `${e.stdout || ''}\n${e.stderr || ''}`;
  }
  assert.equal(cliStderr.includes('SlashPass'), false, `P0 LEAK in CLI stderr: ${cliStderr}`);

  // Verify MCP audit_proxies never leaks any invalid-line secrets in JSON response
  const mcpReply = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 901,
    method: 'tools/call',
    params: {
      name: 'audit_proxies',
      arguments: {
        proxies: dirtyList.split('\n').slice(0, 8), // all invalid/blocked
        includeDirectBaseline: false,
      },
    },
  });
  const mcpText = JSON.stringify(mcpReply);
  for (const s of secrets) {
    const core = s.includes('/') ? s.split('/')[0] : s.includes(' ') ? s.split(' ')[1] : s;
    assert.equal(mcpText.includes(core), false, `P0 LEAK in MCP audit_proxies: ${core}`);
  }
});

test('QA-2 [P1]: SSRF blocks IPv6 6to4/NAT64-local/Teredo/IPv4-compat & permanently blocks cloud metadata even with allowPrivate=true', () => {
  // Extended IPv6 SSRF ranges
  for (const ip of [
    '2002:7f00:0001::1', // 6to4 -> 127.0.0.1
    '2002:a9fe:a9fe::1', // 6to4 -> 169.254.169.254
    '64:ff9b:1::127.0.0.1', // RFC 8215 local NAT64
    '2001:0000:4136:e378:8000:63bf:3fff:fdd2', // Teredo
    '::127.0.0.1', // IPv4-compatible loopback
    '::169.254.169.254', // IPv4-compatible metadata
    'fd00:ec2::254', // AWS IPv6 IMDSv2
  ]) {
    assert.equal(isBlockedIp(ip), true, `SSRF bypass: expected blocked IPv6 ${ip}`);
  }

  // Cloud metadata MUST stay blocked even when allowPrivate=true (for BOTH target URL and proxy host!)
  const metadataHosts = [
    '169.254.169.254',
    '169.254.169.254.',
    '0xa9fea9fe',
    '2852039166',
    '0251.0376.0251.0376',
    '::ffff:169.254.169.254',
    'fd00:ec2::254',
    'metadata.google.internal',
    'metadata.google.internal.',
    'metadata.goog',
  ];
  for (const mh of metadataHosts) {
    assert.throws(
      () => validateProxyHost(mh, 80, { allowPrivate: true }),
      /metadata|blocked/i,
      `Cloud metadata proxy bypass with allowPrivate=true: ${mh}`
    );
    const urlHost = mh.includes(':') ? `[${mh}]` : mh;
    assert.throws(
      () => validateTargetUrl(`http://${urlHost}/latest/meta-data/`, { allowPrivate: true }),
      /metadata|blocked/i,
      `Cloud metadata target URL bypass with allowPrivate=true: ${mh}`
    );
  }
});

test('QA-3 [P1]: Network resilience — 407 immediate stop, hung timeout, malformed tunnel, premature EOF & MCP ignores allowPrivate', async () => {
  // 1) Proxy that counts 407 attempts (must abort after 1 run even when runs=5)
  let auth407Hits = 0;
  const auth407Server = http.createServer((req, res) => {
    auth407Hits += 1;
    res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="qa"' });
    res.end('Proxy Auth Required');
  });

  // 2) Proxy that hangs forever (must trip timeoutMs cleanly without hanging test process)
  const sockets = [];
  const hangServer = http.createServer((req) => {
    sockets.push(req.socket);
  });

  // 3) Target server returning >300 KB body (verifies maxBytes cap + no OOM)
  const bigTarget = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('A'.repeat(350_000));
  });

  // 4) Forwarding proxy for bigTarget
  const fwdProxy = http.createServer((req, res) => {
    const u = new URL(req.url);
    const up = http.request({ host: u.hostname, port: u.port, path: u.pathname }, (upRes) => {
      res.writeHead(upRes.statusCode, upRes.headers);
      upRes.pipe(res);
    });
    up.end();
  });

  await Promise.all([
    new Promise((r) => auth407Server.listen(0, '127.0.0.1', r)),
    new Promise((r) => hangServer.listen(0, '127.0.0.1', r)),
    new Promise((r) => bigTarget.listen(0, '127.0.0.1', r)),
    new Promise((r) => fwdProxy.listen(0, '127.0.0.1', r)),
  ]);

  try {
    const targetUrl = `http://127.0.0.1:${bigTarget.address().port}/big`;
    const report = await auditProxies(
      [
        `http://bad:pass@${'127.0.0.1'}:${auth407Server.address().port}`,
        `http://127.0.0.1:${hangServer.address().port}`,
        `http://127.0.0.1:${fwdProxy.address().port}`,
      ],
      {
        targetUrl,
        includeDirectBaseline: false,
        runs: 4,
        concurrency: 3,
        timeoutMs: 600,
        enableRdap: false,
        allowPrivate: true,
      }
    );

    assert.equal(auth407Hits, 1, `Expected HTTP 407 to abort immediately on run 1, got ${auth407Hits} hits`);
    assert.equal(report.results[0].diagnosis.attribution, 'proxy_auth_failed');
    assert.equal(report.results[0].score, 0);

    assert.equal(report.results[1].diagnosis.attribution, 'proxy_dead_or_timeout');
    assert.equal(report.results[1].score, 0);

    assert.equal(report.results[2].passRatePct, 100);
    assert.equal(report.results[2].diagnosis.attribution, 'clean_pass');

    // Text & Markdown formatters must never throw and never include raw password
    const txt = formatAuditText(report, { color: false });
    const md = formatAuditMarkdown(report);
    assert.equal(txt.includes('bad:pass'), false);
    assert.equal(md.includes('bad:pass'), false);
    assert.equal(md.includes('***@127.0.0.1:'), true, 'Markdown formatter should show redacted ***@ proxy');

    // MCP MUST ignore caller-injected allowPrivate:true
    const mcpSsrf = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 902,
      method: 'tools/call',
      params: {
        name: 'audit_proxies',
        arguments: {
          proxies: [`http://127.0.0.1:${fwdProxy.address().port}`],
          targetUrl,
          allowPrivate: true,
          includeDirectBaseline: false,
        },
      },
    });
    const mcpBody = JSON.parse(mcpSsrf.result.content[0].text);
    assert.equal(mcpBody.summary.totalTested, 0, 'MCP must never allow private/loopback proxies even if caller passes allowPrivate:true');
    assert.equal(mcpBody.invalid.length, 1);
  } finally {
    for (const s of sockets) s.destroy();
    await Promise.all([
      new Promise((r) => auth407Server.close(r)),
      new Promise((r) => hangServer.close(r)),
      new Promise((r) => bigTarget.close(r)),
      new Promise((r) => fwdProxy.close(r)),
    ]);
  }
});

test('QA-4: MCP notifications silence (§4.1), prototype-pollution immunity, directStatus validation & provider math boundaries', async () => {
  // JSON-RPC 2.0 §4.1: notifications without id MUST return null
  assert.equal(
    await handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/roots/list_changed', params: {} }),
    null
  );

  // Prototype pollution guard in check_proxy_purity
  const purityReply = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 903,
    method: 'tools/call',
    params: {
      name: 'check_proxy_purity',
      arguments: {
        ip: '93.184.216.34',
        headers: JSON.parse('{"__proto__":{"polluted":true},"X-Forwarded-For":"1.2.3.4"}'),
      },
    },
  });
  assert.equal(({}).polluted, undefined, 'Prototype pollution must be blocked');
  const purityData = JSON.parse(purityReply.result.content[0].text);
  assert.equal(purityData.leakAnalysis.level, 'anonymous');

  // diagnose_block with invalid non-numeric directStatus must NOT silently evaluate NaN
  const badDiag = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 904,
    method: 'tools/call',
    params: {
      name: 'diagnose_block',
      arguments: { proxyStatus: 403, directStatus: 'not_a_number' },
    },
  });
  assert.equal(badDiag.result.isError, true, 'Invalid directStatus should return structured tool error');

  // Provider cost math boundaries across all 4 tiers & strict FTC partner invariant
  for (const tier of ['residential', 'isp', 'datacenter', 'unlocker']) {
    const low = compareProxyProviders({ type: tier, volume: 1 });
    const high = compareProxyProviders({ type: tier, volume: 500 });
    assert.ok(low.providers.length >= 2);
    for (let i = 1; i < high.providers.length; i++) {
      assert.ok(
        high.providers[i - 1].effectiveMonthlyUsd <= high.providers[i].effectiveMonthlyUsd,
        `Tier ${tier} not sorted ascending`
      );
    }
    for (const p of low.providers) {
      const expected = Number(Math.max(p.unitUsd * 1, p.minMonthlyUsd).toFixed(2));
      assert.equal(p.effectiveMonthlyUsd, expected);
    }
  }
  const partnerIds = PROXY_PROVIDERS.filter((p) => p.isPartner).map((p) => p.id).sort();
  assert.deepEqual(partnerIds, ['apify', 'scraperapi']);
});
