#!/usr/bin/env node
/**
 * proxy-bench CLI & stdio MCP Server entrypoint.
 * Zero runtime dependencies. All proxy credentials are automatically redacted.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { auditProxies } from '../src/auditor.js';
import { classifyAsnAndOrg, lookupIpRdap } from '../src/asn-db.js';
import { compareProxyProviders, VALID_PROXY_TYPES } from '../src/providers.js';
import { fetchDirect } from '../src/proxy-client.js';
import { formatAuditMarkdown, formatAuditText } from '../src/format.js';
import { startMcpStdioServer } from '../src/mcp.js';
import { redactProxySecrets } from '../src/parser.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));

function printHelp() {
  console.log(`proxy-bench v${pkg.version} — Residential Proxy Purity, Speed & WAF Block Audit CLI + MCP

Usage:
  npx proxy-bench <proxies.txt> [options]        Audit a proxy list (credentials always redacted)
  npx proxy-bench --proxy <url> [options]        Audit a single HTTP/HTTPS proxy
  npx proxy-bench --direct --target <url>        Run direct baseline probe without proxies
  npx proxy-bench --check-asn <AS16509>          Offline datacenter vs residential ASN lookup
  npx proxy-bench --check-ip <ip>                Classify IP via offline ASN DB + optional RDAP
  npx proxy-bench --compare [--type residential] Compare 6 proxy/unblocker providers offline
  npx proxy-bench --mcp                          Start zero-key stdio MCP server (or: npx proxy-bench mcp)

Options:
  --proxy <entry>       Single proxy (http(s)://[user:pass@]host:port or host:port[:user:pass])
  --target <url>        Target HTTP/HTTPS URL (default: https://example.com/)
  --echo-url <url>      Optional JSON echo URL for exit IP & transparent header leak checks
  --direct              Include direct baseline comparison (enabled by default; use --no-direct to skip)
  --no-direct           Skip direct baseline probe
  --runs <n>            Probe runs per proxy for P50/P95/P99 latency (1-10, default: 2)
  --concurrency <n>     Concurrent proxies tested in parallel (1-20, default: 5)
  --timeout <ms>        Timeout per request in ms (500-30000, default: 8000)
  --no-rdap             Skip public RDAP lookup (100% offline ASN classification)
  --allow-private       Opt-in to test localhost/private dev proxies (still blocks 169.254.169.254)
  --type <tier>         Tier for --compare: ${VALID_PROXY_TYPES.join(' | ')}
  --gb <n>              Monthly GB (or 1K reqs for unlocker) in --compare (default: 25)
  --json                Output machine-readable JSON (credentials redacted)
  --md                  Output Markdown table report (credentials redacted)
  -v, --version         Show version
  -h, --help            Show this help message
`);
}

function parseArgs(argv) {
  const opts = {
    file: null,
    proxies: [],
    targetUrl: 'https://example.com/',
    echoUrl: null,
    directOnly: false,
    includeDirect: true,
    runs: 2,
    concurrency: 5,
    timeoutMs: 8000,
    enableRdap: true,
    allowPrivate: false,
    checkIp: null,
    checkAsn: null,
    checkOrg: '',
    compare: false,
    type: 'residential',
    gb: 25,
    json: false,
    md: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--md') opts.md = true;
    else if (a === '--no-rdap') opts.enableRdap = false;
    else if (a === '--allow-private') opts.allowPrivate = true;
    else if (a === '--no-direct') opts.includeDirect = false;
    else if (a === '--direct') {
      opts.includeDirect = true;
      opts.directOnly = true;
    } else if (a === '--compare') opts.compare = true;
    else if (a === '--proxy' && argv[i + 1]) opts.proxies.push(argv[++i]);
    else if (a.startsWith('--proxy=')) opts.proxies.push(a.slice('--proxy='.length));
    else if (a === '--target' && argv[i + 1]) opts.targetUrl = argv[++i];
    else if (a.startsWith('--target=')) opts.targetUrl = a.slice('--target='.length);
    else if (a === '--echo-url' && argv[i + 1]) opts.echoUrl = argv[++i];
    else if (a.startsWith('--echo-url=')) opts.echoUrl = a.slice('--echo-url='.length);
    else if (a === '--runs' && argv[i + 1]) opts.runs = Number(argv[++i]);
    else if (a === '--concurrency' && argv[i + 1]) opts.concurrency = Number(argv[++i]);
    else if (a === '--timeout' && argv[i + 1]) opts.timeoutMs = Number(argv[++i]);
    else if (a === '--check-ip' && argv[i + 1]) opts.checkIp = argv[++i];
    else if (a === '--check-asn' && argv[i + 1]) opts.checkAsn = argv[++i];
    else if (a === '--check-org' && argv[i + 1]) opts.checkOrg = argv[++i];
    else if (a === '--type' && argv[i + 1]) opts.type = argv[++i];
    else if (a === '--gb' && argv[i + 1]) opts.gb = Number(argv[++i]);
    else if (a.startsWith('-')) throw new Error(`Unknown option: ${a}`);
    else if (!opts.file) opts.file = a;
    else throw new Error(`Unexpected extra argument: ${a}`);
  }

  return opts;
}

async function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.includes('--mcp') || rawArgs[0] === 'mcp') {
    startMcpStdioServer();
    return;
  }

  try {
    const opts = parseArgs(rawArgs);
    if (opts.version) {
      console.log(pkg.version);
      return;
    }
    if (opts.help || rawArgs.length === 0) {
      printHelp();
      process.exit(0);
    }

    if (opts.compare) {
      const cmp = compareProxyProviders({ type: opts.type, volume: opts.gb });
      console.log(JSON.stringify(cmp, null, 2));
      return;
    }

    if (opts.checkIp || opts.checkAsn || opts.checkOrg) {
      const res =
        opts.checkIp && opts.enableRdap && !opts.checkAsn && !opts.checkOrg
          ? await lookupIpRdap(opts.checkIp)
          : classifyAsnAndOrg({ ip: opts.checkIp || '', asn: opts.checkAsn, org: opts.checkOrg });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    let rawInput = [...opts.proxies];
    if (opts.file) {
      if (!fs.existsSync(opts.file)) {
        throw new Error(`Proxy file not found: ${opts.file}`);
      }
      rawInput.push(fs.readFileSync(opts.file, 'utf8'));
    }

    if (opts.directOnly && rawInput.length === 0) {
      const dRes = await fetchDirect(opts.targetUrl, {
        timeoutMs: opts.timeoutMs,
        allowPrivate: opts.allowPrivate,
      });
      const out = {
        mode: 'direct_baseline',
        targetUrl: opts.targetUrl,
        ok: dRes.ok,
        status: dRes.status,
        ttfbMs: dRes.ttfbMs,
        totalMs: dRes.totalMs,
        bytes: dRes.bytes,
        shields: dRes.shieldInfo.shields,
        blocked: dRes.shieldInfo.blocked,
        cfRay: dRes.shieldInfo.cfRay,
      };
      console.log(JSON.stringify(out, null, 2));
      return;
    }

    if (rawInput.length === 0) {
      throw new Error('Provide a proxies.txt file, --proxy <entry>, --direct, --check-ip/--check-asn, or --compare.');
    }

    const report = await auditProxies(rawInput, {
      targetUrl: opts.targetUrl,
      echoUrl: opts.echoUrl,
      includeDirectBaseline: opts.includeDirect,
      runs: opts.runs,
      concurrency: opts.concurrency,
      timeoutMs: opts.timeoutMs,
      enableRdap: opts.enableRdap,
      allowPrivate: opts.allowPrivate,
    });

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (opts.md) {
      console.log(formatAuditMarkdown(report));
    } else {
      console.log(formatAuditText(report));
    }
  } catch (err) {
    console.error(`Error [${err?.code || 'ERROR'}]: ${redactProxySecrets(err?.message || String(err))}`);
    process.exit(2);
  }
}

main();
