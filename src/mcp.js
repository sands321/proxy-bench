/**
 * Zero-dependency MCP (Model Context Protocol) stdio JSON-RPC 2.0 server for proxy-bench.
 * Exposes 3 zero-API-key tools to Cursor, Claude Code, Codex, and Antigravity:
 *   1. audit_proxies      — Concurrent proxy speed (P50/P95/P99), leak, ASN purity & block attribution audit
 *   2. check_proxy_purity — Instant offline (+ optional RDAP) ASN/IP datacenter vs residential & header leak check
 *   3. diagnose_block     — Separate dirty proxy IP blocks from target WAF/TLS fingerprint challenges + cost comparison
 *
 * Security invariants:
 *   - Raw proxy credentials are ALWAYS redacted before leaving the server.
 *   - Private/loopback/metadata proxy & target hosts are strictly blocked in production MCP mode.
 *   - Strictly never writes non-protocol text to stdout; ignores JSON-RPC notifications without id (§4.1); EPIPE-safe.
 */

import readline from 'node:readline';

import { auditProxies, detectProxyLeak, diagnoseBlockCause } from './auditor.js';
import { classifyAsnAndOrg, lookupIpRdap } from './asn-db.js';
import { compareProxyProviders, FTC_DISCLOSURE, VALID_PROXY_TYPES } from './providers.js';
import { redactProxySecrets } from './parser.js';

const SERVER_INFO = Object.freeze({
  name: 'proxy-bench',
  version: '0.1.0',
});

const PROTOCOL_VERSION = '2024-11-05';

export const MCP_TOOLS = Object.freeze([
  {
    name: 'audit_proxies',
    description:
      'Benchmark a list of HTTP/HTTPS proxies (redacting all credentials automatically) for P50/P95/P99 latency, pass rate, transparent header leaks, datacenter vs residential ASN purity, and WAF block attribution compared against a direct baseline.',
    inputSchema: {
      type: 'object',
      required: ['proxies'],
      properties: {
        proxies: {
          oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
          description: 'Newline-separated string or array of proxies (http(s)://[user:pass@]host:port or host:port[:user:pass], max 50)',
        },
        targetUrl: {
          type: 'string',
          description: 'Public http(s) URL to test proxies against (default https://example.com/)',
        },
        echoUrl: {
          type: 'string',
          description: 'Optional public JSON echo endpoint returning exit IP and headers for anonymity leak checks',
        },
        includeDirectBaseline: {
          type: 'boolean',
          description: 'Compare proxy responses against a direct baseline to separate dirty IP vs target WAF blocks (default true)',
        },
        runs: {
          type: 'integer',
          minimum: 1,
          maximum: 5,
          description: 'Probe runs per proxy for P50/P95 latency calculation (default 2)',
        },
        concurrency: {
          type: 'integer',
          minimum: 1,
          maximum: 10,
          description: 'Maximum concurrent proxies tested at once (default 5)',
        },
        timeoutMs: {
          type: 'integer',
          minimum: 500,
          maximum: 15000,
          description: 'Per-request timeout in ms (default 8000)',
        },
      },
    },
  },
  {
    name: 'check_proxy_purity',
    description:
      'Classify whether a proxy exit IP, ASN, or organization belongs to a cloud/datacenter host or consumer residential ISP, and inspect echoed HTTP headers for transparent proxy leaks (X-Forwarded-For, Via, Forwarded). Pure offline database with optional zero-key RDAP lookup.',
    inputSchema: {
      type: 'object',
      properties: {
        ip: { type: 'string', description: 'Public exit IPv4 or IPv6 address to inspect' },
        asn: { type: 'string', description: 'Optional ASN number or string (e.g. AS16509 or 7922)' },
        org: { type: 'string', description: 'Optional ISP or hosting organization name' },
        headers: {
          type: 'object',
          description: 'Optional HTTP request headers echoed back by target to detect X-Forwarded-For / Via leaks',
        },
        directIp: { type: 'string', description: 'Optional direct origin IP to verify whether exit IP is masked' },
        enableRdap: { type: 'boolean', description: 'Lookup public IP via free ARIN RDAP if ASN/org not supplied (default false)' },
      },
    },
  },
  {
    name: 'diagnose_block',
    description:
      'Attribute a scraping HTTP block to dirty_proxy_ip vs target_shield_or_fingerprint vs proxy_auth_failed from proxy and direct response snapshots, and return an objective 6-provider bandwidth cost comparison.',
    inputSchema: {
      type: 'object',
      required: ['proxyStatus'],
      properties: {
        proxyStatus: { type: 'integer', description: 'HTTP status code received through proxy (e.g. 403, 407, 429, 503, 200)' },
        proxyHeaders: { type: 'object', description: 'Response headers from proxied request (e.g. cf-ray, cf-mitigated, x-datadome)' },
        proxyBodySnippet: { type: 'string', description: 'Optional body snippet from proxied response' },
        directStatus: { type: 'integer', description: 'Optional HTTP status code from direct baseline request' },
        directHeaders: { type: 'object', description: 'Optional response headers from direct baseline request' },
        directBodySnippet: { type: 'string', description: 'Optional body snippet from direct baseline request' },
        monthlyGb: { type: 'integer', minimum: 1, maximum: 100000, description: 'Monthly GB volume for provider cost comparison (default 25)' },
        proxyType: {
          type: 'string',
          enum: [...VALID_PROXY_TYPES],
          description: 'Proxy/unblocker tier for cost ranking: residential | isp | datacenter | unlocker',
        },
      },
    },
  },
]);

export async function handleMcpMessage(msg, deps = {}) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return jsonRpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request');
  }

  const { id, method, params } = msg;

  // JSON-RPC 2.0 §4.1: notifications without id MUST NOT receive a response frame
  if (!Object.prototype.hasOwnProperty.call(msg, 'id') || id === undefined) {
    return null;
  }

  if (method === 'initialize') {
    return jsonRpcResult(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
    });
  }

  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }

  if (method === 'tools/list') {
    return jsonRpcResult(id, { tools: MCP_TOOLS });
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};

    if (!['audit_proxies', 'check_proxy_purity', 'diagnose_block'].includes(toolName)) {
      return jsonRpcError(id, -32602, `Unknown tool: ${toolName}`);
    }

    try {
      let data;

      if (toolName === 'audit_proxies') {
        if (!args.proxies || (Array.isArray(args.proxies) && args.proxies.length === 0)) {
          throw new Error('proxies is required (string or non-empty string array)');
        }
        data = await auditProxies(args.proxies, {
          targetUrl: typeof args.targetUrl === 'string' && args.targetUrl.trim() ? args.targetUrl.trim() : 'https://example.com/',
          echoUrl: typeof args.echoUrl === 'string' && args.echoUrl.trim() ? args.echoUrl.trim() : null,
          includeDirectBaseline: args.includeDirectBaseline !== false,
          runs: Math.max(1, Math.min(5, Math.floor(Number(args.runs) || 2))),
          concurrency: Math.max(1, Math.min(10, Math.floor(Number(args.concurrency) || 5))),
          timeoutMs: Math.max(500, Math.min(15_000, Math.floor(Number(args.timeoutMs) || 8_000))),
          enableRdap: Boolean(args.enableRdap),
          allowPrivate: Boolean(deps.allowPrivateForTesting),
          maxProxies: 50,
          lookup: deps.lookup,
          fetchImpl: deps.fetchImpl,
          tlsRejectUnauthorized: deps.tlsRejectUnauthorized ?? true,
        });
      } else if (toolName === 'check_proxy_purity') {
        const ip = typeof args.ip === 'string' ? args.ip.trim() : '';
        const asn = args.asn ?? null;
        const org = typeof args.org === 'string' ? args.org.trim() : '';
        if (!ip && !asn && !org && !args.headers) {
          throw new Error('Provide at least one of: ip, asn, org, or headers');
        }
        const asnResult =
          args.enableRdap && ip && !asn && !org
            ? await lookupIpRdap(ip, { fetchImpl: deps.fetchImpl })
            : classifyAsnAndOrg({ ip, asn, org });
        const leakResult = detectProxyLeak(args.headers || {}, ip || null, args.directIp || null);
        data = {
          asnPurity: asnResult,
          leakAnalysis: leakResult,
          disclosure: FTC_DISCLOSURE,
        };
      } else {
        // diagnose_block
        const parseHttpStatus = (val, fieldName) => {
          const n =
            typeof val === 'number' || (typeof val === 'string' && /^\d+$/.test(val.trim()))
              ? Number(val)
              : NaN;
          if (!Number.isInteger(n) || n < 0 || n > 599) {
            throw new Error(`${fieldName} must be an integer HTTP status code (0-599)`);
          }
          return n;
        };
        const proxyStatus = parseHttpStatus(args.proxyStatus, 'proxyStatus');
        const directStatus =
          args.directStatus !== undefined && args.directStatus !== null && args.directStatus !== ''
            ? parseHttpStatus(args.directStatus, 'directStatus')
            : null;
        const diagnosis = diagnoseBlockCause({
          proxyStatus,
          proxyHeaders: args.proxyHeaders || {},
          proxyBody: typeof args.proxyBodySnippet === 'string' ? args.proxyBodySnippet : '',
          directStatus,
          directHeaders: args.directHeaders || {},
          directBody: typeof args.directBodySnippet === 'string' ? args.directBodySnippet : '',
        });
        const recommendedType =
          diagnosis.attribution === 'target_shield_or_fingerprint'
            ? 'unlocker'
            : args.proxyType || 'residential';
        data = {
          diagnosis,
          costComparison: compareProxyProviders({
            type: recommendedType,
            volume: args.monthlyGb || 25,
          }),
        };
      }

      return jsonRpcResult(id, {
        content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        isError: false,
      });
    } catch (err) {
      return jsonRpcResult(id, {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                ok: false,
                code: err?.code || 'TOOL_ERROR',
                error: redactProxySecrets(err?.message || 'Tool execution failed'),
              },
              null,
              2
            ),
          },
        ],
        isError: true,
      });
    }
  }

  return jsonRpcError(id ?? null, -32601, `Method not found: ${method}`);
}

export function startMcpStdioServer(deps = {}) {
  const input = deps.input || process.stdin;
  const output = deps.output || process.stdout;
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  const safeWrite = (payload) => {
    if (!output.destroyed && output.writable) {
      output.write(`${JSON.stringify(payload)}\n`);
    }
  };

  if (typeof output.on === 'function') {
    output.on('error', (err) => {
      if (err && err.code === 'EPIPE') rl.close();
    });
  }

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      safeWrite(jsonRpcError(null, -32700, 'Parse error'));
      return;
    }
    const reply = await handleMcpMessage(parsed, deps);
    if (reply !== null) {
      safeWrite(reply);
    }
  });

  return rl;
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}
