/**
 * Concurrent proxy benchmark, anonymity leak detection, ASN purity scoring,
 * and WAF block attribution engine for proxy-bench.
 */

import net from 'node:net';
import { collectProxySecrets, parseProxyList, redactProxySecrets } from './parser.js';
import { classifyAsnAndOrg, lookupIpRdap } from './asn-db.js';
import { detectTargetShields, fetchDirect, fetchViaProxy } from './proxy-client.js';
import { FTC_DISCLOSURE, getRemediationAlternatives } from './providers.js';

const LEAK_HEADER_KEYS = [
  'x-forwarded-for',
  'forwarded',
  'via',
  'x-real-ip',
  'client-ip',
  'x-client-ip',
  'proxy-connection',
  'x-proxy-id',
  'http_via',
  'http_x_forwarded_for',
];

export function computePercentiles(samples) {
  const nums = (samples || [])
    .map(Number)
    .filter((n) => Number.isFinite(n) && n >= 0)
    .sort((a, b) => a - b);

  if (nums.length === 0) {
    return { count: 0, min: null, avg: null, p50: null, p95: null, p99: null, max: null };
  }

  const pick = (pct) => {
    const idx = Math.min(nums.length - 1, Math.max(0, Math.ceil((pct / 100) * nums.length) - 1));
    return Math.round(nums[idx]);
  };

  const sum = nums.reduce((acc, v) => acc + v, 0);
  return {
    count: nums.length,
    min: Math.round(nums[0]),
    avg: Math.round(sum / nums.length),
    p50: pick(50),
    p95: pick(95),
    p99: pick(99),
    max: Math.round(nums[nums.length - 1]),
  };
}

export function detectProxyLeak(echoHeaders = {}, exitIp = null, directIp = null) {
  const normalized = Object.create(null);
  for (const [k, v] of Object.entries(echoHeaders || {})) {
    const lk = String(k).toLowerCase();
    if (lk === '__proto__' || lk === 'constructor' || lk === 'prototype') continue;
    normalized[lk] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
  }

  const leakedHeaders = [];
  for (const key of LEAK_HEADER_KEYS) {
    if (normalized[key] && normalized[key].trim()) {
      leakedHeaders.push(key);
    }
  }

  const cleanExit = exitIp && net.isIP(String(exitIp).trim()) ? String(exitIp).trim() : null;
  const cleanDirect = directIp && net.isIP(String(directIp).trim()) ? String(directIp).trim() : null;

  const headerValues = leakedHeaders.map((k) => normalized[k]).join(' ');
  const originIpInHeaders = Boolean(cleanDirect && headerValues.includes(cleanDirect));
  const sameExitAsDirect = Boolean(cleanExit && cleanDirect && cleanExit === cleanDirect);

  let level = 'unknown';
  let summary = 'No echo header data available';

  if (Object.keys(normalized).length > 0 || cleanExit) {
    if (originIpInHeaders || sameExitAsDirect) {
      level = 'transparent';
      summary = sameExitAsDirect
        ? 'Exit IP matches direct origin IP (proxy did not mask IP)'
        : 'Real client IP leaked in forwarding headers (transparent proxy)';
    } else if (leakedHeaders.length > 0) {
      level = 'anonymous';
      summary = `Origin IP hidden, but proxy headers exposed (${leakedHeaders.join(', ')})`;
    } else {
      level = 'elite';
      summary = 'No proxy forwarding headers detected; origin IP hidden (elite anonymity)';
    }
  }

  return {
    level,
    exitIp: cleanExit,
    leakedHeaders,
    originIpExposed: originIpInHeaders || sameExitAsDirect,
    summary,
  };
}

export function diagnoseBlockCause({
  proxyStatus = 0,
  proxyHeaders = {},
  proxyBody = '',
  directStatus = null,
  directHeaders = {},
  directBody = '',
  errorCode = null,
} = {}) {
  if (errorCode === 'PROXY_AUTH_FAILED' || proxyStatus === 407) {
    return {
      attribution: 'proxy_auth_failed',
      severity: 'high',
      summary: 'Proxy rejected credentials (HTTP 407) — verify username/password, zone, or IP whitelist.',
    };
  }
  if (errorCode && proxyStatus === 0) {
    return {
      attribution: 'proxy_dead_or_timeout',
      severity: 'high',
      summary: `Proxy tunnel unreachable or timed out (${errorCode}).`,
    };
  }

  const proxyShield = detectTargetShields(proxyStatus, proxyHeaders, proxyBody);
  const directShield =
    directStatus !== null ? detectTargetShields(directStatus, directHeaders, directBody) : null;

  if (!proxyShield.blocked && proxyStatus >= 200 && proxyStatus < 400) {
    return {
      attribution: 'clean_pass',
      severity: 'none',
      summary: `Clean pass (HTTP ${proxyStatus}) with no anti-bot challenge triggered.`,
      proxyShields: [],
    };
  }

  if (proxyStatus >= 500 && proxyStatus !== 503 && proxyShield.shields.length === 0) {
    return {
      attribution: 'target_server_error',
      severity: 'medium',
      summary: `Target or gateway returned HTTP ${proxyStatus} without an anti-bot challenge signature.`,
      proxyShields: [],
    };
  }

  if (directShield && !directShield.blocked && directStatus >= 200 && directStatus < 400) {
    return {
      attribution: 'dirty_proxy_ip',
      severity: 'high',
      summary: `Dirty/flagged proxy IP — direct baseline passed (HTTP ${directStatus}) while proxy hit ${proxyShield.shields.join(', ') || `HTTP ${proxyStatus}`}.`,
      proxyShields: proxyShield.shields,
    };
  }

  if (directShield && directShield.blocked) {
    return {
      attribution: 'target_shield_or_fingerprint',
      severity: 'medium',
      summary: `Target WAF / TLS fingerprint block — both direct (HTTP ${directStatus}) and proxy (HTTP ${proxyStatus}) hit ${proxyShield.shields.join(', ') || 'bot defense'}; basic proxy IP swap alone is insufficient.`,
      proxyShields: proxyShield.shields,
    };
  }

  return {
    attribution: 'blocked_no_baseline',
    severity: 'high',
    summary: `Proxy blocked (${proxyShield.shields.join(', ') || `HTTP ${proxyStatus}`}). Run with --direct to separate dirty proxy IP from target WAF/fingerprint blocks.`,
    proxyShields: proxyShield.shields,
  };
}

function parseEchoResponse(bodyText) {
  try {
    const j = JSON.parse(bodyText);
    const ip =
      (typeof j.ip === 'string' && j.ip) ||
      (typeof j.origin === 'string' && j.origin.split(',')[0].trim()) ||
      null;
    const headers = j.headers && typeof j.headers === 'object' ? j.headers : {};
    const asn = j.asn || j.connection?.asn || null;
    const org = j.org || j.isp || j.connection?.org || j.connection?.isp || '';
    return { ip, headers, asn, org };
  } catch {
    const ipMatch = String(bodyText || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    return { ip: ipMatch ? ipMatch[0] : null, headers: {}, asn: null, org: '' };
  }
}

export function scoreProxyResult({ passRatePct, p50Ms, leakLevel, asnClass, attribution }) {
  if (passRatePct === 0) {
    return { score: 0, grade: 'F' };
  }
  let score = Math.round(passRatePct * 0.45); // up to 45 pts for reliability

  // Latency (up to 15 pts)
  if (p50Ms !== null) {
    if (p50Ms <= 400) score += 15;
    else if (p50Ms <= 1000) score += 12;
    else if (p50Ms <= 2000) score += 8;
    else score += 3;
  }

  // Anonymity / Leak (up to 20 pts)
  if (leakLevel === 'elite') score += 20;
  else if (leakLevel === 'anonymous') score += 10;
  else if (leakLevel === 'unknown') score += 12;
  else if (leakLevel === 'transparent') score += 0;

  // ASN purity (up to 20 pts)
  if (asnClass === 'residential_likely') score += 20;
  else if (asnClass === 'unknown') score += 12;
  else if (asnClass === 'datacenter') score += 4;
  else score += 0;

  if (attribution === 'dirty_proxy_ip') score = Math.min(score, 35);
  if (attribution === 'proxy_auth_failed' || attribution === 'proxy_dead_or_timeout') score = 0;

  const clamped = Math.max(0, Math.min(100, score));
  const grade =
    clamped >= 90 ? 'A+' : clamped >= 80 ? 'A' : clamped >= 68 ? 'B' : clamped >= 52 ? 'C' : clamped >= 35 ? 'D' : 'F';
  return { score: clamped, grade };
}

async function runPool(items, concurrency, fn) {
  const results = new Array(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return results;
}

export async function auditProxies(rawInput, options = {}) {
  const {
    targetUrl = 'https://example.com/',
    echoUrl = null,
    includeDirectBaseline = true,
    runs = 2,
    concurrency = 5,
    timeoutMs = 8_000,
    enableRdap = true,
    allowPrivate = false,
    maxProxies = 500,
    lookup,
    fetchImpl = globalThis.fetch,
    tlsRejectUnauthorized = true,
  } = options;

  const safeRuns = Math.max(1, Math.min(10, Math.floor(Number(runs) || 2)));
  const safeConc = Math.max(1, Math.min(20, Math.floor(Number(concurrency) || 5)));
  const safeTimeout = Math.max(500, Math.min(30_000, Math.floor(Number(timeoutMs) || 8_000)));

  const parsedList = Array.isArray(rawInput) && rawInput[0]?.id
    ? { proxies: rawInput, invalid: [], duplicatesSkipped: 0, truncatedCount: 0 }
    : parseProxyList(rawInput, { allowPrivate, maxProxies });

  const secrets = collectProxySecrets(parsedList.proxies);

  // 1. Optional direct baseline (both target and echo IP if provided)
  let directBaseline = null;
  let directIp = null;
  if (includeDirectBaseline) {
    try {
      const dRes = await fetchDirect(targetUrl, {
        timeoutMs: safeTimeout,
        allowPrivate,
        lookup,
        tlsRejectUnauthorized,
      });
      directBaseline = {
        ok: dRes.ok,
        status: dRes.status,
        totalMs: dRes.totalMs,
        blocked: dRes.shieldInfo.blocked,
        shields: dRes.shieldInfo.shields,
        cfRay: dRes.shieldInfo.cfRay,
        _headers: dRes.headers,
        _body: dRes.body,
      };
    } catch (err) {
      directBaseline = {
        ok: false,
        status: 0,
        totalMs: null,
        blocked: true,
        shields: [],
        error: redactProxySecrets(err?.message || 'Direct baseline failed', secrets),
        code: err?.code || 'DIRECT_ERROR',
      };
    }

    if (echoUrl) {
      try {
        const deRes = await fetchDirect(echoUrl, {
          timeoutMs: safeTimeout,
          allowPrivate,
          lookup,
          tlsRejectUnauthorized,
        });
        directIp = parseEchoResponse(deRes.body).ip;
      } catch {
        directIp = null;
      }
    }
  }

  // 2. Audit proxies concurrently
  const proxyResults = await runPool(parsedList.proxies, safeConc, async (proxyObj) => {
    const latencies = [];
    let successCount = 0;
    let blockedCount = 0;
    let lastStatus = 0;
    let lastHeaders = {};
    let lastBody = '';
    let lastErr = null;
    let lastErrCode = null;
    const shieldSet = new Set();

    for (let r = 0; r < safeRuns; r++) {
      try {
        const res = await fetchViaProxy(proxyObj, targetUrl, {
          timeoutMs: safeTimeout,
          allowPrivate,
          lookup,
          secrets,
          tlsRejectUnauthorized,
        });
        lastStatus = res.status;
        lastHeaders = res.headers;
        lastBody = res.body;
        for (const sh of res.shieldInfo.shields) shieldSet.add(sh);
        if (res.ok && !res.shieldInfo.blocked) {
          successCount += 1;
          latencies.push(res.totalMs);
        } else {
          blockedCount += 1;
          latencies.push(res.totalMs);
          if (res.status === 407) {
            lastErrCode = 'PROXY_AUTH_FAILED';
            break;
          }
        }
      } catch (err) {
        lastErr = redactProxySecrets(err?.message || 'Proxy request failed', secrets);
        lastErrCode = err?.code || 'PROXY_ERROR';
        if (err?.status) lastStatus = err.status;
        if (lastErrCode === 'PROXY_AUTH_FAILED') break;
      }
    }

    // Optional echo probe for exit IP & header leak detection
    let leakInfo = detectProxyLeak({}, null, directIp);
    let asnInfo = classifyAsnAndOrg({ ip: net.isIP(proxyObj.host) ? proxyObj.host : '' });

    if (echoUrl && lastErrCode !== 'PROXY_AUTH_FAILED' && lastStatus !== 407) {
      try {
        const eRes = await fetchViaProxy(proxyObj, echoUrl, {
          timeoutMs: safeTimeout,
          allowPrivate,
          lookup,
          secrets,
          tlsRejectUnauthorized,
        });
        const echo = parseEchoResponse(eRes.body);
        leakInfo = detectProxyLeak(echo.headers, echo.ip, directIp);
        if (echo.asn || echo.org) {
          asnInfo = classifyAsnAndOrg({ asn: echo.asn, org: echo.org, ip: echo.ip || '' });
        } else if (echo.ip && enableRdap) {
          asnInfo = await lookupIpRdap(echo.ip, { fetchImpl, timeoutMs: Math.min(4000, safeTimeout) });
        } else if (echo.ip) {
          asnInfo = classifyAsnAndOrg({ ip: echo.ip });
        }
      } catch {
        // Echo probe optional; do not fail target benchmark
      }
    } else if (enableRdap && net.isIP(proxyObj.host)) {
      asnInfo = await lookupIpRdap(proxyObj.host, { fetchImpl, timeoutMs: Math.min(4000, safeTimeout) });
    }

    const passRatePct = Math.round((successCount / safeRuns) * 100);
    const stats = computePercentiles(latencies);
    const diagnosis = diagnoseBlockCause({
      proxyStatus: lastStatus,
      proxyHeaders: lastHeaders,
      proxyBody: lastBody,
      directStatus: directBaseline ? directBaseline.status : null,
      directHeaders: directBaseline?._headers || {},
      directBody: directBaseline?._body || '',
      errorCode: lastStatus === 0 ? lastErrCode : null,
    });

    const scored = scoreProxyResult({
      passRatePct,
      p50Ms: stats.p50,
      leakLevel: leakInfo.level,
      asnClass: asnInfo.classification,
      attribution: diagnosis.attribution,
    });

    return {
      id: proxyObj.id,
      proxy: proxyObj.label,
      protocol: proxyObj.protocol,
      hasAuth: proxyObj.hasAuth,
      runs: safeRuns,
      successCount,
      blockedCount,
      passRatePct,
      lastStatus,
      latency: stats,
      leak: leakInfo,
      asn: asnInfo,
      shields: Array.from(shieldSet),
      diagnosis,
      score: scored.score,
      grade: scored.grade,
      error: lastErr,
    };
  });

  // Strip internal raw baseline fields before returning
  const cleanDirect = directBaseline
    ? {
        ok: directBaseline.ok,
        status: directBaseline.status,
        totalMs: directBaseline.totalMs,
        blocked: directBaseline.blocked,
        shields: directBaseline.shields,
        cfRay: directBaseline.cfRay || null,
        error: directBaseline.error || null,
      }
    : null;

  const allLatencies = proxyResults.flatMap((r) => (r.latency.p50 !== null ? [r.latency.p50] : []));
  const totalTested = proxyResults.length;
  const healthyCount = proxyResults.filter((r) => r.passRatePct >= 80 && r.leak.level !== 'transparent').length;
  const dirtyIpCount = proxyResults.filter((r) => r.diagnosis.attribution === 'dirty_proxy_ip').length;
  const datacenterCount = proxyResults.filter((r) => r.asn.classification === 'datacenter').length;
  const leakCount = proxyResults.filter((r) => r.leak.level === 'transparent').length;
  const avgScore = totalTested
    ? Math.round(proxyResults.reduce((acc, r) => acc + r.score, 0) / totalTested)
    : 0;
  const failOrBlockRatePct = totalTested
    ? Math.round((proxyResults.filter((r) => r.passRatePct < 50).length / totalTested) * 100)
    : 0;

  const needsUpgrade =
    totalTested > 0 && (failOrBlockRatePct >= 40 || dirtyIpCount > 0 || datacenterCount > 0 || leakCount > 0);

  return {
    tool: 'proxy-bench',
    version: '0.1.0',
    auditedAt: new Date().toISOString(),
    targetUrl,
    directBaseline: cleanDirect,
    summary: {
      totalTested,
      healthyCount,
      dirtyIpCount,
      datacenterCount,
      transparentLeakCount: leakCount,
      failOrBlockRatePct,
      avgScore,
      poolLatency: computePercentiles(allLatencies),
      invalidEntries: parsedList.invalid.length,
      duplicatesSkipped: parsedList.duplicatesSkipped,
      truncatedCount: parsedList.truncatedCount,
    },
    invalid: parsedList.invalid,
    results: proxyResults,
    recommendations: needsUpgrade
      ? {
          triggered: true,
          reason:
            dirtyIpCount > 0
              ? 'Detected dirty/flagged proxy IPs blocked while direct baseline passed.'
              : leakCount > 0
                ? 'Detected transparent proxy header leaks exposing origin IP.'
                : datacenterCount > 0
                  ? 'Detected datacenter/cloud ASNs inside your proxy list (high anti-bot risk).'
                  : `High proxy block/failure rate (${failOrBlockRatePct}%).`,
          disclosure: FTC_DISCLOSURE,
          alternatives: getRemediationAlternatives(),
        }
      : { triggered: false, disclosure: FTC_DISCLOSURE, alternatives: [] },
  };
}
