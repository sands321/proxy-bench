/**
 * Terminal ANSI table & Markdown report formatters for proxy-bench.
 * Credentials are strictly redacted everywhere; Markdown output uses zero bold (**).
 */

function makeColors(enabled) {
  if (!enabled) {
    const id = (s) => s;
    return { bold: id, dim: id, red: id, green: id, yellow: id, cyan: id };
  }
  return {
    bold: (s) => `\x1b[1m${s}\x1b[0m`,
    dim: (s) => `\x1b[2m${s}\x1b[0m`,
    red: (s) => `\x1b[31m${s}\x1b[0m`,
    green: (s) => `\x1b[32m${s}\x1b[0m`,
    yellow: (s) => `\x1b[33m${s}\x1b[0m`,
    cyan: (s) => `\x1b[36m${s}\x1b[0m`,
  };
}

function pad(str, width) {
  const s = String(str);
  return s.length >= width ? s.slice(0, Math.max(1, width - 2)) + '… ' : s + ' '.repeat(width - s.length);
}

function fmtMs(v) {
  return v === null || v === undefined ? '—' : `${v}ms`;
}

function wrapText(str, maxLen = 104, indent = '  ') {
  const words = String(str || '').split(/\s+/);
  const out = [];
  let line = '';
  for (const w of words) {
    if (!line) {
      line = w;
    } else if (line.length + 1 + w.length <= maxLen) {
      line += ' ' + w;
    } else {
      out.push(line);
      line = indent + w;
    }
  }
  if (line) out.push(line);
  return out;
}

export function formatAuditText(report, { color = process.stdout.isTTY } = {}) {
  const c = makeColors(Boolean(color));
  const s = report.summary;
  const lines = [];

  lines.push('');
  lines.push(c.bold('proxy-bench v0.1.0') + c.dim(' — Residential Proxy Purity, Speed & WAF Block Audit'));
  lines.push(c.dim('─'.repeat(98)));
  lines.push(`Target:    ${report.targetUrl}`);

  if (report.directBaseline) {
    const db = report.directBaseline;
    const baseTxt = db.ok && !db.blocked
      ? c.green(`PASS HTTP ${db.status} (${fmtMs(db.totalMs)})`)
      : c.yellow(`BLOCKED/ERR HTTP ${db.status}${db.shields?.length ? ` [${db.shields.join(', ')}]` : ''}`);
    lines.push(`Direct:    ${baseTxt}`);
  }

  const scoreColor = s.avgScore >= 75 ? c.green : s.avgScore >= 50 ? c.yellow : c.red;
  lines.push(
    `Pool:      ${s.totalTested} tested | ${s.healthyCount} healthy | ${s.dirtyIpCount} dirty IP | ${s.datacenterCount} datacenter ASN | ${s.transparentLeakCount} leak | Avg Score ${scoreColor(`${s.avgScore}/100`)}`
  );
  lines.push('');

  lines.push(
    pad('Proxy (Redacted)', 39) +
      pad('Pass', 7) +
      pad('P50', 8) +
      pad('P95', 8) +
      pad('Leak', 13) +
      pad('ASN Type', 13) +
      pad('Score', 8) +
      'Attribution'
  );
  lines.push(c.dim('─'.repeat(114)));

  for (const r of report.results) {
    const passStr = `${r.passRatePct}%`;
    const scoreStr = `${r.score}/${r.grade}`;
    const asnTag =
      r.asn.classification === 'datacenter'
        ? 'datacenter'
        : r.asn.classification === 'residential_likely'
          ? 'residential*'
          : r.asn.classification;

    const attrLabel = r.diagnosis.attribution;
    const coloredAttr =
      attrLabel === 'clean_pass'
        ? c.green(attrLabel)
        : attrLabel === 'dirty_proxy_ip' || attrLabel === 'proxy_auth_failed' || attrLabel === 'proxy_dead_or_timeout'
          ? c.red(attrLabel)
          : c.yellow(attrLabel);

    lines.push(
      pad(r.proxy, 39) +
        pad(passStr, 7) +
        pad(fmtMs(r.latency.p50), 8) +
        pad(fmtMs(r.latency.p95), 8) +
        pad(r.leak.level, 13) +
        pad(asnTag, 13) +
        pad(scoreStr, 8) +
        coloredAttr
    );
  }

  if (report.invalid && report.invalid.length > 0) {
    lines.push('');
    lines.push(c.yellow(`Skipped ${report.invalid.length} invalid proxy line(s):`));
    for (const inv of report.invalid.slice(0, 5)) {
      lines.push(`  - line ${inv.line}: ${inv.error}`);
    }
  }

  if (report.recommendations?.triggered) {
    lines.push('');
    lines.push(c.bold('Remediation & Cleaner Pool Alternatives'));
    lines.push(c.yellow(`Finding: ${report.recommendations.reason}`));
    for (const alt of report.recommendations.alternatives) {
      lines.push(`  - ${pad(alt.name, 42)} ${alt.url}`);
      lines.push(c.dim(`    ${alt.reason}`));
    }
    for (const dLine of wrapText(`Disclosure: ${report.recommendations.disclosure}`, 108, '            ')) {
      lines.push(c.dim(dLine));
    }
  }

  lines.push('');
  lines.push(c.dim('Web proxy sanitizer & cost calculator: https://clydetools.com/tools/proxy-speed-test/ | Zero telemetry'));
  lines.push('');
  return lines.join('\n');
}

export function formatAuditMarkdown(report) {
  const s = report.summary;
  const lines = [];
  lines.push('# proxy-bench Report');
  lines.push('');
  lines.push(`- Target: \`${report.targetUrl}\``);
  if (report.directBaseline) {
    const db = report.directBaseline;
    lines.push(`- Direct Baseline: \`HTTP ${db.status}\` (${fmtMs(db.totalMs)}, blocked=${db.blocked})`);
  }
  lines.push(
    `- Pool Summary: \`${s.totalTested}\` tested, \`${s.healthyCount}\` healthy, \`${s.dirtyIpCount}\` dirty IP, \`${s.datacenterCount}\` datacenter ASN, \`${s.transparentLeakCount}\` transparent leak, avg score \`${s.avgScore}/100\``
  );
  lines.push('');
  lines.push('| Proxy (Redacted) | Pass | P50 | P95 | P99 | Leak | ASN Class | Score | Attribution |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');

  for (const r of report.results) {
    const safeProxy = String(r.proxy).replace(/\|/g, '\\|');
    lines.push(
      `| \`${safeProxy}\` | ${r.passRatePct}% | ${fmtMs(r.latency.p50)} | ${fmtMs(r.latency.p95)} | ${fmtMs(r.latency.p99)} | \`${r.leak.level}\` | \`${r.asn.classification}\` | \`${r.score}/${r.grade}\` | \`${r.diagnosis.attribution}\` |`
    );
  }

  if (report.recommendations?.triggered) {
    lines.push('');
    lines.push('## Cleaner Proxy & Unblocker Alternatives');
    lines.push('');
    lines.push(`> ${report.recommendations.disclosure}`);
    lines.push('');
    for (const alt of report.recommendations.alternatives) {
      lines.push(`- [${alt.name}](${alt.url}) — ${alt.reason}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
