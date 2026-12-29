(() => {
'use strict';

/**
 * Browser-local interactive engine for proxy-bench companion web page.
 * Zero network requests, zero credential uploads, XSS-safe DOM rendering.
 */

const DC_ASNS = {
  16509: 'Amazon AWS',
  14618: 'Amazon AWS',
  15169: 'Google Cloud',
  396982: 'Google Cloud',
  8075: 'Microsoft Azure',
  14061: 'DigitalOcean',
  24940: 'Hetzner Online',
  16276: 'OVHcloud',
  20473: 'Vultr / Choopa',
  63949: 'Akamai / Linode',
  31898: 'Oracle Cloud',
  13335: 'Cloudflare',
  45102: 'Alibaba Cloud',
  132203: 'Tencent Cloud',
  12876: 'Scaleway',
  51167: 'Contabo',
  9009: 'M247 Europe',
  212238: 'Datacamp / CDN77',
  60781: 'LeaseWeb NL',
  36352: 'ColoCrossing',
};

const RES_ASNS = {
  7922: 'Comcast Xfinity (US Residential)',
  7018: 'AT&T Residential / Mobility (US)',
  701: 'Verizon Fios (US Residential)',
  20115: 'Charter Spectrum (US Residential)',
  21928: 'T-Mobile USA (US Mobile)',
  3320: 'Deutsche Telekom (DE Residential)',
  2856: 'BT Consumer (UK Residential)',
  5089: 'Virgin Media (UK Residential)',
  3215: 'Orange France (FR Residential)',
  812: 'Rogers Cable (CA Residential)',
  4713: 'NTT Communications (JP ISP)',
  1221: 'Telstra (AU Residential)',
};

const DC_PATTERNS = /amazon|aws|google\s*cloud|azure|digitalocean|hetzner|ovh|vultr|choopa|linode|oracle\s*cloud|cloudflare|alibaba|tencent|scaleway|contabo|leaseweb|m247|datacamp|cdn77|hosting|datacenter|vps|colocation/i;
const RES_PATTERNS = /comcast|xfinity|verizon|at&t|charter|spectrum|t-mobile|telekom|vodafone|virgin\s*media|sky\s*uk|orange|rogers|bell\s*canada|telstra|broadband|fiber|residential/i;

const PROVIDERS = [
  {
    id: 'webshare',
    name: 'Webshare',
    isPartner: false,
    url: 'https://www.webshare.io/pricing',
    minMonthly: 2.99,
    rates: { residential: 3.5, isp: 1.6, datacenter: 0.15, unlocker: null },
  },
  {
    id: 'iproyal',
    name: 'IPRoyal',
    isPartner: false,
    url: 'https://iproyal.com/residential-proxies/',
    minMonthly: 7,
    rates: { residential: 3.5, isp: 2.4, datacenter: 1.39, unlocker: null },
  },
  {
    id: 'oxylabs',
    name: 'Oxylabs',
    isPartner: false,
    url: 'https://oxylabs.io/products/residential-proxy-pool',
    minMonthly: 49,
    rates: { residential: 4.0, isp: 2.0, datacenter: 1.2, unlocker: 2.8 },
  },
  {
    id: 'brightdata',
    name: 'Bright Data',
    isPartner: false,
    url: 'https://brightdata.com/products/residential-proxies',
    minMonthly: 0,
    rates: { residential: 5.04, isp: 1.8, datacenter: 0.6, unlocker: 1.5 },
  },
  {
    id: 'apify',
    name: 'Apify (Proxy + Actors)',
    isPartner: true,
    url: 'https://apify.com?fpr=i58xv4',
    minMonthly: 0,
    rates: { residential: 8.0, isp: null, datacenter: 1.0, unlocker: 4.5 },
  },
  {
    id: 'scraperapi',
    name: 'ScraperAPI (Unlocker)',
    isPartner: true,
    url: 'https://www.scraperapi.com/pricing?fp_ref=cheng-b117c2',
    minMonthly: 49,
    rates: { residential: null, isp: null, datacenter: 0.49, unlocker: 4.9 },
  },
];

const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  '127.0.0.1',
  '0.0.0.0',
  '169.254.169.254',
  '::1',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);
const UNSUPPORTED_SCHEMES = /^(socks4a?|socks5h?|ftp|file|javascript|data):\/\//i;
const LEAK_KEYS = ['x-forwarded-for', 'forwarded', 'via', 'x-real-ip', 'client-ip', 'proxy-connection', 'x-proxy-id'];

const state = {
  tier: 'residential',
  volume: 25,
  mcpTab: 'cursor',
};

// Lightweight non-cryptographic in-memory credential fingerprint (never rendered or exported)
function hashCredInMemory(str) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193);
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16)}_${(h2 >>> 0).toString(16)}`;
}

function parseNumericIpv4Web(s) {
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(s)) {
    const val = Number(s);
    if (Number.isInteger(val) && val >= 0 && val <= 0xffffffff) {
      return [(val >>> 24) & 255, (val >>> 16) & 255, (val >>> 8) & 255, val & 255];
    }
  }
  if (/^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){1,3}$/i.test(s)) {
    const parts = s.split('.').map((p) => (/^0x/i.test(p) ? parseInt(p, 16) : /^0\d+$/.test(p) ? parseInt(p, 8) : parseInt(p, 10)));
    if (parts.some((n) => Number.isNaN(n) || n < 0)) return null;
    if (parts.length === 4 && parts.every((n) => n <= 255)) return parts;
    if (parts.length === 2 && parts[0] <= 255 && parts[1] <= 0xffffff) {
      return [parts[0], (parts[1] >>> 16) & 255, (parts[1] >>> 8) & 255, parts[1] & 255];
    }
    if (parts.length === 3 && parts[0] <= 255 && parts[1] <= 255 && parts[2] <= 0xffff) {
      return [parts[0], parts[1], (parts[2] >>> 8) & 255, parts[2] & 255];
    }
  }
  return null;
}

function isBlockedIpv4Web(p) {
  const [a, b, c] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function isBlockedIpv6Web(clean) {
  if (!clean.includes(':')) return false;
  let norm = clean;
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.includes('.')) {
    const tailParts = parseNumericIpv4Web(clean.slice(lastColon + 1));
    if (!tailParts) return true;
    const hi = ((tailParts[0] << 8) | tailParts[1]).toString(16);
    const lo = ((tailParts[2] << 8) | tailParts[3]).toString(16);
    norm = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = norm.split('::');
  if (halves.length > 2) return true;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return true;
  const g = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right].map((x) => parseInt(x, 16));
  if (g.length !== 8 || g.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return true;

  const zero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  if (zero5 && g[5] === 0) return true; // ::, ::1, ::/96 IPv4-compatible
  if (zero5 && g[5] === 0xffff) return isBlockedIpv4Web([(g[6] >>> 8) & 255, g[6] & 255, (g[7] >>> 8) & 255, g[7] & 255]);
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return isBlockedIpv4Web([(g[6] >>> 8) & 255, g[6] & 255, (g[7] >>> 8) & 255, g[7] & 255]);
  }
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) return true; // RFC 8215 local NAT64
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // discard
  if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) return true; // Teredo / doc
  if (g[0] === 0x2002) return true; // 6to4
  if ((g[0] & 0xfe00) === 0xfc00) return true; // ULA (incl. fd00:ec2::254)
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true; // link/site-local
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  return false;
}

function isPrivateHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
  if (!h || BLOCKED_HOSTS.has(h)) return true;
  if (h.endsWith('.local') || h.endsWith('.localdomain') || h.endsWith('.internal') || h.endsWith('.localhost') || h.endsWith('.home.arpa') || h.endsWith('.lan') || h.endsWith('.corp')) return true;
  const v4 = parseNumericIpv4Web(h);
  if (v4) return isBlockedIpv4Web(v4);
  if (h.includes(':')) return isBlockedIpv6Web(h);
  return false;
}

function parseSingleProxy(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line || line.startsWith('#') || line.startsWith('//')) return { skip: true };
  if (UNSUPPORTED_SCHEMES.test(line)) {
    return { error: 'Unsupported scheme (HTTP/HTTPS only)' };
  }

  let protocol = 'http';
  let host = '';
  let port = 0;
  let hasAuth = false;
  let credFp = 'noauth';

  if (/^https?:\/\//i.test(line) || line.includes('@')) {
    const m = line.match(/^(https?):\/\//i);
    protocol = m && m[1].toLowerCase() === 'https' ? 'https' : 'http';
    const rest = m ? line.slice(m[0].length) : line;
    const slashIdx = rest.indexOf('/');
    const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const tail = slashIdx === -1 ? '' : rest.slice(slashIdx);
    if (!authority || (tail && tail !== '/')) return { error: 'Malformed proxy URL' };
    const lastAt = authority.lastIndexOf('@');
    const hostPort = lastAt === -1 ? authority : authority.slice(lastAt + 1);
    const authRaw = lastAt === -1 ? '' : authority.slice(0, lastAt);
    hasAuth = Boolean(authRaw);
    if (hasAuth) credFp = hashCredInMemory(authRaw);
    try {
      const u = new URL(`${protocol}://${hostPort}`);
      if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return { error: 'Malformed proxy URL' };
      host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      port = u.port ? Number(u.port) : protocol === 'https' ? 443 : 80;
    } catch {
      return { error: 'Malformed proxy URL' };
    }
  } else {
    const ipv6Match = line.match(/^\[([^\]]+)\]:(\d+)(?::([^:]+):(.+))?$/);
    if (ipv6Match) {
      host = ipv6Match[1].toLowerCase();
      port = Number(ipv6Match[2]);
      if (ipv6Match[3] || ipv6Match[4]) {
        hasAuth = true;
        credFp = hashCredInMemory(`${ipv6Match[3] || ''}:${ipv6Match[4] || ''}`);
      }
    } else {
      const parts = line.split(':');
      if (parts.length === 2) {
        host = parts[0].trim().toLowerCase();
        port = Number(parts[1].trim());
      } else if (parts.length >= 4) {
        host = parts[0].trim().toLowerCase();
        port = Number(parts[1].trim());
        hasAuth = Boolean(parts[2] || parts[3]);
        if (hasAuth) credFp = hashCredInMemory(`${parts[2]}:${parts.slice(3).join(':')}`);
      } else {
        return { error: 'Expected host:port or host:port:user:pass' };
      }
    }
  }

  if (!host || /\s/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { error: 'Invalid host or port' };
  }
  if (isPrivateHost(host)) {
    return { error: 'Private/loopback/metadata host blocked by SSRF guard' };
  }
  const displayHost = host.includes(':') ? `[${host}]` : host;
  const label = `${protocol}://${hasAuth ? '***@' : ''}${displayHost}:${port}`;
  return { ok: true, protocol, host, port, hasAuth, label, key: `${protocol}://${host}:${port}#${credFp}` };
}

function sanitizeShellTarget(raw) {
  const trimmed = String(raw || '').trim();
  try {
    const u = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'https://example.com';
    // Output is wrapped in POSIX single quotes; keep literal '&' for query strings while stripping quotes & shell metachars
    return u.toString().replace(/[`$"'\\;|<>()\r\n]/g, '');
  } catch {
    return 'https://example.com';
  }
}

function renderSanitizer() {
  const raw = document.getElementById('proxyInput').value;
  const lines = raw.split(/\r?\n/);
  const seen = new Set();
  const valid = [];
  let dup = 0;
  let invalid = 0;
  let authCount = 0;

  for (const l of lines) {
    const res = parseSingleProxy(l);
    if (res.skip) continue;
    if (!res.ok) {
      invalid += 1;
      continue;
    }
    if (seen.has(res.key)) {
      dup += 1;
      continue;
    }
    seen.add(res.key);
    if (res.hasAuth) authCount += 1;
    valid.push(res.label);
  }

  document.getElementById('kpiValid').textContent = String(valid.length);
  document.getElementById('kpiAuth').textContent = String(authCount);
  document.getElementById('kpiDup').textContent = String(dup);
  document.getElementById('kpiInvalid').textContent = String(invalid);

  document.getElementById('redactedOutput').textContent =
    valid.length > 0 ? valid.join('\n') : '# Paste proxies above to generate a credential-safe list';

  const safeTarget = sanitizeShellTarget(document.getElementById('targetInput').value);
  const runs = Math.max(1, Math.min(10, Number(document.getElementById('runsInput').value) || 3));
  document.getElementById('cliOutput').textContent =
    `npx proxy-bench-cli proxies.txt --target '${safeTarget}' --runs ${runs} --direct`;
}

function classifySingleEntry(line) {
  const s = String(line || '').trim();
  if (!s) return null;
  // Require explicit AS prefix (e.g. AS16509) OR a bare numeric ASN line (avoid matching "Building 16509 Corp")
  const explicitAsn = s.match(/\bAS(\d{1,10})\b/i);
  const pureNumeric = /^\d{1,10}$/.test(s) ? s : null;
  const num = explicitAsn ? Number(explicitAsn[1]) : pureNumeric ? Number(pureNumeric) : null;
  if (num && DC_ASNS[num]) {
    return { input: s, cls: 'dc', label: 'Datacenter / Cloud (High Risk)', detail: `AS${num} — ${DC_ASNS[num]}` };
  }
  if (num && RES_ASNS[num]) {
    return { input: s, cls: 'res', label: 'Consumer ISP (Residential Likely)', detail: `AS${num} — ${RES_ASNS[num]}` };
  }
  if (DC_PATTERNS.test(s)) {
    return { input: s, cls: 'dc', label: 'Datacenter / Cloud (Medium)', detail: 'Organization name matches hosting/cloud infrastructure' };
  }
  if (RES_PATTERNS.test(s)) {
    return { input: s, cls: 'res', label: 'Consumer ISP (Medium)', detail: 'Organization name matches residential broadband/mobile ISP' };
  }
  return { input: s, cls: 'unk', label: 'Unverified ASN / Org', detail: 'Not in curated table — verify live with npx proxy-bench-cli --check-ip' };
}

function renderPurityInspector() {
  const asnLines = document.getElementById('asnBatchInput').value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const container = document.getElementById('asnResults');
  container.textContent = '';

  for (const line of asnLines.slice(0, 30)) {
    const item = classifySingleEntry(line);
    if (!item) continue;
    const row = document.createElement('div');
    row.className = 'asn-row';

    const left = document.createElement('div');
    const code = document.createElement('code');
    code.textContent = item.input;
    const detail = document.createElement('div');
    detail.style.fontSize = '12px';
    detail.style.color = '#94a3b8';
    detail.textContent = item.detail;
    left.appendChild(code);
    left.appendChild(detail);

    const badge = document.createElement('span');
    badge.className = `badge ${item.cls}`;
    badge.textContent = item.label;

    row.appendChild(left);
    row.appendChild(badge);
    container.appendChild(row);
  }

  // Header leak check
  const hdrLines = document.getElementById('headerLeakInput').value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const leaked = [];
  for (const hl of hdrLines) {
    const idx = hl.indexOf(':');
    if (idx <= 0) continue;
    const key = hl.slice(0, idx).trim().toLowerCase();
    const val = hl.slice(idx + 1).trim();
    if (LEAK_KEYS.includes(key) && val) leaked.push(key);
  }

  const verdict = document.getElementById('leakVerdict');
  if (hdrLines.length === 0) {
    verdict.className = 'verdict-box';
    verdict.textContent = 'Paste echoed request headers above to check for X-Forwarded-For / Via transparent proxy leaks.';
  } else if (leaked.includes('x-forwarded-for') || leaked.includes('forwarded') || leaked.includes('x-real-ip')) {
    verdict.className = 'verdict-box bad';
    verdict.textContent = `TRANSPARENT / ORIGIN LEAK DETECTED: Forwarding headers (${leaked.join(', ')}) expose proxy chaining or client IP.`;
  } else if (leaked.length > 0) {
    verdict.className = 'verdict-box warn';
    verdict.textContent = `ANONYMOUS PROXY SIGNAL: Detected proxy header (${leaked.join(', ')}) — origin IP may be hidden, but WAFs recognize proxy traffic.`;
  } else {
    verdict.className = 'verdict-box good';
    verdict.textContent = 'ELITE HEADER POSTURE: Zero forwarding/Via proxy headers detected in the provided snippet.';
  }
}

function renderCostTable() {
  const vol = state.volume;
  const isUnlocker = state.tier === 'unlocker';
  document.getElementById('volumeLabel').textContent = isUnlocker ? 'Monthly Unblocked Requests (K)' : 'Monthly Bandwidth Volume';
  document.getElementById('volumeReadout').textContent = isUnlocker ? `${vol}K req / mo` : `${vol} GB / mo`;

  const rows = PROVIDERS.filter((p) => p.rates[state.tier] !== null)
    .map((p) => {
      const unit = p.rates[state.tier];
      const est = Math.max(unit * vol, p.minMonthly);
      return { ...p, unit, est };
    })
    .sort((a, b) => a.est - b.est || a.unit - b.unit);

  const tbody = document.getElementById('costTableBody');
  tbody.textContent = '';

  for (const r of rows) {
    const tr = document.createElement('tr');

    const tdName = document.createElement('td');
    tdName.textContent = r.name;

    const tdUnit = document.createElement('td');
    tdUnit.className = 'num';
    tdUnit.textContent = `$${r.unit.toFixed(2)}${isUnlocker ? '/1K' : '/GB'}`;

    const tdMin = document.createElement('td');
    tdMin.className = 'num';
    tdMin.textContent = `$${r.minMonthly}`;

    const tdEst = document.createElement('td');
    tdEst.className = 'num';
    tdEst.textContent = `$${r.est.toFixed(2)}`;

    const tdLink = document.createElement('td');
    const a = document.createElement('a');
    a.href = r.url;
    a.target = '_blank';
    a.rel = r.isPartner ? 'sponsored noopener noreferrer' : 'noopener noreferrer';
    a.textContent = r.isPartner ? 'Partner pricing (affiliate) →' : 'Official pricing →';
    tdLink.appendChild(a);

    tr.append(tdName, tdUnit, tdMin, tdEst, tdLink);
    tbody.appendChild(tr);
  }
}

function renderMcpSnippet() {
  const pre = document.getElementById('mcpSnippet');
  const btn = document.getElementById('btnCopyMcp');
  if (state.mcpTab === 'codex') {
    btn.textContent = 'Copy TOML';
    pre.textContent = `[mcp_servers.proxy-bench]\ncommand = "npx"\nargs = ["-y", "proxy-bench-cli", "--mcp"]`;
  } else {
    btn.textContent = 'Copy JSON';
    pre.textContent = JSON.stringify(
      {
        mcpServers: {
          'proxy-bench': {
            command: 'npx',
            args: ['-y', 'proxy-bench-cli', '--mcp'],
          },
        },
      },
      null,
      2
    );
  }
}

async function copyText(text, btn) {
  const prev = btn.textContent;
  let ok = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {}
  }
  if (!ok) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ok = Boolean(document.execCommand('copy'));
      document.body.removeChild(ta);
    } catch {}
  }
  btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
  setTimeout(() => { btn.textContent = prev; }, 1400);
}

// Wire events
document.getElementById('proxyInput').addEventListener('input', renderSanitizer);
document.getElementById('targetInput').addEventListener('input', renderSanitizer);
document.getElementById('runsInput').addEventListener('input', renderSanitizer);

document.getElementById('btnLoadSampleProxies').addEventListener('click', () => {
  document.getElementById('proxyInput').value = [
    '# Mixed real-world proxy formats (all credentials masked locally)',
    'http://demo_user:s3cr3tPass!@res-us.example.net:8000',
    'res-eu.example.net:9000:cust42:topSecretKey99',
    'https://proxy-isp.example.net:8443',
    '93.184.216.34:8080',
    '93.184.216.34:8080',
    'http://169.254.169.254:80',
  ].join('\n');
  renderSanitizer();
});

document.getElementById('btnClearProxies').addEventListener('click', () => {
  document.getElementById('proxyInput').value = '';
  renderSanitizer();
});

document.getElementById('btnCopyHeroCli').addEventListener('click', (e) => {
  copyText(document.getElementById('heroCli').textContent, e.currentTarget);
});
document.getElementById('btnCopyRedacted').addEventListener('click', (e) => {
  copyText(document.getElementById('redactedOutput').textContent, e.currentTarget);
});
document.getElementById('btnCopyGenCli').addEventListener('click', (e) => {
  copyText(document.getElementById('cliOutput').textContent, e.currentTarget);
});
document.getElementById('btnCopyMcp').addEventListener('click', (e) => {
  copyText(document.getElementById('mcpSnippet').textContent, e.currentTarget);
});

document.getElementById('asnBatchInput').addEventListener('input', renderPurityInspector);
document.getElementById('headerLeakInput').addEventListener('input', renderPurityInspector);

document.querySelectorAll('[data-asn-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const p = btn.dataset.asnPreset;
    if (p === 'aws') {
      document.getElementById('asnBatchInput').value = 'AS16509\nAmazon AWS US-East';
      document.getElementById('headerLeakInput').value = 'User-Agent: Mozilla/5.0\nAccept: text/html';
    } else if (p === 'hetzner') {
      document.getElementById('asnBatchInput').value = 'AS24940\nHetzner Online GmbH';
      document.getElementById('headerLeakInput').value = 'User-Agent: Mozilla/5.0\nVia: 1.1 proxy-de-04';
    } else if (p === 'comcast') {
      document.getElementById('asnBatchInput').value = 'AS7922\nAS3320';
      document.getElementById('headerLeakInput').value = 'User-Agent: Mozilla/5.0\nAccept-Language: en-US';
    } else if (p === 'leak') {
      document.getElementById('asnBatchInput').value = 'AS9009\nM247 Europe';
      document.getElementById('headerLeakInput').value = 'X-Forwarded-For: 198.51.100.42\nVia: 1.1 tinyproxy';
    }
    renderPurityInspector();
  });
});

document.querySelectorAll('[data-tier]').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.tier = btn.dataset.tier;
    document.querySelectorAll('[data-tier]').forEach((b) => b.classList.toggle('active', b === btn));
    renderCostTable();
  });
});

document.getElementById('volumeSlider').addEventListener('input', (e) => {
  state.volume = Number(e.target.value);
  renderCostTable();
});

document.querySelectorAll('[data-mcp-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.mcpTab = btn.dataset.mcpTab;
    document.querySelectorAll('[data-mcp-tab]').forEach((b) => b.classList.toggle('active', b === btn));
    renderMcpSnippet();
  });
});

// Boot with useful sample state
document.getElementById('asnBatchInput').value = 'AS16509\nAS24940\nAS7922';
document.getElementById('headerLeakInput').value = 'User-Agent: Mozilla/5.0\nX-Forwarded-For: 198.51.100.42';
renderSanitizer();
renderPurityInspector();
renderCostTable();
renderMcpSnippet();
})();
