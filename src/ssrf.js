/**
 * Strict SSRF & outbound IP/hostname defense for proxy-bench.
 * Blocks non-http(s) protocols, embedded target credentials, loopback, RFC1918,
 * CGNAT, cloud metadata (169.254.169.254 / fe80::), ULA, IPv4-mapped IPv6,
 * and local/internal hostnames by default.
 */

import dns from 'node:dns/promises';
import net from 'node:net';

export class SsrfError extends Error {
  constructor(message, code = 'SSRF_BLOCKED') {
    super(message);
    this.name = 'SsrfError';
    this.code = code;
  }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.home.arpa',
  '.corp',
  '.lan',
];

function parseNumericIpv4(host) {
  const s = String(host || '').trim();
  if (!s) return null;
  if (net.isIP(s) === 4) {
    return s.split('.').map(Number);
  }
  // Detect octal/hex/single-integer IPv4 bypass forms (e.g. 0x7f000001, 2130706433, 0177.0.0.1)
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(s)) {
    const val = Number(s);
    if (Number.isInteger(val) && val >= 0 && val <= 0xffffffff) {
      return [(val >>> 24) & 255, (val >>> 16) & 255, (val >>> 8) & 255, val & 255];
    }
  }
  if (/^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){1,3}$/i.test(s)) {
    const parts = s.split('.');
    const nums = parts.map((p) => {
      if (/^0x/i.test(p)) return parseInt(p, 16);
      if (/^0\d+$/.test(p)) return parseInt(p, 8);
      return parseInt(p, 10);
    });
    if (nums.some((n) => Number.isNaN(n) || n < 0)) return null;
    if (nums.length === 4 && nums.every((n) => n <= 255)) return nums;
    if (nums.length === 2 && nums[0] <= 255 && nums[1] <= 0xffffff) {
      return [nums[0], (nums[1] >>> 16) & 255, (nums[1] >>> 8) & 255, nums[1] & 255];
    }
    if (nums.length === 3 && nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) {
      return [nums[0], nums[1], (nums[2] >>> 8) & 255, nums[2] & 255];
    }
  }
  return null;
}

export function isBlockedIpv4Parts(parts) {
  if (!Array.isArray(parts) || parts.length !== 4) return true;
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark / Fake-IP
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function parseIpv6Groups(rawIp) {
  const clean = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!clean || net.isIP(clean) !== 6) return null;

  let norm = clean;
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.includes('.')) {
    const tail = clean.slice(lastColon + 1);
    const tailParts = parseNumericIpv4(tail);
    if (!tailParts) return null;
    const hi = ((tailParts[0] << 8) | tailParts[1]).toString(16);
    const lo = ((tailParts[2] << 8) | tailParts[3]).toString(16);
    norm = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = norm.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null;

  const g = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right].map((x) => parseInt(x, 16));
  if (g.length !== 8 || g.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return g;
}

const METADATA_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

export function isCloudMetadataTarget(rawHost) {
  const clean = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
  if (!clean) return false;
  if (METADATA_HOSTNAMES.has(clean) || clean.endsWith('.metadata.google.internal')) return true;

  const v4 = parseNumericIpv4(clean);
  if (v4) {
    // 169.254.0.0/16 covers AWS/GCP/Azure/DO/Oracle IMDS (169.254.169.254) and AWS ECS (169.254.170.2)
    return v4[0] === 169 && v4[1] === 254;
  }

  const g = parseIpv6Groups(clean);
  if (g) {
    // AWS IPv6 IMDSv2: fd00:ec2::254
    if (g[0] === 0xfd00 && g[1] === 0x0ec2 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 0x0254) {
      return true;
    }
    const embeddedV4IsLinkLocal = (hi, lo) => ((hi >>> 8) & 255) === 169 && (hi & 255) === 254 && lo >= 0;
    const zero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    // ::ffff:169.254.x.x (IPv4-mapped) & ::169.254.x.x (IPv4-compatible)
    if (zero5 && (g[5] === 0xffff || g[5] === 0) && embeddedV4IsLinkLocal(g[6], g[7])) return true;
    // 64:ff9b::169.254.x.x (NAT64) & 64:ff9b:1::169.254.x.x (RFC 8215 local NAT64)
    if (g[0] === 0x0064 && g[1] === 0xff9b && (g[2] === 0 || g[2] === 1) && g[3] === 0 && g[4] === 0 && g[5] === 0 && embeddedV4IsLinkLocal(g[6], g[7])) return true;
    // 2002:a9fe::/32 (6to4 carrying 169.254.x.x)
    if (g[0] === 0x2002 && g[1] === 0xa9fe) return true;
  }

  return false;
}

export function isBlockedIp(rawIp) {
  if (typeof rawIp !== 'string') return true;
  const clean = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '').toLowerCase();
  if (!clean) return true;

  const v4 = parseNumericIpv4(clean);
  if (v4) return isBlockedIpv4Parts(v4);

  const g = parseIpv6Groups(clean);
  if (!g) return true;

  const zero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  // ::, ::1, and deprecated IPv4-compatible ::/96 (e.g. ::127.0.0.1, ::169.254.169.254)
  if (zero5 && g[5] === 0) return true;
  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (zero5 && g[5] === 0xffff) {
    return isBlockedIpv4Parts([(g[6] >>> 8) & 255, g[6] & 255, (g[7] >>> 8) & 255, g[7] & 255]);
  }
  // 64:ff9b::/96 NAT64 well-known prefix
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return isBlockedIpv4Parts([(g[6] >>> 8) & 255, g[6] & 255, (g[7] >>> 8) & 255, g[7] & 255]);
  }
  // 64:ff9b:1::/48 RFC 8215 local-use NAT64
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) return true;
  // 100::/64 discard
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
  // 2001::/32 Teredo tunneling
  if (g[0] === 0x2001 && g[1] === 0x0000) return true;
  // 2001:db8::/32 documentation
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
  // 2002::/16 6to4 tunneling
  if (g[0] === 0x2002) return true;
  // fc00::/7 ULA (includes AWS IPv6 IMDS fd00:ec2::254)
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 link-local & fec0::/10 site-local
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 multicast
  if ((g[0] & 0xff00) === 0xff00) return true;

  return false;
}

export function isBlockedHostname(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return true;
  if (BLOCKED_HOSTNAMES.has(host)) return true;
  for (const sfx of BLOCKED_SUFFIXES) {
    if (host.endsWith(sfx)) return true;
  }
  if (parseNumericIpv4(host)) return isBlockedIp(host);
  if (net.isIP(host)) return isBlockedIp(host);
  return false;
}

export function validateTargetUrl(rawUrl, { allowPrivate = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new SsrfError('Target URL is required', 'INVALID_URL');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfError(`Invalid target URL: ${rawUrl}`, 'INVALID_URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfError(`Blocked protocol "${parsed.protocol}" (only http: and https: allowed)`, 'BLOCKED_PROTOCOL');
  }
  if (parsed.username || parsed.password) {
    throw new SsrfError('Embedded credentials in target URL are not allowed', 'BLOCKED_CREDENTIALS');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (isCloudMetadataTarget(hostname)) {
    throw new SsrfError(`Target host "${hostname}" is strictly blocked (cloud metadata)`, 'SSRF_BLOCKED_METADATA');
  }
  if (!allowPrivate && isBlockedHostname(hostname)) {
    throw new SsrfError(`Target host "${hostname}" is blocked (private/loopback/metadata range)`, 'SSRF_BLOCKED_HOST');
  }

  return {
    url: parsed,
    hostname,
    port: parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80,
  };
}

export function validateProxyHost(hostname, port, { allowPrivate = false } = {}) {
  const host = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || /\s/.test(host)) {
    throw new SsrfError('Invalid proxy hostname', 'INVALID_PROXY');
  }
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) {
    throw new SsrfError(`Invalid proxy port: ${port}`, 'INVALID_PROXY');
  }
  // Cloud metadata endpoint is ALWAYS blocked even with allowPrivate (all IPv4/hex/octal/int/IPv6/trailing-dot forms)
  if (isCloudMetadataTarget(host)) {
    throw new SsrfError(`Proxy host "${host}" is strictly blocked (cloud metadata)`, 'SSRF_BLOCKED_METADATA');
  }
  if (!allowPrivate && isBlockedHostname(host)) {
    throw new SsrfError(
      `Proxy host "${host}" is in a private/loopback range (pass --allow-private for local dev proxies)`,
      'SSRF_BLOCKED_PROXY_HOST'
    );
  }
  return { host, port: p };
}

export async function resolveAndValidateHost(hostname, { lookup, allowPrivate = false } = {}) {
  const clean = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (isCloudMetadataTarget(clean)) {
    throw new SsrfError(`Blocked cloud metadata target ${clean}`, 'SSRF_BLOCKED_METADATA');
  }
  if (net.isIP(clean)) {
    if (!allowPrivate && isBlockedIp(clean)) {
      throw new SsrfError(`Blocked non-public IP ${clean}`, 'SSRF_BLOCKED_IP');
    }
    return { ip: clean, family: net.isIP(clean) };
  }

  const doLookup = lookup || ((h) => dns.lookup(h, { all: true }));
  const records = await doLookup(clean);
  const list = Array.isArray(records) ? records : [records];
  if (!list.length) {
    throw new SsrfError(`DNS resolution returned no records for ${clean}`, 'DNS_FAILED');
  }

  for (const rec of list) {
    if (isCloudMetadataTarget(rec.address)) {
      throw new SsrfError(`DNS resolved ${clean} to blocked cloud metadata IP ${rec.address}`, 'SSRF_BLOCKED_METADATA');
    }
    if (!allowPrivate && isBlockedIp(rec.address)) {
      throw new SsrfError(`DNS resolved ${clean} to blocked non-public IP ${rec.address}`, 'SSRF_BLOCKED_DNS_IP');
    }
  }

  const first = list[0];
  return { ip: first.address, family: first.family || net.isIP(first.address) || 4 };
}
