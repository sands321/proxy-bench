/**
 * Offline Datacenter / Cloud / ISP / Residential ASN & Organization Purity Classifier
 * + optional free public RDAP lookup (zero API keys, honest confidence tiers).
 */

import net from 'node:net';
import { isBlockedIp } from './ssrf.js';

export const DATACENTER_ASNS = Object.freeze({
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
  37963: 'Alibaba Cloud',
  132203: 'Tencent Cloud',
  45090: 'Tencent Cloud',
  12876: 'Scaleway / Online S.A.S.',
  51167: 'Contabo',
  9009: 'M247 Europe',
  212238: 'Datacamp / CDN77',
  60068: 'Datacamp / CDN77',
  60781: 'LeaseWeb NL',
  28753: 'LeaseWeb DE',
  16265: 'LeaseWeb',
  36352: 'ColoCrossing',
  46562: 'Performive / Total Server Solutions',
  20940: 'Akamai Technologies',
  54113: 'Fastly',
  19551: 'Imperva / Incapsula',
  40509: 'Fly.io',
  47583: 'Hostinger',
  197695: 'REG.RU Hosting',
  29802: 'HVC / Hostwinds',
  398101: 'GoDaddy',
  26496: 'GoDaddy',
  32244: 'Liquid Web',
  36351: 'IBM SoftLayer',
  174: 'Cogent Communications (Transit/DC)',
  6939: 'Hurricane Electric (Transit/DC)',
  53667: 'FranTech / BuyVM',
  202425: 'IP Volume',
  49981: 'WorldStream',
  21859: 'Zenlayer',
  395954: 'LeaseWeb US',
  24961: 'myLoc managed IT',
  136787: 'Tefincom / Packethub',
  206092: 'Internet Utilities / Packethub',
  8100: 'QuadraNet',
  40676: 'Psychz Networks',
  25820: 'IT7 Networks',
  62567: 'DigitalOcean',
  55286: 'B2 Net Solutions',
});

export const RESIDENTIAL_ISP_ASNS = Object.freeze({
  7922: 'Comcast Xfinity (US Residential)',
  7018: 'AT&T Residential / Mobility (US)',
  701: 'Verizon Fios (US Residential)',
  22394: 'Verizon Wireless (US Mobile)',
  20115: 'Charter Spectrum (US Residential)',
  21928: 'T-Mobile USA (US Mobile)',
  22773: 'Cox Communications (US Residential)',
  209: 'CenturyLink / Lumen (US Residential)',
  5650: 'Frontier Communications (US Residential)',
  6128: 'Optimum / Altice (US Residential)',
  3320: 'Deutsche Telekom (DE Residential)',
  3209: 'Vodafone Germany (DE Residential)',
  2856: 'BT Consumer (UK Residential)',
  5089: 'Virgin Media (UK Residential)',
  5607: 'Sky Broadband (UK Residential)',
  3215: 'Orange France (FR Residential)',
  12322: 'Free SAS (FR Residential)',
  15557: 'SFR (FR Residential)',
  3269: 'Telecom Italia (IT Residential)',
  3352: 'Telefonica Spain (ES Residential)',
  4713: 'NTT Communications (JP ISP)',
  17676: 'SoftBank BB (JP Residential)',
  812: 'Rogers Cable (CA Residential)',
  577: 'Bell Canada (CA Residential)',
  852: 'TELUS (CA Residential)',
  1221: 'Telstra (AU Residential)',
  4764: 'Aussie Broadband (AU Residential)',
  4134: 'China Telecom (CN ISP)',
  4837: 'China Unicom (CN ISP)',
  9808: 'China Mobile (CN Mobile)',
});

const DC_ORG_KEYWORDS = [
  /\bamazon\b|\baws\b/i,
  /\bgoogle\s*(cloud|llc)\b/i,
  /\bmicrosoft\b|\bazure\b/i,
  /\bdigitalocean\b/i,
  /\bhetzner\b/i,
  /\bovh\b/i,
  /\bvultr\b|\bchoopa\b/i,
  /\blinode\b|\bakamai\b/i,
  /\boracle\s*cloud\b/i,
  /\bcloudflare\b/i,
  /\balibaba\b|\baliyun\b|\btencent\b/i,
  /\bscaleway\b|\bcontabo\b|\bleaseweb\b|\bm247\b|\bdatacamp\b|\bcdn77\b/i,
  /\bcolocrossing\b|\bquadranet\b|\bpsychz\b|\bhostinger\b|\bhostwinds\b|\bbuyvm\b/i,
  /\bfastly\b|\bimperva\b|\bincapsula\b|\bfly\.io\b|\bzenlayer\b|\bpackethub\b/i,
  /\bhosting\b|\bdatacenter\b|\bdata\s*center\b|\bserver\s*(solutions|hosting)\b|\bvps\b|\bcloud\s*servers?\b|\bcolocation\b/i,
];

const RESIDENTIAL_ORG_KEYWORDS = [
  /\bcomcast\b|\bxfinity\b|\bverizon\b|\bat&t\b|\bcharter\b|\bspectrum\b|\bt-mobile\b|\bcox\s*comm/i,
  /\bdeutsche\s*telekom\b|\bvodafone\b|\bvirgin\s*media\b|\bsky\s*uk\b|\borange\s*s\.a\b|\btelecom\s*italia\b/i,
  /\brogers\b|\bbell\s*canada\b|\btelus\b|\btelstra\b|\bntt\b|\bsoftbank\b|\bbroadband\b|\bfiber\b|\bcable\b|\bwireless\b|\bmobile\b|\bresidential\b/i,
];

export function normalizeAsn(rawAsn) {
  if (rawAsn === null || rawAsn === undefined || rawAsn === '') return null;
  const s = String(rawAsn).trim().toUpperCase().replace(/^AS/, '');
  if (!/^\d{1,10}$/.test(s)) return null;
  const num = Number(s);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

export function classifyAsnAndOrg({ asn = null, org = '', ip = '' } = {}) {
  const asnNum = normalizeAsn(asn);
  const orgText = String(org || '').trim();
  const signals = [];

  if (ip && net.isIP(ip) && isBlockedIp(ip)) {
    return {
      ip,
      asn: asnNum ? `AS${asnNum}` : null,
      org: orgText || 'Private / Non-Public Range',
      classification: 'non_public',
      confidence: 'high',
      providerMatch: 'Private/Loopback/Reserved',
      riskSignals: ['Exit IP falls in private, loopback, or reserved non-public space'],
    };
  }

  if (asnNum && DATACENTER_ASNS[asnNum]) {
    signals.push(`Matched known cloud/datacenter ASN AS${asnNum} (${DATACENTER_ASNS[asnNum]})`);
    return {
      ip: ip || null,
      asn: `AS${asnNum}`,
      org: orgText || DATACENTER_ASNS[asnNum],
      classification: 'datacenter',
      confidence: 'high',
      providerMatch: DATACENTER_ASNS[asnNum],
      riskSignals: signals,
    };
  }

  if (asnNum && RESIDENTIAL_ISP_ASNS[asnNum]) {
    return {
      ip: ip || null,
      asn: `AS${asnNum}`,
      org: orgText || RESIDENTIAL_ISP_ASNS[asnNum],
      classification: 'residential_likely',
      confidence: 'medium',
      providerMatch: RESIDENTIAL_ISP_ASNS[asnNum],
      riskSignals: ['ASN matches consumer ISP — note residential IPs can still be flagged if over-shared'],
    };
  }

  if (orgText) {
    for (const re of DC_ORG_KEYWORDS) {
      if (re.test(orgText)) {
        signals.push(`Organization name matches cloud/hosting pattern (${re.source.slice(0, 32)})`);
        return {
          ip: ip || null,
          asn: asnNum ? `AS${asnNum}` : null,
          org: orgText,
          classification: 'datacenter',
          confidence: 'medium',
          providerMatch: orgText,
          riskSignals: signals,
        };
      }
    }
    for (const re of RESIDENTIAL_ORG_KEYWORDS) {
      if (re.test(orgText)) {
        return {
          ip: ip || null,
          asn: asnNum ? `AS${asnNum}` : null,
          org: orgText,
          classification: 'residential_likely',
          confidence: 'medium',
          providerMatch: orgText,
          riskSignals: ['Organization matches consumer ISP/broadband carrier'],
        };
      }
    }
  }

  return {
    ip: ip || null,
    asn: asnNum ? `AS${asnNum}` : null,
    org: orgText || null,
    classification: 'unknown',
    confidence: 'low',
    providerMatch: null,
    riskSignals: ['ASN/org not in curated datacenter or consumer ISP table (treat as unverified)'],
  };
}

/**
 * Optional zero-key public RDAP lookup for an IP address (strictly public IPs only).
 * Falls back cleanly to unknown on timeout/rate-limit without failing the benchmark.
 */
export async function lookupIpRdap(ip, { fetchImpl = globalThis.fetch, timeoutMs = 4000 } = {}) {
  const cleanIp = String(ip || '').trim();
  if (!net.isIP(cleanIp) || isBlockedIp(cleanIp)) {
    return classifyAsnAndOrg({ ip: cleanIp });
  }
  if (typeof fetchImpl !== 'function') {
    return classifyAsnAndOrg({ ip: cleanIp });
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`https://rdap.arin.net/registry/ip/${encodeURIComponent(cleanIp)}`, {
      headers: { Accept: 'application/rdap+json, application/json' },
      signal: controller.signal,
    });
    if (!res.ok) {
      return classifyAsnAndOrg({ ip: cleanIp });
    }
    const data = await res.json();
    const orgParts = [];
    if (typeof data.name === 'string' && data.name.trim()) orgParts.push(data.name.trim());
    if (Array.isArray(data.entities)) {
      for (const ent of data.entities) {
        const vcard = Array.isArray(ent.vcardArray) ? ent.vcardArray[1] : null;
        if (Array.isArray(vcard)) {
          for (const row of vcard) {
            if (Array.isArray(row) && row[0] === 'fn' && typeof row[3] === 'string' && row[3].trim()) {
              orgParts.push(row[3].trim());
            }
          }
        }
      }
    }
    const org = Array.from(new Set(orgParts)).join(' / ');
    let asn = null;
    if (Array.isArray(data.arin_originas0_originautnums) && data.arin_originas0_originautnums.length > 0) {
      asn = data.arin_originas0_originautnums[0];
    }
    const classified = classifyAsnAndOrg({ asn, org, ip: cleanIp });
    return {
      ...classified,
      country: typeof data.country === 'string' ? data.country : null,
      source: 'rdap',
    };
  } catch {
    return classifyAsnAndOrg({ ip: cleanIp });
  } finally {
    clearTimeout(timer);
  }
}
