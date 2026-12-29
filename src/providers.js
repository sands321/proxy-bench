/**
 * Transparent 6-provider proxy & anti-bot unblocker comparison catalog.
 *
 * FTC Affiliate Disclosure:
 *   Only providers with explicit `isPartner: true` (ScraperAPI, Apify) use affiliate links.
 *   All other providers (Webshare, Bright Data, Oxylabs, IPRoyal) use clean official URLs.
 *   Cost sorting and recommendations are strictly objective and never pay-to-rank.
 */

export const VALID_PROXY_TYPES = Object.freeze(['residential', 'isp', 'datacenter', 'unlocker']);

export const FTC_DISCLOSURE =
  'FTC Affiliate Disclosure: Links marked (Partner Link) (ScraperAPI, Apify) are affiliate links that help fund maintenance of this MIT open-source tool at zero extra cost to you. All other links point to clean official vendor pages. Rankings and cost math are strictly objective.';

export const PROXY_PROVIDERS = Object.freeze([
  {
    id: 'webshare',
    name: 'Webshare',
    isPartner: false,
    url: 'https://www.webshare.io/',
    pricingUrl: 'https://www.webshare.io/pricing',
    minMonthlyUsd: 2.99,
    rates: {
      residential: 3.5,
      isp: 1.6,
      datacenter: 0.15,
      unlocker: null,
    },
    bestFor: 'Low-cost static datacenter/ISP & budget rotating residential pools (10 free test proxies)',
  },
  {
    id: 'iproyal',
    name: 'IPRoyal',
    isPartner: false,
    url: 'https://iproyal.com/residential-proxies/',
    pricingUrl: 'https://iproyal.com/pricing/',
    minMonthlyUsd: 7,
    rates: {
      residential: 3.5,
      isp: 2.4,
      datacenter: 1.39,
      unlocker: null,
    },
    bestFor: 'Pay-as-you-go non-expiring residential traffic for bursty QA & scraping jobs',
  },
  {
    id: 'oxylabs',
    name: 'Oxylabs',
    isPartner: false,
    url: 'https://oxylabs.io/products/residential-proxy-pool',
    pricingUrl: 'https://oxylabs.io/pricing',
    minMonthlyUsd: 49,
    rates: {
      residential: 4.0,
      isp: 2.0,
      datacenter: 1.2,
      unlocker: 2.8,
    },
    bestFor: 'High-purity residential ASN pool & predictable Web Scraper API for strict WAF targets',
  },
  {
    id: 'brightdata',
    name: 'Bright Data',
    isPartner: false,
    url: 'https://brightdata.com/products/residential-proxies',
    pricingUrl: 'https://brightdata.com/pricing/proxy-network',
    minMonthlyUsd: 0,
    rates: {
      residential: 5.04,
      isp: 1.8,
      datacenter: 0.6,
      unlocker: 1.5,
    },
    bestFor: 'True PAYG ($0 minimum) residential & flat-rate Web Unlocker for Cloudflare/DataDome',
  },
  {
    id: 'apify',
    name: 'Apify (Proxy + Actors)',
    isPartner: true,
    url: 'https://apify.com?fpr=i58xv4',
    pricingUrl: 'https://apify.com?fpr=i58xv4',
    minMonthlyUsd: 0,
    rates: {
      residential: 8.0,
      isp: null,
      datacenter: 1.0,
      unlocker: 4.5,
    },
    bestFor: '$5/mo free credit + zero-minimum residential proxy bundled with managed browser Actors',
  },
  {
    id: 'scraperapi',
    name: 'ScraperAPI (Managed Unlocker)',
    isPartner: true,
    url: 'https://www.scraperapi.com/?fp_ref=cheng-b117c2',
    pricingUrl: 'https://www.scraperapi.com/pricing?fp_ref=cheng-b117c2',
    minMonthlyUsd: 49,
    rates: {
      residential: null,
      isp: null,
      datacenter: 0.49,
      unlocker: 4.9,
    },
    bestFor: 'Zero proxy-pool babysitting — automatic IP rotation, retries, and header/anti-bot handling',
  },
]);

/**
 * Compare estimated monthly USD cost across proxy/unblocker providers.
 * - For residential/isp/datacenter: `volume` is GB/month (or static IP count for isp).
 * - For unlocker: `volume` is thousands of requests (e.g. 50 = 50K req/mo).
 */
export function compareProxyProviders({ type = 'residential', volume = 25 } = {}) {
  const normType = VALID_PROXY_TYPES.includes(type) ? type : 'residential';
  const rawVol = volume === undefined || volume === null || volume === '' ? 25 : Number(volume);
  const safeVol = Number.isFinite(rawVol) ? Math.max(1, Math.min(100_000, rawVol)) : 25;

  const ranked = PROXY_PROVIDERS.filter((p) => p.rates[normType] !== null)
    .map((p) => {
      const unitUsd = p.rates[normType];
      const usageUsd = Number((unitUsd * safeVol).toFixed(2));
      const effectiveMonthlyUsd = Number(Math.max(usageUsd, p.minMonthlyUsd).toFixed(2));
      return {
        id: p.id,
        name: p.name,
        type: normType,
        unitLabel: normType === 'unlocker' ? '$/1K req' : '$/GB',
        unitUsd,
        volume: safeVol,
        usageUsd,
        minMonthlyUsd: p.minMonthlyUsd,
        effectiveMonthlyUsd,
        isPartner: p.isPartner,
        url: p.url,
        pricingUrl: p.pricingUrl,
        bestFor: p.bestFor,
      };
    })
    .sort((a, b) => a.effectiveMonthlyUsd - b.effectiveMonthlyUsd || a.unitUsd - b.unitUsd);

  return {
    type: normType,
    volume: safeVol,
    unit: normType === 'unlocker' ? '1K requests/mo' : 'GB/mo',
    disclosure: FTC_DISCLOSURE,
    disclaimer: 'Published list estimates in USD; verify current volume tiers directly on each provider site.',
    providers: ranked,
  };
}

export function getRemediationAlternatives() {
  return [
    {
      id: 'scraperapi',
      name: 'ScraperAPI (Partner Link)',
      isPartner: true,
      url: 'https://www.scraperapi.com/?fp_ref=cheng-b117c2',
      reason: 'Managed rotation + automatic anti-bot retries when self-managed proxy pools get 403/429',
    },
    {
      id: 'apify',
      name: 'Apify Residential Proxy (Partner Link)',
      isPartner: true,
      url: 'https://apify.com?fpr=i58xv4',
      reason: '$0 minimum PAYG residential pool ($5 free credit) + managed browser fingerprint Actors',
    },
    {
      id: 'webshare',
      name: 'Webshare',
      isPartner: false,
      url: 'https://www.webshare.io/',
      reason: 'Low-cost rotating residential & static ISP proxy replacement (official link)',
    },
    {
      id: 'brightdata',
      name: 'Bright Data',
      isPartner: false,
      url: 'https://brightdata.com/products/residential-proxies',
      reason: 'PAYG residential ASN pool & flat-rate Web Unlocker for Cloudflare/DataDome (official link)',
    },
  ];
}
