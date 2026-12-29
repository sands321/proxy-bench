/**
 * Permanent adversarial Playwright E2E suite for proxy-bench companion Web tool.
 * Runs via file:// on Desktop (1440x900) and Mobile (390x844), verifying:
 * - Zero console errors, page errors, external network requests, and horizontal overflow
 * - Distinct rotating-session credentials on same host:port NOT falsely deduped
 * - IPv6 loopback/ULA/link-local/IPv4-mapped/metadata.goog SSRF blocked in sanitizer
 * - Legitimate URL query strings (&) preserved in single-quoted CLI output while blocking shell breakout
 * - IPv4 / non-ASN numbers in ASN inspector never hallucinate false ASN matches
 * - Clipboard Copy succeeds even on file:// origin (shows Copied ✓)
 * - Exact cost math across all 4 tiers & strict FTC rel="sponsored" discipline
 * - Optional screenshot capture to QA_SHOT_DIR (zero-EXIF <=1200px JPG via ffmpeg)
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HTML_PATH = path.resolve(__dirname, '../../web/index.html');
const SHOT_DIR = process.env.QA_SHOT_DIR || '';

function stripJpgMetadata(filePath) {
  const b = fs.readFileSync(filePath);
  const out = [0xff, 0xd8];
  let pos = 2;
  while (pos < b.length) {
    if (b[pos] !== 0xff) break;
    const m = b[pos + 1];
    if (m === 0xda) {
      for (let i = pos; i < b.length; i++) out.push(b[i]);
      break;
    }
    if (m === 0xd8 || m === 0xd9 || (m >= 0xd0 && m <= 0xd7)) {
      out.push(b[pos], b[pos + 1]);
      pos += 2;
      continue;
    }
    const sl = (b[pos + 2] << 8) | b[pos + 3];
    if (!(m === 0xfe || (m >= 0xe1 && m <= 0xef))) {
      for (let i = pos; i < pos + 2 + sl; i++) out.push(b[i]);
    }
    pos += 2 + sl;
  }
  fs.writeFileSync(filePath, Buffer.from(out));
}

async function saveShot(page, name) {
  if (!SHOT_DIR) return;
  fs.mkdirSync(SHOT_DIR, { recursive: true });
  const tmpPng = path.join(SHOT_DIR, `${name}.tmp.png`);
  const dstJpg = path.join(SHOT_DIR, `${name}.jpg`);
  await page.screenshot({ path: tmpPng, fullPage: false });
  execFileSync('ffmpeg', [
    '-loglevel', 'error', '-y', '-i', tmpPng,
    '-vf', "scale='min(1200,iw)':'min(1200,ih)':force_original_aspect_ratio=decrease",
    '-q:v', '4', '-map_metadata', '-1', '-f', 'image2', dstJpg,
  ]);
  fs.unlinkSync(tmpPng);
  stripJpgMetadata(dstJpg);
  console.log(`QA_WEB_SHOT ${name}.jpg ${fs.statSync(dstJpg).size}`);
}

const findings = [];

async function runAdversarialViewport(browser, tag, viewport) {
  const ctx = await browser.newContext({ viewport });
  const page = await ctx.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  const externalReqs = [];

  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
  page.on('pageerror', (e) => pageErrors.push(String(e)));
  await page.route('**/*', (route) => {
    const u = route.request().url();
    if (u.startsWith('file://') || u.startsWith('data:') || u.startsWith('blob:')) return route.continue();
    externalReqs.push(u);
    return route.abort();
  });

  await page.goto(`file://${HTML_PATH}`, { waitUntil: 'load' });
  await page.waitForTimeout(150);

  const overflow = await page.evaluate(() => ({
    sw: document.documentElement.scrollWidth,
    iw: window.innerWidth,
  }));
  if (overflow.sw > overflow.iw) {
    findings.push(`[${tag}] Horizontal overflow: scrollWidth=${overflow.sw} > innerWidth=${overflow.iw}`);
  }

  // Capture initial top views
  await page.click('#btnLoadSampleProxies');
  await page.waitForTimeout(100);
  if (tag === 'desktop_1440') {
    await saveShot(page, '01_desktop_1440_top');
    await page.locator('#secCost').scrollIntoViewIfNeeded();
    await page.waitForTimeout(120);
    await saveShot(page, '02_desktop_1440_cost_mcp');
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    await page.waitForTimeout(120);
    await saveShot(page, '07_desktop_1440_mcp_footer');
    await page.evaluate(() => window.scrollTo(0, 0));
  } else {
    await saveShot(page, '03_mobile_390_top');
    await page.locator('#parserKpis').scrollIntoViewIfNeeded();
    await page.waitForTimeout(120);
    await saveShot(page, '04_mobile_390_sanitizer');
    await page.locator('#secPurity').scrollIntoViewIfNeeded();
    await page.waitForTimeout(120);
    await saveShot(page, '05_mobile_390_purity');
    await page.locator('#secCost').scrollIntoViewIfNeeded();
    await page.waitForTimeout(120);
    await saveShot(page, '06_mobile_390_cost_mcp');
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    await page.waitForTimeout(120);
    await saveShot(page, '08_mobile_390_table_mcp');
    await page.evaluate(() => window.scrollTo(0, 0));
  }

  // 1) Adversarial: Distinct session creds on same host:port MUST NOT be falsely collapsed as duplicate
  await page.fill('#proxyInput', [
    'http://user-session-1:passA@gate.smartproxy.example:7000',
    'http://user-session-2:passB@gate.smartproxy.example:7000',
    'http://user-session-1:passA@gate.smartproxy.example:7000',
  ].join('\n'));
  const validSess = await page.locator('#kpiValid').innerText();
  const dupSess = await page.locator('#kpiDup').innerText();
  const redSess = await page.locator('#redactedOutput').innerText();
  if (redSess.includes('passA') || redSess.includes('passB') || redSess.includes('user-session-1')) {
    findings.push(`[${tag}] Credential leaked in rotating session redaction`);
  }
  if (validSess !== '2' || dupSess !== '1') {
    findings.push(`[${tag}] Rotating session proxies falsely deduped: valid=${validSess} (expected 2), dup=${dupSess} (expected 1)`);
  }

  // 2) Adversarial: IPv6 private/metadata & metadata.goog SSRF bypasses in Web sanitizer
  const ssrfInputs = [
    'http://[::ffff:127.0.0.1]:8080',
    'http://[::ffff:169.254.169.254]:80',
    'http://[fe80::1]:8080',
    'http://[fc00::1]:8080',
    'http://[fd00:ec2::254]:80',
    'http://metadata.goog:80',
    'http://0x7f000001:8080',
    '[::1]:8080',
  ];
  await page.fill('#proxyInput', ssrfInputs.join('\n'));
  const ssrfValid = await page.locator('#kpiValid').innerText();
  const ssrfInvalid = await page.locator('#kpiInvalid').innerText();
  const ssrfOut = await page.locator('#redactedOutput').innerText();
  if (ssrfValid !== '0' || ssrfInvalid !== String(ssrfInputs.length)) {
    findings.push(`[${tag}] Web sanitizer SSRF bypass: valid=${ssrfValid}, invalid=${ssrfInvalid}/${ssrfInputs.length}, leaked=${ssrfOut.replace(/\n/g, ' | ')}`);
  }

  // 3) Adversarial: Query string '&' preservation + single-quote breakout prevention
  await page.fill('#targetInput', "https://shop.example.com/search?q=shoes&page=2'$(id)");
  const cliOut = await page.locator('#cliOutput').innerText();
  if (!cliOut.includes('q=shoes&page=2')) {
    findings.push(`[${tag}] Legitimate query param '&' was stripped from CLI command: ${cliOut}`);
  }
  if (cliOut.includes("'$(id)") || cliOut.includes("''")) {
    findings.push(`[${tag}] Single-quote shell breakout remained in CLI command: ${cliOut}`);
  }

  // 4) Adversarial: Non-ASN bare numbers (street/building/order numbers) must NOT hallucinate ASN matches
  await page.fill('#asnBatchInput', 'Building 16509 Corp\nOrder 13335 Logistics\nStudio 701 Creative');
  const asnText = await page.locator('#asnResults').innerText();
  if (/Amazon AWS|Cloudflare|Verizon/i.test(asnText)) {
    findings.push(`[${tag}] ASN inspector falsely matched bare digits in org text as ASN: ${asnText.replace(/\n/g, ' | ')}`);
  }

  // 5) Adversarial: Copy button on file:// origin should copy & show 'Copied ✓' (not 'Ready')
  await page.click('#btnCopyHeroCli');
  await page.waitForTimeout(80);
  const copyLabel = await page.locator('#btnCopyHeroCli').innerText();
  if (!copyLabel.includes('Copied')) {
    findings.push(`[${tag}] Copy CLI on file:// failed to copy (button label='${copyLabel}', missing execCommand fallback)`);
  }

  // 6) Verify all 4 tiers cost math & FTC rel="sponsored" at boundary volume=1 and volume=500
  for (const tier of ['residential', 'isp', 'datacenter', 'unlocker']) {
    await page.click(`[data-tier="${tier}"]`);
    for (const vol of [1, 500]) {
      await page.locator('#volumeSlider').evaluate((el, v) => {
        el.value = String(v);
        el.dispatchEvent(new Event('input', { bubbles: true }));
      }, vol);
      const rows = await page.evaluate(() =>
        Array.from(document.querySelectorAll('#costTableBody tr')).map((tr) => {
          const tds = tr.querySelectorAll('td');
          const a = tds[4].querySelector('a');
          return {
            name: tds[0].textContent,
            unit: parseFloat((tds[1].textContent.match(/\$([0-9.]+)/) || [])[1]),
            min: parseFloat((tds[2].textContent.match(/\$([0-9.]+)/) || [])[1]),
            est: parseFloat((tds[3].textContent.match(/\$([0-9.]+)/) || [])[1]),
            href: a.href,
            rel: a.rel,
          };
        })
      );
      if (rows.length < 2) findings.push(`[${tag}] Tier ${tier} returned <2 rows`);
      for (let i = 0; i < rows.length; i++) {
        const expected = Number(Math.max(rows[i].unit * vol, rows[i].min).toFixed(2));
        if (Math.abs(rows[i].est - expected) > 0.01) {
          findings.push(`[${tag}] Cost math mismatch on ${tier} vol=${vol} ${rows[i].name}: got ${rows[i].est} expected ${expected}`);
        }
        if (i > 0 && rows[i - 1].est > rows[i].est + 0.001) {
          findings.push(`[${tag}] Tier ${tier} vol=${vol} not sorted ascending`);
        }
        const isPartner = rows[i].href.includes('fp_ref=cheng-b117c2') || rows[i].href.includes('fpr=i58xv4');
        if (isPartner && !rows[i].rel.includes('sponsored')) {
          findings.push(`[${tag}] Partner link missing rel="sponsored": ${rows[i].href}`);
        }
        if (!isPartner && rows[i].rel.includes('sponsored')) {
          findings.push(`[${tag}] Official link wrongly marked sponsored: ${rows[i].href}`);
        }
      }
    }
  }

  if (consoleErrors.length || pageErrors.length || externalReqs.length) {
    findings.push(`[${tag}] Runtime/network errors: ${JSON.stringify({ consoleErrors, pageErrors, externalReqs })}`);
  }

  await ctx.close();
}

const browser = await chromium.launch();
try {
  await runAdversarialViewport(browser, 'desktop_1440', { width: 1440, height: 900 });
  await runAdversarialViewport(browser, 'mobile_390', { width: 390, height: 844 });
} finally {
  await browser.close();
}

if (findings.length > 0) {
  console.error('QA_PROXY_BENCH_WEB_FINDINGS:\n' + findings.map((f) => '  - ' + f).join('\n'));
  process.exit(1);
}
console.log('QA_PROXY_BENCH_WEB_E2E_ALL_PASS');
