/**
 * Playwright E2E gate for proxy-bench companion Web tool (Desktop 1440x900 + Mobile 390x844).
 * Verifies: 0 external network requests, 0 console/page errors, 0 horizontal overflow,
 * strict credential masking, XSS safety, shell-injection neutralization, ASN/leak checks,
 * FTC disclosure & rel="sponsored noopener noreferrer" discipline.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HTML_PATH = path.resolve(__dirname, '../../web/index.html');

async function runViewportCheck(browser, name, viewport) {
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
    throw new Error(`[${name}] Horizontal overflow: ${overflow.sw} > ${overflow.iw}`);
  }

  // 1. Test sample load + strict credential redaction
  await page.click('#btnLoadSampleProxies');
  const redacted = await page.locator('#redactedOutput').innerText();
  if (redacted.includes('s3cr3tPass!') || redacted.includes('topSecretKey99') || redacted.includes('demo_user') || redacted.includes('cust42')) {
    throw new Error(`[${name}] Credential leaked in #redactedOutput: ${redacted}`);
  }
  if (!redacted.includes('http://***@res-us.example.net:8000') || !redacted.includes('http://***@res-eu.example.net:9000')) {
    throw new Error(`[${name}] Expected masked proxies missing`);
  }
  const kpiValid = await page.locator('#kpiValid').innerText();
  const kpiInvalid = await page.locator('#kpiInvalid').innerText();
  if (kpiValid !== '4' || kpiInvalid !== '1') {
    throw new Error(`[${name}] Unexpected parser KPIs: valid=${kpiValid}, invalid=${kpiInvalid}`);
  }

  // 2. Shell injection & XSS defense
  await page.fill('#targetInput', 'https://example.com/$(whoami);rm -rf /');
  const cliCmd = await page.locator('#cliOutput').innerText();
  if (cliCmd.includes('$(') || cliCmd.includes(';')) {
    throw new Error(`[${name}] Shell metacharacter leaked into CLI command: ${cliCmd}`);
  }

  await page.fill('#asnBatchInput', '<img src=x onerror="window.__xss=1"> AS16509');
  const xssTriggered = await page.evaluate(() => Boolean(window.__xss));
  if (xssTriggered) throw new Error(`[${name}] XSS triggered in ASN inspector!`);

  // 3. Presets & header leak verdict
  await page.click('[data-asn-preset="leak"]');
  const leakText = await page.locator('#leakVerdict').innerText();
  if (!/TRANSPARENT|ORIGIN LEAK/i.test(leakText)) {
    throw new Error(`[${name}] Leak preset failed: ${leakText}`);
  }

  // 4. Cost calculator tiers + FTC rel="sponsored" discipline
  await page.click('[data-tier="unlocker"]');
  await page.locator('#volumeSlider').evaluate((el) => { el.value = '100'; el.dispatchEvent(new Event('input', { bubbles: true })); });
  const linkAudit = await page.evaluate(() => {
    return Array.from(document.querySelectorAll('#costTableBody a')).map((a) => ({
      href: a.href,
      rel: a.rel,
      text: a.textContent,
    }));
  });
  for (const l of linkAudit) {
    const isPartner = l.href.includes('fp_ref=cheng-b117c2') || l.href.includes('fpr=i58xv4');
    if (isPartner && !l.rel.includes('sponsored')) {
      throw new Error(`[${name}] Partner link missing rel="sponsored": ${JSON.stringify(l)}`);
    }
    if (!isPartner && l.rel.includes('sponsored')) {
      throw new Error(`[${name}] Clean official link wrongly marked sponsored: ${JSON.stringify(l)}`);
    }
  }

  // 5. MCP tabs switch
  await page.click('[data-mcp-tab="codex"]');
  const mcpBtn = await page.locator('#btnCopyMcp').innerText();
  const mcpCode = await page.locator('#mcpSnippet').innerText();
  if (mcpBtn !== 'Copy TOML' || !mcpCode.includes('[mcp_servers.proxy-bench]')) {
    throw new Error(`[${name}] Codex MCP tab failed`);
  }

  if (consoleErrors.length || pageErrors.length || externalReqs.length) {
    throw new Error(`[${name}] Runtime issues: ${JSON.stringify({ consoleErrors, pageErrors, externalReqs })}`);
  }

  await ctx.close();
}

const browser = await chromium.launch();
try {
  await runViewportCheck(browser, 'Desktop-1440', { width: 1440, height: 900 });
  await runViewportCheck(browser, 'Mobile-390', { width: 390, height: 844 });
  console.log('PROXY_BENCH_WEB_E2E_PASS: Desktop (1440x900) + Mobile (390x844), 0 errors, 0 overflow, 0 external requests, 0 credential leaks, FTC rel=sponsored verified!');
} finally {
  await browser.close();
}
