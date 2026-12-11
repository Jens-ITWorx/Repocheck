import { assert, writeNativeBrowserChecks } from './qualification_assertions.mjs';
import { createRequire } from 'node:module';
import { isAbsolute } from 'node:path';

const require = createRequire(new URL('../apps/web/package.json', import.meta.url));

let phase = 'browser launch';

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error('required input unavailable');
  return value;
}

function check(condition) {
  assert(condition, 'acceptance assertion failed');
}

function requiredUuid(name) {
  const value = required(name);
  check(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value));
  return value;
}

async function connect(page, token, organisationName) {
  const tokenInput = page.getByLabel('API token');
  await tokenInput.waitFor({ state: 'visible' });
  check(await tokenInput.getAttribute('type') === 'password');
  await tokenInput.fill(token);
  await page.getByRole('button', { name: 'Connect securely' }).click();
  await page.locator('.app-organisation').getByText(organisationName, { exact: true }).waitFor({ state: 'visible' });
}

async function run() {
  const { chromium } = require('playwright');
  const origin = new URL(required('REPOCHECK_DEMO_BROWSER_BASE_URL'));
  check(
    origin.protocol === 'http:' &&
    origin.hostname === '127.0.0.1' &&
    !origin.username && !origin.password &&
    origin.pathname === '/' && !origin.search && !origin.hash,
  );
  const baseUrl = origin.origin;
  const tokenA = required('REPOCHECK_DEMO_BROWSER_TOKEN_A');
  const tokenB = required('REPOCHECK_DEMO_BROWSER_TOKEN_B');
  const orgA = required('REPOCHECK_DEMO_BROWSER_ORG_NAME');
  const orgB = required('REPOCHECK_DEMO_BROWSER_FOREIGN_ORG_NAME');
  const atlasProject = requiredUuid('REPOCHECK_DEMO_BROWSER_ATLAS_PROJECT');
  const horizonProject = requiredUuid('REPOCHECK_DEMO_BROWSER_HORIZON_PROJECT');
  const atlasFinding = requiredUuid('REPOCHECK_DEMO_BROWSER_ATLAS_FINDING');
  const atlasScan = requiredUuid('REPOCHECK_DEMO_BROWSER_ATLAS_SCAN');
  const atlasEvidence = requiredUuid('REPOCHECK_DEMO_BROWSER_ATLAS_EVIDENCE');
  const horizonSecretFinding = requiredUuid('REPOCHECK_DEMO_BROWSER_HORIZON_SECRET_FINDING');
  const canary = required('REPOCHECK_DEMO_BROWSER_CANARY');
  const screenshotPath = required('REPOCHECK_DEMO_BROWSER_SCREENSHOT');
  check(
    isAbsolute(screenshotPath) &&
    /[\\/]\.git[\\/]evidence[\\/]demo-overview\.png$/.test(screenshotPath),
  );

  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    const page = await context.newPage();
    page.setDefaultTimeout(15_000);

    phase = 'demo sign-in and accessibility';
    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Connect to your workspace' }).waitFor();
    await page.keyboard.press('Tab');
    check(await page.evaluate(() => document.activeElement?.textContent?.trim()) === 'Skip to content');
    await page.keyboard.press('Enter');
    check(new URL(page.url()).hash === '#main-content');
    await connect(page, tokenA, orgA);
    await page.getByText('Demo', { exact: true }).waitFor({ state: 'visible' });
    await page.getByText('Demo dataset — synthetic security data', { exact: true }).waitFor({ state: 'visible' });

    const credentialLeak = await page.evaluate((token) => ({
      local: Object.values(localStorage).some((value) => value.includes(token)),
      session: Object.values(sessionStorage).some((value) => value.includes(token)),
      markup: document.documentElement.outerHTML.includes(token),
    }), tokenA);
    check(!credentialLeak.local && !credentialLeak.session && !credentialLeak.markup);

    phase = 'runtime placeholder metadata';
    await page.getByRole('heading', { name: 'Synthetic runtime placeholders' }).waitFor({ state: 'visible' });
    await page.getByText(/unobserved and read-only/i).waitFor({ state: 'visible' });
    await page.getByText('Host placeholder:', { exact: false }).first().waitFor({ state: 'visible' });
    check(await page.getByText('Host placeholder:', { exact: false }).count() >= 1);
    check(await page.getByText('Fictional workload examples', { exact: true }).count() >= 1);

    phase = 'safe Overview screenshot';
    const screenshotSafety = await page.evaluate((token) => {
      const text = document.body.innerText;
      return {
        passwordInput: document.querySelector('input[type="password"]') !== null,
        tokenVisible: document.documentElement.outerHTML.includes(token),
        privateName: /\b(?:itworx|jens)\b|\.internal\b|\blocalhost\b/i.test(text),
        privateAddress: /\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b/.test(text),
      };
    }, tokenA);
    check(
      !screenshotSafety.passwordInput &&
      !screenshotSafety.tokenVisible &&
      !screenshotSafety.privateName &&
      !screenshotSafety.privateAddress,
    );
    await page.screenshot({ path: screenshotPath, fullPage: true, animations: 'disabled' });

    phase = 'mobile keyboard navigation';
    await page.setViewportSize({ width: 390, height: 844 });
    const menu = page.locator('button[aria-controls="primary-navigation"]');
    await menu.focus();
    await page.keyboard.press('Enter');
    check(await menu.getAttribute('aria-expanded') === 'true');
    const projectsNav = page.getByRole('dialog', { name: 'Workspace navigation' })
      .getByRole('link', { name: 'Projects', exact: true });
    await projectsNav.focus();
    await page.keyboard.press('Enter');
    await page.waitForURL((url) => url.pathname === '/projects');
    await page.getByRole('heading', { name: 'Projects', exact: true }).waitFor();
    const projectNames = ['Atlas API', 'Horizon Web', 'Beacon Gateway', 'Forge Worker'];
    for (const name of projectNames) {
      await page.getByRole('link', { name, exact: true }).waitFor({ state: 'visible' });
    }
    check(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.setViewportSize({ width: 1440, height: 1000 });

    phase = 'Atlas project navigation';
    await page.locator(`a[href="/projects/${atlasProject}"]`).first().click();
    await page.getByRole('heading', { name: 'Atlas API', exact: true }).waitFor();
    const atlasFindingLink = page.locator(`a[href="/findings/${atlasFinding}"]`).first();
    await atlasFindingLink.waitFor({ state: 'visible' });
    await atlasFindingLink.click();
    phase = 'Atlas lifecycle and risk';
    await page.getByRole('heading', { name: 'Current risk explanation' }).waitFor();
    const lifecycle = page.getByRole('region', { name: 'Lifecycle history', exact: true });
    for (const transition of ['New', 'Resolved', 'Regressed']) {
      await lifecycle.getByText(transition, { exact: true }).first().waitFor({ state: 'visible' });
    }
    const risk = page.getByRole('region', { name: 'Current risk explanation', exact: true });
    await risk.locator('.factor__synthetic').first().waitFor({ state: 'visible' });

    const riskEvidence = await page.evaluate(async ({ findingId, token }) => {
      try {
        const response = await fetch(`/api/browse/findings/${findingId}/risk`, {
          headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
          cache: 'no-store',
        });
        return { status: response.status, body: response.ok ? await response.json() : null };
      } catch {
        return { status: 0, body: null };
      }
    }, { findingId: atlasFinding, token: tokenA });
    check(riskEvidence.status === 200);
    check(riskEvidence.body?.inputSnapshot?.context?.dataMode === 'synthetic');
    check(riskEvidence.body?.contributions?.some((item) => item.source === 'synthetic_fixture'));

    phase = 'Atlas scan and retained evidence';
    const scanLink = page.locator(`a[href="/scans/${atlasScan}"]`).first();
    await scanLink.waitFor({ state: 'visible' });
    await scanLink.click();
    await page.getByRole('heading', { name: 'Scan detail' }).waitFor();
    await page.getByText('Completed', { exact: true }).first().waitFor({ state: 'visible' });
    await page.locator(`a[href="/evidence/${atlasEvidence}"]`).first().click();
    await page.getByRole('heading', { name: 'Evidence metadata' }).waitFor();
    await page.getByRole('region', { name: 'Evidence identity', exact: true })
      .getByLabel(`Identifier ${atlasEvidence}`, { exact: true }).waitFor();
    await page.getByText('Current raw bytes not checked', { exact: true }).waitFor();

    phase = 'Horizon secret redaction';
    await page.getByRole('link', { name: 'Projects', exact: true }).click();
    await page.getByRole('heading', { name: 'Projects', exact: true }).waitFor();
    await page.locator(`a[href="/projects/${horizonProject}"]`).first().click();
    await page.getByRole('heading', { name: 'Horizon Web', exact: true }).waitFor();
    await page.locator(`a[href="/findings/${horizonSecretFinding}"]`).first().click();
    await page.getByRole('heading', { name: 'Current state' }).waitFor();
    const canaryLeak = await page.evaluate(async ({ findingId, secret, token }) => {
      try {
        const response = await fetch(`/api/browse/findings/${findingId}`, {
          headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
          cache: 'no-store',
        });
        const body = await response.text();
        return {
          status: response.status,
          api: body.includes(secret),
          text: document.body.innerText.includes(secret),
          markup: document.documentElement.outerHTML.includes(secret),
        };
      } catch {
        return { status: 0, api: false, text: false, markup: false };
      }
    }, { findingId: horizonSecretFinding, secret: canary, token: tokenA });
    check(canaryLeak.status === 200 && !canaryLeak.api && !canaryLeak.text && !canaryLeak.markup);

    phase = 'foreign organisation isolation';
    await page.getByRole('button', { name: 'Disconnect' }).click();
    await page.getByRole('heading', { name: 'Connect to your workspace' }).waitFor();
    await connect(page, tokenB, orgB);
    await page.getByRole('link', { name: 'Overview', exact: true }).click();
    await page.getByText('Live organisation data', { exact: true }).waitFor({ state: 'visible' });
    check(await page.getByRole('heading', { name: 'Synthetic runtime placeholders' }).count() === 0);
    const foreignContent = await page.locator('body').innerText();
    check(!foreignContent.includes(orgA));

    await context.close();
    console.log(
      'Managed demo browser acceptance passed; Overview screenshot captured in .git/evidence/demo-overview.png.',
    );
  } finally {
    await browser.close();
  }
}

try {
  await run();
} catch (error) {
  const kind = error instanceof assert.AssertionError ? 'assertion'
    : error?.name === 'TimeoutError' ? 'timeout'
    : error?.message?.includes('strict mode violation:') ? 'ambiguous locator'
    : 'unexpected error';
  console.log(`Demo browser check failed during ${phase} (${kind}).`);
  process.exitCode = 1;
} finally {
  writeNativeBrowserChecks('demo');
}
