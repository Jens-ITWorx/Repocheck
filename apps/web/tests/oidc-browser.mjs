import { assert, writeNativeBrowserChecks } from '../../../scripts/qualification_assertions.mjs';
import { chromium } from 'playwright';

const required = (name) => {
  const value = process.env[name];
  if (!value) throw new Error('SSO fixture configuration missing');
  return value;
};
const origin = required('REPOCHECK_SSO_ORIGIN');
const provider = required('REPOCHECK_SSO_PROVIDER');
const cookieName = '__Host-repocheck_session';
let stage = 'initialization';
const browser = await chromium.launch({ headless: true });
try {
  // Only this generated, isolated TLS fixture has a private self-signed CA.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const liveness = await context.request.get(origin + '/healthz');
  assert.equal(liveness.status(), 200);
  assert.deepEqual(await liveness.json(), { status: 'ok', service: 'web' });
  assert.equal(liveness.headers()['cache-control'], 'no-store');
  assert.equal((await context.request.get(origin + '/api/browse/me', { headers: { 'Authorization': 'Bearer spoofed', 'X-Authentik-Username': 'administrator' } })).status(), 401);
  async function signIn(choice) {
    await page.goto(origin, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Sign in to Repocheck', exact: true }).waitFor();
    assert.equal(await page.getByLabel('API token').count(), 0);
    const link = page.locator('a[href="/api/auth/login"]');
    await link.waitFor({ state: 'visible' });
    await link.focus();
    await page.keyboard.press('Enter');
    await page.getByRole('heading', { name: 'Isolated OIDC provider' }).waitFor();
    await page.getByRole('link', { name: `Fixture ${choice}`, exact: true }).click();
  }

  stage = 'signed negative provider cases';
  for (const choice of ['unknown', 'bad-nonce']) {
    await signIn(choice);
    await page.waitForURL((url) => url.origin === origin && url.pathname === '/api/auth/callback/authentik');
    assert.equal((await context.request.get(origin + '/api/browse/me')).status(), 401);
    assert.equal((await context.cookies()).filter((cookie) => cookie.name === cookieName).length, 0);
    await context.clearCookies();
  }

  stage = 'signed identity and canonical data';
  await signIn('A');
  await page.locator('.app-organisation').getByText(required('REPOCHECK_SSO_ORG_A'), { exact: true }).waitFor();
  assert.equal(new URL(page.url()).pathname, '/');
  assert.equal(new URL(page.url()).search, '');
  const session = (await context.cookies()).find((cookie) => cookie.name === cookieName);
  assert(session && session.secure && session.httpOnly && session.sameSite === 'Lax' && session.path === '/');
  assert.equal((await page.evaluate(() => document.cookie)).includes(session.value), false);
  const storage = await page.evaluate(() => [...Object.values(localStorage), ...Object.values(sessionStorage), document.documentElement.outerHTML]);
  assert(storage.every((value) => !value.includes(session.value)));
  const ignoredHeaders = await context.request.get(origin + '/api/browse/me', { headers: { 'Authorization': 'Bearer spoofed', 'X-Authentik-Username': 'administrator' } });
  assert.equal(ignoredHeaders.status(), 200);
  const identity = await ignoredHeaders.json();
  assert.equal(identity.actor_type, 'user');
  assert.equal(identity.role, 'viewer');
  assert.equal((await context.request.get(origin + '/api/browse/admin/human-access')).status(), 403);

  const projectPath = `/projects/${required('REPOCHECK_SSO_PROJECT_A')}`;
  const scanId = required('REPOCHECK_SSO_SCAN_A');
  await page.getByRole('region', { name: 'Project risk', exact: true })
    .locator(`a[href="${projectPath}?window=30"]`).click();
  stage = 'signed project scan history';
  await page.getByRole('region', { name: 'Scan history', exact: true })
    .locator(`a[href="/scans/${scanId}"]`).click();
  await page.getByRole('heading', { name: 'Scan detail' }).waitFor();
  await page.getByRole('link', { name: 'Open observed Findings' }).click();
  const scanFilter = new URLSearchParams({ scanId }).toString();
  const findingPath = `/findings/${required('REPOCHECK_SSO_FINDING_A')}?${new URLSearchParams({ queue: scanFilter })}`;
  stage = 'signed scan findings and evidence';
  await page.getByRole('region', { name: 'Results', exact: true }).locator(`a[href="${findingPath}"]`).click();
  await page.getByRole('heading', { name: 'Current risk explanation' }).waitFor();
  const evidenceId = required('REPOCHECK_SSO_EVIDENCE_A');
  await page.getByRole('region', { name: 'Observed evidence', exact: true })
    .locator(`a[href="/evidence/${evidenceId}"]`).click();
  await page.getByRole('region', { name: 'Evidence identity', exact: true })
    .getByLabel(`Identifier ${evidenceId}`, { exact: true }).waitFor();

  stage = 'CSRF and server-side logout';
  assert.equal((await context.request.post(origin + '/api/auth/logout')).status(), 403);
  const current = await context.request.get(origin + '/api/auth/session');
  assert.equal(current.status(), 200);
  const authBody = await current.json();
  assert.deepEqual(Object.keys(authBody), ['csrfToken']);
  assert.equal((await context.request.post(origin + '/api/auth/logout', { headers: { 'Origin': 'https://foreign.example', 'X-CSRF-Token': authBody.csrfToken } })).status(), 403);
  assert.equal((await context.request.post(origin + '/api/auth/logout', { headers: { 'Origin': origin } })).status(), 403);
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in to Repocheck', exact: true }).waitFor();
  assert.equal((await context.request.get(origin + '/api/browse/me', { headers: { Cookie: `${cookieName}=${session.value}` } })).status(), 401);
  assert.equal((await context.cookies()).filter((cookie) => cookie.name === cookieName).length, 0);

  stage = 'administrator sign-in';
  const memberListUrl = origin + '/api/browse/admin/human-access';
  const meUrl = origin + '/api/browse/me';
  await signIn('administrator');
  await page.locator('.app-organisation').getByText(required('REPOCHECK_SSO_ORG_A'), { exact: true }).waitFor();
  stage = 'administrator identity and member access';
  assert.equal((await (await context.request.get(meUrl)).json()).role, 'administrator');
  assert.equal((await context.request.get(memberListUrl)).status(), 200);
  stage = 'signed session reload';
  const document = await context.request.get(origin);
  assert.equal(document.status(), 200);
  assert.match(await document.text(), /Checking your session/);
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.getByRole('button', { name: 'Sign out', exact: true }).waitFor();
  assert.equal((await (await context.request.get(meUrl)).json()).role, 'administrator');
  stage = 'administrator sign-out';
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in to Repocheck', exact: true }).waitFor();

  stage = 'project-scoped support sign-in';
  await signIn('support');
  await page.locator('.app-organisation').getByText(required('REPOCHECK_SSO_ORG_A'), { exact: true }).waitFor();
  stage = 'support identity and member access';
  assert.equal((await (await context.request.get(meUrl)).json()).role, 'project_owner');
  assert.equal((await context.request.get(memberListUrl)).status(), 403);
  const supportAuth = await context.request.get(origin + '/api/auth/session');
  assert.equal(supportAuth.status(), 200);
  const supportCsrf = (await supportAuth.json()).csrfToken;
  const workUrl = `${origin}/api/browse/findings/${required('REPOCHECK_SSO_FINDING_A')}/work`;
  async function changeStatus(expectedVersion, status) {
    return context.request.post(workUrl, {
      headers: { Origin: origin, 'X-CSRF-Token': supportCsrf },
      data: { schemaVersion: 'finding-work-change-v1', expectedVersion, action: 'set_status', status },
    });
  }
  stage = 'support finding write';
  assert.equal((await changeStatus(0, 'triaged')).status(), 200);
  stage = 'support grant revocation and write denial';
  const revokedGrant = await context.request.post(provider + '/fixture/revoke-support', {
    headers: { Authorization: 'Bearer ' + required('REPOCHECK_SSO_CONTROL') }, data: 'revoke',
  });
  assert.equal(revokedGrant.status(), 200);
  assert.equal((await context.request.get(meUrl)).status(), 200);
  assert.equal((await context.request.get(workUrl)).status(), 200);
  assert.equal((await changeStatus(1, 'fix_planned')).status(), 403);
  stage = 'support sign-out';
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in to Repocheck', exact: true }).waitFor();

  stage = 'user sign-in before disabling';
  await signIn('A');
  await page.locator('.app-organisation').getByText(required('REPOCHECK_SSO_ORG_A'), { exact: true }).waitFor();
  stage = 'disable signed-in user';
  const disabled = await context.request.post(provider + '/fixture/disable-a', { headers: { Authorization: 'Bearer ' + required('REPOCHECK_SSO_CONTROL') }, data: 'disable' });
  assert.equal(disabled.status(), 200);
  stage = 'reload after disabling the user';
  await page.reload({ waitUntil: 'domcontentloaded' });
  stage = 'disabled-user session and project denial';
  await page.getByRole('heading', { name: 'Sign in to Repocheck', exact: true }).waitFor();
  assert.equal((await context.request.get(origin + '/api/browse/me')).status(), 401);
  const projectALink = page.locator(`a[href="${projectPath}"], a[href^="${projectPath}?"]`);
  assert.equal(await projectALink.count(), 0);

  stage = 'second tenant sign-in';
  await signIn('B');
  await page.locator('.app-organisation').getByText(required('REPOCHECK_SSO_ORG_B'), { exact: true }).waitFor();
  stage = 'second tenant project navigation';
  await page.getByRole('navigation', { name: 'Primary navigation' })
    .getByRole('link', { name: 'Projects', exact: true }).click();
  await page.locator(`a[href="/projects/${required('REPOCHECK_SSO_PROJECT_B')}"]`).first().waitFor();
  stage = 'second tenant isolation';
  assert.equal(await projectALink.count(), 0);
  assert.equal((await context.request.get(origin + '/api/browse/projects/' + required('REPOCHECK_SSO_PROJECT_A'))).status(), 404);
  stage = 'mobile workspace after second sign-in';
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Open navigation', exact: true }).waitFor({ state: 'visible' });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  stage = 'second tenant sign-out';
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in to Repocheck', exact: true }).waitFor();
  await context.close();
  console.log('SSO browser: signed TLS roles, revoked project assignment, scoped evidence, opaque cookies, CSRF, logout replay and tenant isolation passed.');
} catch (error) {
  // Do not print callback URLs, cookies, provider bodies or Playwright dumps.
  const kind = error instanceof assert.AssertionError
    ? 'assertion'
    : error?.name === 'TimeoutError' ? 'timeout'
    : error?.message?.includes('strict mode violation:') ? 'ambiguous locator'
    : error?.message?.includes('net::ERR_ABORTED') ? 'navigation interrupted'
    : 'unexpected error';
  console.error(`SSO browser acceptance failed at: ${stage} (${kind})`);
  process.exitCode = 1;
} finally {
  await browser.close();
  writeNativeBrowserChecks('oidc');
}
