// Real production Next routes -> same-origin proxy -> actual API and SQLite.
// Delays and malformed/denied responses are explicitly injected in failure cases.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readReleaseEvaluation } from '../lib/releases.ts';
import { readPassport, verifyPassportExport } from '../lib/passports.ts';
import { readPassportEvidenceSnapshot, verifyPassportEvidenceSnapshot, verifyPassportEvidenceExport } from '../lib/passport-evidence.ts';
import { readEstateDetail } from '../lib/estate.ts';
import { readEstateJobs, readEstateSchedule, matchesEstateJobEvaluation } from '../lib/estate-schedule.ts';
import { readIntelligenceManagement } from '../lib/intelligence-management.ts';
import { readHumanAccess, readHumanAccessProjects } from '../lib/human-access.ts';
import { ASSESSMENT_LIMITS, readAssessmentJob, readAssessmentProfile, verifyAssessmentProfile } from '../lib/assessments.ts';
import { readNexusCapture, verifyNexusCapture, verifyNexusCaptureExport } from '../lib/nexus-history.ts';

const { chromium } = createRequire(import.meta.url)('playwright');
const origin = new URL(process.env.REPOCHECK_WORKFLOW_BASE_URL ?? '');
assert.equal(origin.protocol, 'http:');
assert.equal(origin.hostname, '127.0.0.1');
const digest = `sha256:${'7'.repeat(64)}`;
const otherDigest = `sha256:${'8'.repeat(64)}`;
const browser = await chromium.launch({ headless: true });
const errors = [];
try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 1000 }, reducedMotion: 'reduce' });
  page.on('pageerror', error => errors.push(error.message));
  const focused = locator => locator.evaluate(element => element === document.activeElement);
  const tabTo = async locator => {
    await locator.waitFor();
    for (let step = 0; step < 80; step++) {
      await page.keyboard.press('Tab');
      if (await focused(locator)) return;
    }
    throw new Error('Expected control was unreachable by Tab');
  };
  const fitsViewport = async () => assert.ok(await page.evaluate(() =>
    document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1
  ), 'Narrow layout must not scroll the entire page sideways');
  await page.goto(`${origin.origin}/releases?artifactDigest=${encodeURIComponent(digest)}`);
  const connect = async () => {
    await page.getByLabel('Development subject', { exact: true }).fill('local-admin');
    await page.getByRole('button', { name: 'Connect development identity', exact: true }).click();
    await page.locator('main.workspace-main').waitFor();
    await page.getByText('Workflow fixture', { exact: true }).waitFor({ state: 'attached' });
  };
  await connect();
  await page.setViewportSize({ width: 390, height: 844 });
  const openNavigation = page.getByRole('button', { name: 'Open navigation', exact: true });
  const drawer = page.getByRole('dialog', { name: 'Workspace navigation' });
  const currentRoute = drawer.getByRole('link', { name: 'Releases', exact: true });
  assert.equal(await page.getByRole('navigation', { name: 'Primary navigation' }).count(), 0);
  await openNavigation.click();
  assert.equal(await currentRoute.getAttribute('aria-current'), 'page');
  assert.equal(await currentRoute.evaluate(link => link === document.activeElement), true);
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'hidden' });
  assert.equal(await openNavigation.evaluate(button => button === document.activeElement), true);
  await openNavigation.click();
  await page.setViewportSize({ width: 1360, height: 1000 });
  await drawer.waitFor({ state: 'hidden' });
  const navigation = page.getByRole('navigation', { name: 'Primary navigation', exact: true });
  await navigation.waitFor();
  const openSection = async (section, destination) => {
    const toggle = navigation.getByRole('button', { name: section, exact: true });
    if (await toggle.getAttribute('aria-expanded') === 'false') await toggle.click();
    await navigation.getByRole('link', { name: destination, exact: true }).click();
  };
  const readiness = page.getByRole('region').filter({ has: page.getByRole('heading', { name: 'Current readiness', exact: true }) });
  // Sections use labelled headings, and this assertion also checks accessible landmarks.
  try {
    await readiness.getByRole('definition').filter({ hasText: /^No completed scan of this digest$/ }).waitFor();
  } catch (error) {
    throw new Error(`Initial readiness failed: ${await readiness.innerText()}`, { cause: error });
  }
  assert.equal(await page.getByLabel('Digest', { exact: true }).inputValue(), digest);
  // Chromium can evict streamed bodies before Playwright reads them. Forward
  // only the awaited request once, retaining the same proxy response for assertions.
  let pendingCapture;
  await page.route('**/api/browse/**', async route => {
    const request = route.request();
    const capture = pendingCapture;
    if (!capture || request.method() !== capture.method || new URL(request.url()).pathname !== capture.pathname) {
      return route.fallback();
    }
    const response = await route.fetch({ maxRedirects: 0 });
    capture.responses.set(request, response);
    await route.fulfill({ response });
  });
  const captureResponse = async (method, pathname) => {
    assert.equal(pendingCapture, undefined);
    // A refresh can abort a read and issue it again as the inventory remounts.
    const responses = new Map();
    pendingCapture = { method, pathname, responses };
    try {
      const received = await page.waitForResponse(response => responses.has(response.request()));
      const original = responses.get(received.request());
      assert.equal(received.status(), original.status());
      return original;
    } finally {
      pendingCapture = undefined;
    }
  };
  const recordRoute = /\/api\/browse\/releases\/evaluations$/;
  const recordDecision = async () => {
    const recording = captureResponse('POST', '/api/browse/releases/evaluations');
    await page.getByRole('button', { name: 'Record latest decision', exact: true }).click();
    const response = await recording;
    assert.equal(response.status(), 201);
    return response.json();
  };
  const recorded = await recordDecision();
  assert.ok(readReleaseEvaluation(recorded, recorded.evaluationId), `Actual API release payload must match the reader: ${JSON.stringify(recorded)}`);
  assert.equal(recorded.artifactDigest, digest);
  const catalogue = new URLSearchParams({ artifactDigest: digest }).toString();
  const decisionPath = `/releases/${recorded.evaluationId}?${new URLSearchParams({ evaluationDigest: recorded.evaluationDigest, catalogue })}`;
  const openDecision = page.getByRole('link', { name: 'Open recorded decision', exact: true });
  assert.equal(await openDecision.getAttribute('href'), decisionPath);
  await openDecision.click();
  await page.waitForURL(new URL(decisionPath, origin).href);
  const firstRecordUrl = page.url();
  await page.getByRole('heading', { name: 'Retained decision', exact: true }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Back to recorded decisions', exact: true }).getAttribute('href'), `/releases?${catalogue}`);
  await page.getByRole('button', { name: 'Replay release decision', exact: true }).click();
  await page.getByText('Reproduced: Block with an identical decision digest.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Current readiness', exact: true }).getAttribute('href'), `/releases?artifactDigest=${encodeURIComponent(digest)}`);

  // An answer for a different evaluation must never count as reproducible.
  const replayRoute = /\/api\/browse\/releases\/evaluations\/[^/]+\/replay$/;
  await page.route(replayRoute, route => route.fulfill({ json: { evaluationId: 'wrong', reproducible: true } }));
  await page.getByRole('button', { name: 'Replay release decision', exact: true }).click();
  await page.getByRole('alert').getByRole('button', { name: 'Try again', exact: true }).waitFor();
  assert.equal(await page.getByText('Reproduced: Block with an identical decision digest.', { exact: true }).count(), 0);
  await page.unroute(replayRoute);
  await page.getByRole('button', { name: 'Replay release decision', exact: true }).click();
  await page.getByText('Reproduced: Block with an identical decision digest.', { exact: true }).waitFor();

  const headers = { origin: origin.origin, 'x-repocheck-user': 'local-admin' };
  // Public API writes create enough actual rows to exercise both list pages.
  for (let index = 0; index < 25; index += 1) {
    const result = await page.request.post(`${origin.origin}/api/browse/releases/evaluations`, {
      headers, data: { schemaVersion: 'release-evaluation-request-v1', artifactDigest: digest },
    });
    assert.equal(result.status(), 201);
  }
  await page.getByRole('link', { name: 'Current readiness', exact: true }).click();
  await page.getByRole('button', { name: 'Next decisions', exact: true }).click();
  await page.waitForURL(url => url.searchParams.get('offset') === '25');
  assert.equal(new URL(page.url()).searchParams.get('artifactDigest'), digest);
  await page.getByRole('button', { name: 'First decisions', exact: true }).click();
  await page.waitForURL(new URL(`/releases?${catalogue}`, origin).href);
  await page.goBack();
  await page.waitForURL(url => url.searchParams.get('offset') === '25');
  await page.getByRole('button', { name: 'First decisions', exact: true }).click();
  await page.waitForURL(new URL(`/releases?${catalogue}`, origin).href);
  await page.getByRole('button', { name: 'Record latest decision', exact: true }).waitFor();

  // The API accepts one write; its delayed browser response belongs only to A.
  let releaseResponse;
  let accepted;
  const held = new Promise(resolve => { releaseResponse = resolve; });
  const written = new Promise(resolve => { accepted = resolve; });
  let writes = 0;
  await page.route(recordRoute, async route => {
    if (route.request().method() !== 'POST') return route.continue();
    writes += 1;
    const response = await route.fetch();
    accepted();
    await held;
    await route.fulfill({ response }).catch(() => {});
  });
  await page.getByRole('button', { name: 'Record latest decision', exact: true }).evaluate(button => {
    button.click(); button.click();
  });
  await written;
  await page.getByLabel('Digest', { exact: true }).fill(otherDigest);
  await page.getByRole('button', { name: 'Check readiness', exact: true }).click();
  await page.waitForURL(url => url.searchParams.get('artifactDigest') === otherDigest);
  releaseResponse();
  await page.getByText('Never recorded', { exact: true }).waitFor();
  assert.equal(writes, 1, 'same-tick duplicate actions must issue only one write');
  assert.equal(await page.getByRole('link', { name: 'Open recorded decision', exact: true }).count(), 0);
  await page.unroute(recordRoute);

  // A 403 is a scoped denial; it must leave the verified connection intact.
  const previewRoute = /\/api\/browse\/releases\/readiness\?/;
  await page.route(previewRoute, route => route.fulfill({ status: 403, json: { error: {} } }));
  await page.getByRole('button', { name: 'Refresh readiness', exact: true }).click();
  await page.getByRole('heading', { name: 'This identity cannot read the requested resource', exact: true }).waitFor();
  assert.equal(await page.getByText('Workflow fixture', { exact: true }).count(), 1);
  await page.unroute(previewRoute);
  await page.getByRole('button', { name: 'Refresh readiness', exact: true }).click();
  await page.getByText('Never recorded', { exact: true }).waitFor();

  // Identity/token management uses the actual API; no token values are printed.
  await openSection('Administration', 'Settings');
  await page.getByRole('navigation', { name: 'Settings sections', exact: true })
    .getByRole('link', { name: 'Access', exact: true }).click();
  await page.getByRole('textbox', { name: 'Name', exact: true }).fill('workflow-ci');
  await page.getByLabel('scans:ingest', { exact: false }).check();
  await page.getByRole('button', { name: 'Create identity and token', exact: true }).click();
  await page.getByText('Token for workflow-ci', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Create identity and token', exact: true }).isDisabled(), true);
  assert.equal(await page.getByRole('button', { name: 'Rotate', exact: true }).isDisabled(), true);
  await page.getByRole('button', { name: 'I stored the token', exact: true }).click();
  await page.getByLabel('Token lifetime (days)', { exact: true }).fill('0');
  let rotations = 0;
  page.on('request', request => { if (request.method() === 'POST' && request.url().endsWith('/rotate')) rotations += 1; });
  await page.getByRole('button', { name: 'Rotate', exact: true }).click();
  await page.getByText('Lifetime is 1–365 days, or empty for no expiry.', { exact: true }).waitFor();
  assert.equal(rotations, 0, 'invalid expiry must not silently rotate with another lifetime');
  await page.getByLabel('Token lifetime (days)', { exact: true }).fill('30');
  await page.getByRole('button', { name: 'Rotate', exact: true }).click();
  await page.getByText('Rotated workflow-ci.', { exact: true }).waitFor();
  const transientToken = await page.locator('.token-reveal__value code').innerText();
  await page.getByRole('button', { name: 'I stored the token', exact: true }).click();

  // Audit is backed by the events actually written above, not seeded display rows.
  const auditRead = captureResponse('GET', '/api/browse/admin/audit-events');
  await page.getByRole('link', { name: 'Audit history for workflow-ci', exact: true }).click();
  await page.waitForURL(url => url.pathname === '/audit' && url.searchParams.has('targetId'));
  const auditResponse = await auditRead;
  assert.equal(auditResponse.status(), 200);
  const auditText = await auditResponse.text();
  assert.equal(auditText.includes(transientToken), false, 'audit never exposes an issued token');
  const retained = JSON.parse(auditText);
  assert.equal(retained.schemaVersion, 'audit-log-v1');
  assert.deepEqual(retained.items.map(item => item.action).sort(), ['service_identity.created', 'service_identity.rotated']);
  for (const item of retained.items) assert.equal(Object.hasOwn(item, 'payload'), false);
  const auditEvents = page.getByRole('region', { name: 'Audit events', exact: true });
  await auditEvents.getByRole('cell').getByText('service_identity.rotated', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Clear audit filters', exact: true }).click();
  await page.waitForURL(url => url.pathname === '/audit' && !url.searchParams.has('targetId'));
  await page.getByRole('combobox', { name: 'Rows per page', exact: true }).selectOption('25');
  await page.getByLabel('Action (exact code)', { exact: true }).fill('release.evaluated');
  await page.getByRole('button', { name: 'Apply audit filters', exact: true }).click();
  await page.waitForURL(url => url.searchParams.get('action') === 'release.evaluated' && url.searchParams.get('limit') === '25');
  await page.getByRole('button', { name: 'Next page', exact: true }).click();
  await page.waitForURL(url => url.searchParams.has('cursor') && url.searchParams.has('asOf'));
  const assessment = new URL(page.url()).searchParams.get('asOf');
  assert.equal(new URL(page.url()).searchParams.get('action'), 'release.evaluated');
  await page.getByRole('button', { name: 'First page', exact: true }).click();
  await page.waitForURL(url => !url.searchParams.has('cursor') && url.searchParams.get('asOf') === assessment);
  await page.getByRole('button', { name: 'Refresh audit log', exact: true }).click();
  await page.waitForURL(url => !url.searchParams.has('asOf') && !url.searchParams.has('cursor'));
  await page.goBack();
  await page.waitForURL(url => url.searchParams.get('asOf') === assessment);
  const auditTarget = auditEvents.locator('a[href^="/releases/"]').first();
  const targetHref = await auditTarget.getAttribute('href');
  await auditTarget.click();
  await page.waitForURL(new URL(targetHref, origin).href);
  await page.getByRole('heading', { name: 'Retained decision', exact: true }).waitFor();
  const auditedRelease = new URL(page.url()).pathname.split('/').at(-1);
  await page.getByRole('link', { name: 'Audit history', exact: true }).click();
  await page.waitForURL(url => url.pathname === '/audit' && url.searchParams.get('targetId') === auditedRelease);
  await page.getByRole('cell', { name: 'release.evaluated', exact: true }).waitFor();

  // A real read-capable service identity is still not an administrator.
  const serviceResponse = await page.request.post(`${origin.origin}/api/browse/admin/access/identities`, {
    headers, data: { schemaVersion: 'service-identity-create-v1', name: 'workflow-readonly', kind: 'integration', scopes: ['findings:read', 'scans:read', 'evidence:read'], lifetimeDays: 1 },
  });
  assert.equal(serviceResponse.status(), 201);
  const serviceToken = (await serviceResponse.json()).token;
  const deniedAudit = await page.request.get(`${origin.origin}/api/browse/admin/audit-events`, { headers: { authorization: `Bearer ${serviceToken}` } });
  assert.equal(deniedAudit.status(), 403);
  await page.goto(`${origin.origin}/audit`);
  await page.getByLabel('API token', { exact: true }).fill(serviceToken);
  await page.getByRole('button', { name: 'Connect securely', exact: true }).click();
  await page.getByText('Only human administrators can read the organisation audit log.', { exact: true }).waitFor();
  assert.equal(await navigation.locator('a[href="/audit"]').count(), 0);
  await page.keyboard.press('Control+k');
  await page.getByRole('combobox', { name: 'Search pages and actions', exact: true }).fill('audit');
  await page.getByText('No page or action matches “audit”.', { exact: true }).waitFor();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await connect();

  // Revoked/expired credentials clear the entire workspace, including drafts.
  await page.route(previewRoute, route => route.fulfill({ status: 401, json: { error: {} } }));
  await openSection('Release & policy', 'Releases');
  await page.getByLabel('Digest', { exact: true }).fill(digest);
  await page.getByRole('button', { name: 'Check readiness', exact: true }).click();
  await page.getByRole('heading', { name: 'Connect to your workspace', exact: true }).waitFor();
  assert.equal(await page.getByText('workflow-ci', { exact: true }).count(), 0);
  await page.unroute(previewRoute);
  await connect();
  await page.getByRole('definition').filter({ hasText: /^No completed scan of this digest$/ }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Open recorded decision', exact: true }).count(), 0);

  // The retained deep link also works after reconnect and on a narrow viewport.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(firstRecordUrl);
  await connect();
  await page.getByRole('heading', { name: 'Retained decision', exact: true }).waitFor();
  await fitsViewport();
  await tabTo(page.getByRole('button', { name: 'Replay release decision', exact: true }));
  await page.keyboard.press('Enter');
  await page.getByText('Reproduced: Block with an identical decision digest.', { exact: true }).waitFor();
  // Release policy v2 is opt-in and records its own missing-trust decision.
  await page.setViewportSize({ width: 1360, height: 1000 });
  await page.goto(`${origin.origin}/releases?artifactDigest=${encodeURIComponent(digest)}`);
  await connect();
  try {
    await page.getByLabel('Release policy version', { exact: true }).selectOption({ label: 'Release with verified build provenance (release-verified-v2)' });
  } catch (error) {
    throw new Error(`Release policy selection failed: ${await page.locator('main.workspace-main').innerText()}`, { cause: error });
  }
  await page.getByRole('button', { name: 'Activate selected release policy', exact: true }).click();
  await page.getByText('release-verified-v2 is active for new release decisions. Retained decisions keep their original policy and trust evidence.', { exact: true }).waitFor();
  await page.getByText('No retained provenance was available for this digest at evaluation time.', { exact: true }).waitFor();
  const trustRecord = await recordDecision();
  assert.equal(trustRecord.input.schemaVersion, 'release-input-v2');
  assert.equal(trustRecord.input.trust, null);
  assert.equal(trustRecord.result.rules.find(rule => rule.rule === 'signature').outcome, 'block');
  assert.ok(readReleaseEvaluation(trustRecord, trustRecord.evaluationId));
  await page.getByRole('link', { name: 'Open recorded decision', exact: true }).click();
  await page.getByText('No retained provenance was available for this digest at evaluation time.', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Replay release decision', exact: true }).click();
  await page.getByText('Reproduced: Block with an identical decision digest.', { exact: true }).waitFor();
  const issuance = captureResponse('POST', '/api/browse/passports');
  await page.getByRole('button', { name: 'Issue Security Passport', exact: true }).click();
  const issuedResponse = await issuance;
  assert.ok([200, 201].includes(issuedResponse.status()));
  const passportRaw = await issuedResponse.json();
  const passport = readPassport(passportRaw);
  assert.ok(passport);
  assert.equal(passport.evaluationId, trustRecord.evaluationId);
  const passportPath = `/passports/${passport.passportId}?${new URLSearchParams({ manifestDigest: passport.manifestDigest })}`;
  await page.waitForURL(new URL(passportPath, origin).href);
  await page.getByRole('heading', { name: 'Evidence coverage and gaps', exact: true }).waitFor();
  const exportRoute = new RegExp(`/api/browse/passports/${passport.passportId}/export$`);
  const corrupted = structuredClone(passportRaw);
  corrupted.manifest.gaps[0].reason = 'tampered';
  await page.route(exportRoute, route => route.fulfill({ json: corrupted }));
  await page.getByRole('button', { name: 'Download passport JSON', exact: true }).click();
  await page.getByText('The export does not match this retained passport or its manifest digest.', { exact: true }).waitFor();
  await page.unroute(exportRoute);
  await page.setViewportSize({ width: 320, height: 740 });
  await fitsViewport();
  await tabTo(page.getByRole('button', { name: 'Download passport JSON', exact: true }));
  const downloading = page.waitForEvent('download');
  await page.keyboard.press('Enter');
  const downloaded = await downloading;
  assert.equal(downloaded.suggestedFilename(), `security-passport-${passport.passportId}.json`);
  const chunks = [];
  for await (const chunk of await downloaded.createReadStream()) chunks.push(chunk);
  assert.equal(await verifyPassportExport(new Uint8Array(Buffer.concat(chunks)), passport), true);
  await page.setViewportSize({ width: 1360, height: 1000 });
  await page.getByRole('heading', { name: 'Verified evidence snapshots', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Review evidence snapshot', exact: true }).click();
  const snapshotCreated = captureResponse('POST', `/api/browse/passports/${passport.passportId}/evidence-snapshots`);
  await page.getByRole('button', { name: 'Create evidence snapshot', exact: true }).click();
  const snapshotResponse = await snapshotCreated;
  assert.ok([200, 201].includes(snapshotResponse.status()));
  const snapshotRaw = await snapshotResponse.json();
  const snapshotBinding = { passportId: passport.passportId, passportManifestDigest: passport.manifestDigest, artifactDigest: passport.artifactDigest, organisationId: passportRaw.manifest.organisationId, evaluationId: passport.evaluationId };
  const snapshot = readPassportEvidenceSnapshot(snapshotRaw, snapshotBinding);
  assert.ok(snapshot);
  assert.equal(await verifyPassportEvidenceSnapshot(snapshot), true);
  assert.equal(snapshotRaw.manifest.rawEvidenceAvailability.state, 'verified_at_issue');
  assert.equal(snapshotRaw.manifest.build.state, 'unknown');
  assert.equal(snapshotRaw.manifest.materials.state, 'unknown');
  assert.ok(snapshotRaw.manifest.gaps.some(item => item.section === 'tests'));
  assert.equal(JSON.stringify(snapshotRaw).includes('object_key'), false);
  const snapshotRoute = new RegExp(`/api/browse/passports/${passport.passportId}/evidence-snapshots/${snapshotRaw.snapshotId}/export$`);
  const badSnapshot = structuredClone(snapshotRaw);
  badSnapshot.manifest.gaps[0].reason = 'tampered';
  await page.route(snapshotRoute, route => route.fulfill({ json: badSnapshot }));
  await page.getByRole('button', { name: 'Download evidence snapshot JSON', exact: true }).click();
  await page.getByText('The evidence snapshot export could not be verified.', { exact: true }).waitFor();
  await page.unroute(snapshotRoute);
  const snapshotDownloading = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download evidence snapshot JSON', exact: true }).click();
  const snapshotDownloaded = await snapshotDownloading;
  assert.equal(snapshotDownloaded.suggestedFilename(), `passport-evidence-${snapshotRaw.snapshotId}.json`);
  const snapshotChunks = [];
  for await (const chunk of await snapshotDownloaded.createReadStream()) snapshotChunks.push(chunk);
  assert.equal(await verifyPassportEvidenceExport(new Uint8Array(Buffer.concat(snapshotChunks)), snapshot, snapshotBinding), true);
  await page.getByRole('link', { name: 'Back to passports', exact: true }).click();
  const listedPassport = page.getByRole('link').filter({ has: page.getByLabel(`Identifier ${passport.passportId}`, { exact: true }) });
  assert.equal(await listedPassport.getAttribute('href'), passportPath);
  await page.goto(`${origin.origin}/passports/${passport.passportId}`);
  await connect();
  await page.route(exportRoute, route => route.fulfill({ status: 401, json: { error: {} } }));
  await page.getByRole('button', { name: 'Download passport JSON', exact: true }).click();
  await page.getByRole('heading', { name: 'Connect to your workspace', exact: true }).waitFor();
  await page.unroute(exportRoute);
  await page.goto(firstRecordUrl);
  await connect();
  await page.getByRole('button', { name: 'Replay release decision', exact: true }).click();
  await page.getByText('Reproduced: Block with an identical decision digest.', { exact: true }).waitFor();
  // Runtime administration uses the real API; machine credentials never pass
  // through the browser proxy and cannot authenticate ordinary workspace reads.
  await page.setViewportSize({ width: 1360, height: 1000 });
  const collectorState = join(process.env.REPOCHECK_WORKFLOW_FIXTURE_DIR, 'collector-state.json');
  const collectorEnvironment = { ...process.env, PYTHONPATH: fileURLToPath(new URL('../../collector/src', import.meta.url)) };
  const collectorArgs = ['-m', 'repocheck_collector.main'];
  const collectorCommand = (command, args = [], input) => execFileSync(process.env.REPOCHECK_WORKFLOW_PYTHON, [...collectorArgs, command, '--state', collectorState, ...args], {
    env: collectorEnvironment, input, encoding: 'utf8', timeout: 15000, windowsHide: true,
  }).trim();
  const hostIdentity = collectorCommand('identity');
  assert.match(hostIdentity, /^[0-9a-f-]{36}$/);
  await openSection('Inventory & scans', 'Collectors');
  await page.getByRole('heading', { name: 'Enroll one host', exact: true }).waitFor();
  await page.getByLabel('Collector name', { exact: true }).fill('Workflow host');
  await page.getByLabel('Stable host identity', { exact: true }).fill(hostIdentity);
  const enrolling = captureResponse('POST', '/api/browse/collectors/enrollments');
  await page.getByRole('button', { name: 'Create host enrollment', exact: true }).click();
  const invitationResponse = await enrolling;
  assert.equal(invitationResponse.status(), 201);
  const invitation = await invitationResponse.json();
  const reveal = page.getByRole('button', { name: 'Reveal enrollment token', exact: true });
  const enrollmentToken = page.getByRole('textbox', { name: 'Enrollment token', exact: true });
  await reveal.waitFor();
  assert.equal(await enrollmentToken.count(), 0);
  await page.setViewportSize({ width: 390, height: 844 });
  await tabTo(reveal);
  await page.keyboard.press('Enter');
  await enrollmentToken.waitFor();
  assert.ok(await focused(page.getByRole('heading', { name: 'One-time enrollment token' })));
  await page.keyboard.press('Tab');
  assert.ok(await focused(enrollmentToken));
  assert.equal(await enrollmentToken.inputValue() === invitation.enrollmentToken, true);
  const apiOrigin = new URL(process.env.REPOCHECK_API_BASE_URL);
  assert.equal(apiOrigin.protocol, 'http:'); assert.equal(apiOrigin.hostname, '127.0.0.1');
  const machine = (path, body, credential) => fetch(new URL(path, apiOrigin), {
    method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json', ...(credential ? { authorization: `Bearer ${credential}` } : {}) }, body: JSON.stringify(body),
  });
  const enrollmentOutput = collectorCommand('enroll', ['--server', apiOrigin.origin, '--allow-loopback-http', '--token-stdin'], `${invitation.enrollmentToken}\n`);
  const registered = JSON.parse(readFileSync(collectorState, 'utf8'));
  assert.equal(enrollmentOutput, `Collector enrolled: ${registered.collectorId}`);
  const exchange = { schemaVersion: 'collector-enroll-v1', enrollmentToken: invitation.enrollmentToken, hostIdentity, collectorVersion: '0.1.0-dev', protocolVersion: 1, capabilities: ['heartbeat'] };
  assert.equal((await machine('/api/v1/collectors/enroll', exchange)).status, 401);
  assert.match(collectorCommand('run', ['--once']), /healthy/);
  assert.match(collectorCommand('run', ['--once']), /healthy/, 'restart reuses identity and advances the durable sequence');
  const heartbeat = { schemaVersion: 'collector-heartbeat-v1', hostIdentity, collectorVersion: '0.1.0-dev', protocolVersion: 1, capabilities: ['heartbeat'], sequence: 3 };
  const heartbeatPath = `/api/v1/collectors/${registered.collectorId}/heartbeat`;
  assert.equal((await fetch(new URL('/api/v1/me', apiOrigin), { headers: { authorization: `Bearer ${registered.credential}` } })).status, 401);
  await page.keyboard.press('Tab');
  assert.ok(await focused(page.getByRole('button', { name: 'Clear enrollment token', exact: true })));
  await page.keyboard.press('Enter');
  await enrollmentToken.waitFor({ state: 'detached' });
  assert.ok(await focused(page.getByRole('button', { name: 'Check enrollment status', exact: true })));
  await page.setViewportSize({ width: 1360, height: 1000 });
  await page.getByRole('button', { name: 'Refresh Collectors', exact: true }).click();
  const hostCard = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: 'Workflow host', exact: true }) });
  await hostCard.getByText('Healthy', { exact: true }).waitFor();
  await hostCard.getByRole('button', { name: 'Revoke Collector', exact: true }).click();
  await hostCard.getByRole('button', { name: 'Confirm revoke Collector', exact: true }).click();
  await hostCard.getByText('Revoked', { exact: true }).first().waitFor();
  assert.equal((await machine(heartbeatPath, heartbeat, registered.credential)).status, 401);
  const stopped = spawnSync(process.env.REPOCHECK_WORKFLOW_PYTHON, [...collectorArgs, 'run', '--state', collectorState, '--once'], {
    env: collectorEnvironment, encoding: 'utf8', timeout: 15000, windowsHide: true,
  });
  assert.equal(stopped.status, 2);
  assert.doesNotMatch(`${stopped.stdout}${stopped.stderr}`, new RegExp(registered.credential));
  // Inventory uses an explicit new grant and synthetic Docker API input. The
  // actual client, canonical upload, API persistence and browser remain real.
  await page.getByRole('checkbox', { name: /Allow Docker inventory for this host/ }).check();
  const inventoryEnrolling = captureResponse('POST', '/api/browse/collectors/enrollments');
  await page.getByRole('button', { name: 'Create host enrollment', exact: true }).click();
  const inventoryInvitationResponse = await inventoryEnrolling;
  assert.equal(inventoryInvitationResponse.status(), 201);
  const inventoryInvitation = await inventoryInvitationResponse.json();
  assert.equal(inventoryInvitation.schemaVersion, 'collector-enrollment-v2');
  assert.equal(inventoryInvitation.inventoryProfile, 'docker-list-v1');
  assert.equal(collectorCommand('enroll', ['--inventory', '--server', apiOrigin.origin, '--allow-loopback-http', '--token-stdin'], `${inventoryInvitation.enrollmentToken}\n`), `Collector enrolled: ${registered.collectorId}`);
  assert.match(collectorCommand('run', ['--once']), /healthy/);
  const dockerFixture = fileURLToPath(new URL('../../../fixtures/runtime/docker-api-1.44.json', import.meta.url));
  const inventoryFixtureCommand = mode => execFileSync(process.env.REPOCHECK_WORKFLOW_PYTHON, ['-c', [
    'import json,sys',
    'from pathlib import Path',
    'from repocheck_collector import docker_inventory,inventory,main',
    'def source(_socket):',
    '    if sys.argv[3] == "partial": raise docker_inventory.InventoryError("docker_unavailable")',
    '    raw=json.loads(Path(sys.argv[2]).read_text())',
    '    if sys.argv[3] == "empty": raw["containers"],raw["images"]=[],[]',
    '    return docker_inventory._project(raw["version"],raw["containers"],raw["images"])',
    'inventory.collect_inventory=source',
    'raise SystemExit(main.main(["inventory","--state",sys.argv[1],"--docker-socket","/explicit-fixture-only.sock","--once"]))',
  ].join('\n'), collectorState, dockerFixture, mode], { env: collectorEnvironment, encoding: 'utf8', timeout: 15000, windowsHide: true }).trim();
  assert.match(inventoryFixtureCommand('complete'), /complete/);
  await page.getByRole('button', { name: 'Clear enrollment token', exact: true }).click();
  await page.getByRole('link', { name: 'Open enrollment status link', exact: true }).click();
  const savedEnrollment = page.getByRole('region', { name: 'Enrollment status', exact: true });
  await savedEnrollment.getByRole('button', { name: 'Check enrollment status', exact: true }).click();
  const enrollmentHeartbeat = captureResponse('GET', `/api/browse/collectors/enrollments/${inventoryInvitation.enrollmentId}/heartbeat`).then(response => response.json());
  await savedEnrollment.getByRole('button', { name: 'Check this host’s heartbeat', exact: true }).click();
  await savedEnrollment.getByText('Healthy', { exact: true }).waitFor();
  const enrollmentHeartbeatResult = await enrollmentHeartbeat;
  assert.equal(enrollmentHeartbeatResult.enrollmentId, inventoryInvitation.enrollmentId);
  assert.equal(enrollmentHeartbeatResult.state, 'current');
  assert.equal(enrollmentHeartbeatResult.collector.collectorId, registered.collectorId);
  assert.equal(new URL(page.url()).searchParams.get('enrollmentId'), inventoryInvitation.enrollmentId);
  await savedEnrollment.getByRole('link', { name: 'Open this host in the Collector registry', exact: true }).click();
  await page.waitForURL(url => url.pathname === '/runtime' && url.searchParams.get('hostIdentity') === hostIdentity);
  await hostCard.getByText('Docker inventory enabled', { exact: false }).waitFor();
  const inventoryStatusResponse = captureResponse('GET', `/api/browse/collectors/${registered.collectorId}/inventory`).then(async response => {
    assert.equal(response.status(), 200);
    return response.json();
  });
  await hostCard.getByRole('link', { name: 'Open host inventory', exact: true }).click();
  const inventoryStatus = await inventoryStatusResponse;
  assert.equal(inventoryStatus.lastComplete.workloadCount, 1);
  const fullSnapshotId = inventoryStatus.lastComplete.snapshotId;
  await page.getByRole('heading', { name: 'web', exact: true }).waitFor();
  assert.equal(await page.getByText('DO_NOT_EXPORT', { exact: false }).count(), 0);
  // Synthetic scanner output only; real approval, CLI grant enrollment, durable
  // client lease/upload and the normal Finding worker are exercised end to end.
  const inventoryUrl = page.url();
  const runtimeFixture = fileURLToPath(new URL('../../api/tests/runtime_workflow_fixture.py', import.meta.url));
  const fixtureCommand = mode => execFileSync(process.env.REPOCHECK_WORKFLOW_PYTHON, [runtimeFixture, mode, process.env.REPOCHECK_WORKFLOW_FIXTURE_DIR], {
    env: collectorEnvironment, encoding: 'utf8', timeout: 25000, windowsHide: true,
  }).trim();
  const manifest = JSON.parse(fixtureCommand('prepare'));
  await page.goto(`${origin.origin}/runtime`);
  await connect();
  await page.getByText('Approve a measured local profile', { exact: true }).click();
  await page.getByLabel('Public runtime scan profile manifest', { exact: true }).fill(JSON.stringify(manifest));
  await page.getByRole('button', { name: 'Review runtime profile', exact: true }).click();
  const approving = captureResponse('POST', '/api/browse/runtime/scan-profiles');
  await page.getByRole('button', { name: 'Approve reviewed runtime profile', exact: true }).click();
  const profileResponse = await approving;
  assert.equal(profileResponse.status(), 201);
  const approvedProfile = await profileResponse.json();
  await page.goto(inventoryUrl);
  await connect();
  await page.getByLabel('Profile for a new scan grant', { exact: true }).selectOption(approvedProfile.profileId);
  const granting = captureResponse('POST', `/api/browse/collectors/${registered.collectorId}/scan-grants`);
  await page.getByRole('button', { name: 'Create host scan credential', exact: true }).click();
  const grantResponse = await granting;
  assert.equal(grantResponse.status(), 201);
  const scanGrant = await grantResponse.json();
  await page.getByLabel('Host scan credential', { exact: true }).waitFor();
  assert.equal(await page.getByLabel('Host scan credential', { exact: true }).inputValue(), scanGrant.scanCredential);
  assert.match(collectorCommand('scan-enroll', ['--profile-config', join(process.env.REPOCHECK_WORKFLOW_FIXTURE_DIR, 'fixture-profile.json'), '--token-stdin'], `${scanGrant.scanCredential}\n`), /Collector scan grant connected/);
  await page.getByRole('button', { name: 'Clear host scan credential', exact: true }).click();
  await page.getByLabel('Active host scan profile', { exact: true }).selectOption(approvedProfile.profileId);
  const requesting = captureResponse('POST', `/api/browse/collectors/${registered.collectorId}/scans`);
  await page.getByRole('button', { name: 'Request runtime vulnerability scans', exact: true }).click();
  const requestedResponse = await requesting;
  assert.equal(requestedResponse.status(), 201);
  const requestedScans = await requestedResponse.json();
  assert.equal(requestedScans.items.length, 1);
  assert.equal(requestedScans.items[0].status, 'queued');
  await page.getByText(/^Requested 1 unique image scan\./).waitFor();
  assert.match(fixtureCommand('run'), /controlled runtime upload accepted/);
  let verified;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const observing = captureResponse('GET', `/api/browse/collectors/${registered.collectorId}/runtime-findings`);
    await page.getByRole('button', { name: 'Refresh runtime scans', exact: true }).click();
    verified = await (await observing).json();
    if (verified.items.length) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(verified.overallClean, null);
  assert.equal(verified.assessmentScope, 'vulnerability_only');
  assert.equal(verified.items.length, 1);
  assert.equal(verified.items[0].workloadIds.length, 1);
  await page.getByRole('link').filter({ has: page.getByLabel(`Identifier ${verified.items[0].findingId}`, { exact: true }) }).waitFor();
  assert.equal(await page.getByText('DO_NOT_EXPORT_RUNTIME_SCAN', { exact: false }).count(), 0);
  assert.equal((await page.locator('main.workspace-main').innerText()).includes(scanGrant.scanCredential), false);
  const acceptedScan = verified.items[0].scanId;
  await page.goto(`${origin.origin}/nexus/runtime?host=${registered.collectorId}`);
  await connect();
  // The strict screen reader consumes the real proxy/API response. Assert its
  // rendered facts rather than a CDP body handle released during navigation.
  await page.getByRole('heading', { name: 'Entities and relationships', exact: true }).waitFor();
  await page.getByText(/Loaded: 1 hosts, 1 workloads, 1 host\/config observations and 1 host\/config\/Finding relationships/).waitFor();
  await page.getByText(/Reduced motion is active/).waitFor();
  assert.equal(await page.getByText('The runtime response does not match', { exact: false }).count(), 0);
  await page.getByRole('button', { name: 'web', exact: true }).click();
  await page.getByRole('heading', { name: 'Verified relationships', exact: true }).waitFor();
  const baselineCapturing=captureResponse('POST', '/api/browse/nexus/captures').then(async response=>{assert.equal(response.status(),201);return response.json();});
  await page.getByRole('button',{name:'Capture current canonical view',exact:true}).click();
  const runtimeBaselineCapture=await baselineCapturing;
  assert.ok(readNexusCapture(runtimeBaselineCapture,runtimeBaselineCapture.organisationId));
  assert.equal(await verifyNexusCapture(runtimeBaselineCapture),true);
  await page.waitForURL(new RegExp(`captureId=${runtimeBaselineCapture.captureId}`));
  await page.getByRole('heading',{name:'Frozen capture',exact:true}).waitFor();
  const captureDownloading=page.waitForEvent('download');
  await page.getByRole('button',{name:'Download verified captured manifest',exact:true}).click();
  const captureDownload=await captureDownloading;
  assert.equal(captureDownload.suggestedFilename(),`nexus-capture-${runtimeBaselineCapture.captureId}.json`);
  const captureChunks=[];for await(const chunk of await captureDownload.createReadStream())captureChunks.push(chunk);
  assert.equal(await verifyNexusCaptureExport(new Uint8Array(Buffer.concat(captureChunks)),runtimeBaselineCapture.manifestDigest),true);
  await page.goto(`${origin.origin}/nexus/runtime?host=${registered.collectorId}`);
  await connect();
  await page.getByRole('link', { name: 'Show runtime impact', exact: true }).click();
  await page.getByRole('heading', { name: 'Runtime Blast Radius', exact: true }).waitFor();
  await page.getByText(/This view follows only the selected Finding/).waitFor();
  const selectedRuntimeSnapshot = fullSnapshotId;
  await page.goto(`${origin.origin}/nexus/runtime?host=${registered.collectorId}&snapshot=${registered.collectorId}:${selectedRuntimeSnapshot}`);
  await connect();
  await page.getByText(/Pinned historical inventory; vulnerability state unassessed/).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Show runtime impact', exact: true }).count(), 0);
  await page.goto(inventoryUrl);
  await connect();
  await page.getByRole('link', { name: /^Open accepted scan/ }).click();
  await page.getByText('Runtime image configuration', { exact: true }).waitFor();
  await page.goto(inventoryUrl);
  await connect();
  await page.getByRole('link', { name: 'Open host estate policy and action queue', exact: true }).click();
  await page.getByRole('heading', { name: 'Current estate readiness', exact: true }).waitFor();
  const estateRecording = captureResponse('POST', `/api/browse/collectors/${registered.collectorId}/estate-evaluations`);
  await page.getByRole('button', { name: 'Record current estate decision', exact: true }).click();
  const estateResponse = await estateRecording;
  assert.equal(estateResponse.status(), 200);
  const estateRecord = await estateResponse.json();
  assert.ok(readEstateDetail(estateRecord, registered.collectorId, inventoryInvitation.hostIdentity));
  assert.equal(estateRecord.assessmentScope, 'vulnerability_only');
  assert.equal(estateRecord.overallClean, null);
  assert.ok(estateRecord.result.actions.some(item => item.findingId === verified.items[0].findingId));
  await page.waitForURL(new RegExp(`evaluationId=${estateRecord.evaluationId}`));
  await page.getByRole('button', { name: 'Replay estate decision', exact: true }).click();
  await page.getByText(`Reproduced: ${estateRecord.decision[0].toUpperCase()}${estateRecord.decision.slice(1)} with an identical decision digest.`, { exact: true }).waitFor();
  const estateDefinition = structuredClone(estateRecord.definition);
  estateDefinition.version = 'estate-browser-v2';
  estateDefinition.title = 'Fixture strict estate intelligence';
  estateDefinition.rules.unknownIntelligence.effect = 'block';
  await page.getByText('Register an estate policy version', { exact: true }).click();
  await page.getByLabel('Estate policy definition JSON', { exact: true }).fill(JSON.stringify(estateDefinition));
  await page.getByRole('button', { name: 'Review estate policy definition', exact: true }).click();
  const estateRegistering = captureResponse('POST', '/api/browse/policies/versions');
  await page.getByRole('button', { name: 'Register reviewed estate policy', exact: true }).click();
  const estateVersionResponse = await estateRegistering;
  assert.equal(estateVersionResponse.status(), 201);
  const estateVersion = await estateVersionResponse.json();
  await page.getByLabel('Estate policy version to review', { exact: true }).selectOption(estateVersion.policyVersionId);
  await page.getByRole('button', { name: 'Activate selected estate policy', exact: true }).click();
  await page.getByText('estate-browser-v2 is active for future estate decisions. Retained decisions keep their original policy.', { exact: true }).waitFor();
  await page.getByText('Evidence or policy changed since the latest recorded decision. Record a new decision to retain the current explanation.', { exact: true }).waitFor();
  // Old replay remains byte-stable after a different policy becomes active.
  await page.getByRole('button', { name: 'Replay estate decision', exact: true }).click();
  await page.getByText(`Reproduced: ${estateRecord.decision[0].toUpperCase()}${estateRecord.decision.slice(1)} with an identical decision digest.`, { exact: true }).waitFor();
  assert.equal(await page.getByText('DO_NOT_EXPORT_RUNTIME_SCAN', { exact: false }).count(), 0);
  // Build the actual admin schedule flow. A tests-only owned-DB helper advances
  // one due instant, then invokes the production scheduler with real API facts.
  // This does not assert a real one-hour wait or PostgreSQL concurrency.
  const schedulePath = `/api/browse/collectors/${registered.collectorId}/estate-schedule`;
  const scheduleRegion = page.getByRole('region', { name: 'Periodic estate evaluations', exact: true });
  await scheduleRegion.getByRole('checkbox', { name: 'Enable periodic evaluations', exact: true }).waitFor();
  assert.equal(await scheduleRegion.getByRole('checkbox').isChecked(), false);
  const scheduleMutation = () => captureResponse('POST', schedulePath)
    .then(async response => ({ status: response.status(), body: await response.json() }));
  await scheduleRegion.getByRole('checkbox').check();
  const enablingSchedule = scheduleMutation();
  await scheduleRegion.getByRole('button', { name: 'Save estate schedule', exact: true }).click();
  const enabledScheduleResponse = await enablingSchedule;
  assert.equal(enabledScheduleResponse.status, 200);
  const enabledSchedule = readEstateSchedule(enabledScheduleResponse.body, registered.collectorId);
  assert.ok(enabledSchedule?.enabled);
  assert.ok(Date.parse(enabledSchedule.nextDueAt) > Date.now() + 3500_000);
  const schedulerFixture = fileURLToPath(new URL('../../api/tests/estate_scheduler_browser_fixture.py', import.meta.url));
  const scheduledExecution = JSON.parse(execFileSync(process.env.REPOCHECK_WORKFLOW_PYTHON,
    [schedulerFixture, process.env.REPOCHECK_WORKFLOW_FIXTURE_DIR, registered.collectorId, enabledSchedule.scheduleId],
    { encoding: 'utf8', windowsHide: true, timeout: 30_000 }));
  await scheduleRegion.getByRole('button', { name: 'Refresh schedule', exact: true }).click();
  await scheduleRegion.getByRole('button', { name: 'Verify recorded result', exact: true }).click();
  const scheduledLink = scheduleRegion.getByRole('link', { name: 'Open recorded evaluation', exact: true });
  await scheduledLink.waitFor();
  const scheduledJobsResponse = await page.request.get(`${origin.origin}/api/browse/collectors/${registered.collectorId}/estate-jobs?limit=25&offset=0`, { headers });
  assert.equal(scheduledJobsResponse.status(), 200);
  const scheduledJobs = readEstateJobs(await scheduledJobsResponse.json(), registered.collectorId);
  assert.ok(scheduledJobs && scheduledJobs.items.length === 1);
  const scheduledJob = scheduledJobs.items[0];
  assert.equal(scheduledJob.jobId, scheduledExecution.jobId);
  assert.equal(scheduledJob.policy.policyVersionId, estateVersion.policyVersionId);
  assert.equal(scheduledJob.status, 'completed');
  await scheduledLink.click();
  await page.waitForURL(new RegExp(`evaluationId=${scheduledExecution.evaluationId}`));
  const scheduledDetailResponse = await page.request.get(`${origin.origin}/api/browse/collectors/${registered.collectorId}/estate-evaluations/${scheduledExecution.evaluationId}`, { headers });
  assert.equal(scheduledDetailResponse.status(), 200);
  const scheduledDetail = readEstateDetail(await scheduledDetailResponse.json(), registered.collectorId, inventoryInvitation.hostIdentity, scheduledExecution.evaluationId);
  assert.ok(scheduledDetail && matchesEstateJobEvaluation(scheduledJob, scheduledDetail));
  assert.equal(scheduledDetail.evaluatedBy.actorType, 'system');
  await page.getByText('This system job does not represent a human approval.', { exact: false }).waitFor();
  await page.getByRole('button', { name: 'Replay estate decision', exact: true }).click();
  await page.getByText(`Reproduced: ${scheduledDetail.decision[0].toUpperCase()}${scheduledDetail.decision.slice(1)} with an identical decision digest.`, { exact: true }).waitFor();
  // Another administrator wins CAS while this page retains its older revision.
  await scheduleRegion.getByRole('checkbox').waitFor();
  const changedScheduleResponse = await page.request.post(`${origin.origin}${schedulePath}`, {
    headers, data: { schemaVersion: 'estate-schedule-request-v1', expectedRevision: enabledSchedule.revision, enabled: true, intervalSeconds: 7200 },
  });
  assert.equal(changedScheduleResponse.status(), 200);
  await scheduleRegion.getByRole('checkbox').uncheck();
  const conflictingSchedule = scheduleMutation();
  await scheduleRegion.getByRole('button', { name: 'Save estate schedule', exact: true }).click();
  assert.equal((await conflictingSchedule).status, 409);
  await scheduleRegion.getByText(/Another administrator changed this schedule/).waitFor();
  await scheduleRegion.getByRole('button', { name: 'Refresh schedule', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('input[type="number"][min="3600"]')?.value === '7200');
  await scheduleRegion.getByRole('checkbox').uncheck();
  const disablingSchedule = scheduleMutation();
  await scheduleRegion.getByRole('button', { name: 'Save estate schedule', exact: true }).click();
  const disabledScheduleResponse = await disablingSchedule;
  assert.equal(disabledScheduleResponse.status, 200);
  const disabledSchedule = readEstateSchedule(disabledScheduleResponse.body, registered.collectorId);
  assert.ok(disabledSchedule && !disabledSchedule.enabled && disabledSchedule.nextDueAt === null);
  // Public profile metadata is synthetic. Default dispatch is off and no native
  // qualification, source fetch, signing key or external scan is fabricated.
  await page.goto(`${origin.origin}/assessments`);
  await connect();
  await page.getByText('Approve an assessment executor profile', { exact: true }).click();
  const assessmentManifest = { ...manifest, schemaVersion: 'assessment-executor-manifest-v1', profileName: 'external-quick-offline-v1', commandTemplateVersion: 'trivy-assessment-quick-v1',
    imageReference: `example.invalid/synthetic-scanner@sha256:${'d'.repeat(64)}`, executorArtifactDigest: `sha256:${'e'.repeat(64)}`, isolationProfile: 'docker-rootless-isolated-v1', isolationEnvironmentDigest: `sha256:${'f'.repeat(64)}`, limits: ASSESSMENT_LIMITS };
  await page.getByLabel('Public assessment executor manifest', { exact: true }).fill(JSON.stringify(assessmentManifest));
  await page.getByRole('button', { name: 'Review assessment profile', exact: true }).click();
  const approvingAssessment = captureResponse('POST', '/api/browse/external-assessments/profiles');
  await page.getByRole('button', { name: 'Approve reviewed assessment profile', exact: true }).click();
  const approvedAssessmentResponse = await approvingAssessment;
  assert.equal(approvedAssessmentResponse.status(), 201);
  const externalProfile = readAssessmentProfile(await approvedAssessmentResponse.json());
  assert.ok(externalProfile);
  assert.equal(await verifyAssessmentProfile(externalProfile), true);
  assert.equal(externalProfile.executionStatus, 'unqualified');
  await page.getByLabel('Public GitHub repository URL', { exact: true }).fill('https://github.com/Acme/widget.git');
  await page.getByLabel('Requested ref', { exact: true }).fill('branch:feature/c++');
  await page.getByLabel('Assessment profile', { exact: true }).selectOption(externalProfile.profileId);
  const requestingAssessment = captureResponse('POST', '/api/browse/external-assessments');
  await page.getByRole('button', { name: 'Request repository assessment', exact: true }).click();
  const requestedAssessmentResponse = await requestingAssessment;
  assert.equal(requestedAssessmentResponse.status(), 201);
  const externalJob = readAssessmentJob(await requestedAssessmentResponse.json());
  assert.ok(externalJob);
  assert.equal(externalJob.status, 'blocked');
  assert.equal(externalJob.repositoryUrl, 'https://github.com/acme/widget');
  assert.equal(externalJob.resolvedSha, null);
  assert.equal(externalJob.scanId, null);
  await page.waitForURL(new RegExp(`/assessments/${externalJob.jobId}$`));
  await page.getByRole('heading', { name: 'Source and execution', exact: true }).waitFor();
  await page.getByText(/Execution is pending a currently valid signed native qualification/).waitFor();
  await page.getByRole('button', { name: 'Cancel repository assessment', exact: true }).click();
  const cancellingAssessment = captureResponse('POST', `/api/browse/external-assessments/${externalJob.jobId}/cancel`);
  await page.getByRole('button', { name: 'Confirm cancel repository assessment', exact: true }).click();
  const cancelledAssessmentResponse = await cancellingAssessment;
  assert.equal(cancelledAssessmentResponse.status(), 200);
  const cancelledAssessment = readAssessmentJob(await cancelledAssessmentResponse.json(), externalJob.jobId);
  assert.equal(cancelledAssessment?.status, 'cancelled');
  await page.getByText('The unaccepted assessment request was cancelled.', { exact: true }).waitFor();
  await page.getByRole('link', { name: 'Back to repository assessments', exact: true }).click();
  await page.getByRole('link', { name: externalJob.repositoryUrl, exact: true }).waitFor();
  await page.goto(inventoryUrl);
  await connect();
  await page.getByRole('button', { name: 'Revoke scan credential', exact: true }).click();
  const revokingGrant = captureResponse('POST', `/api/browse/collectors/${registered.collectorId}/scan-grants/${scanGrant.grantId}/revoke`);
  await page.getByRole('button', { name: 'Confirm revoke scan credential', exact: true }).click();
  assert.equal((await revokingGrant).status(), 200);
  await page.getByRole('link').filter({ has: page.getByLabel(`Identifier ${acceptedScan}`, { exact: true }) }).first().waitFor();
  assert.match(inventoryFixtureCommand('partial'), /partial/);
  await page.getByRole('button', { name: 'Refresh host inventory', exact: true }).click();
  await page.getByText(/The latest attempt was incomplete:/).waitFor();
  await page.getByRole('heading', { name: 'web', exact: true }).waitFor();
  assert.equal(await page.getByText(/Workload disappeared/i).count(), 0);
  assert.match(inventoryFixtureCommand('empty'), /complete/);
  await page.getByRole('button', { name: 'Refresh host inventory', exact: true }).click();
  await page.getByText(/Workload disappeared/i).waitFor();
  await page.getByRole('heading', { name: 'web', exact: true }).waitFor({ state: 'detached' });
  await page.getByRole('link').filter({ has: page.getByLabel(`Identifier ${fullSnapshotId}`, { exact: true }) }).click();
  await page.getByRole('heading', { name: 'web', exact: true }).waitFor();
  await page.getByText(/Viewing a fixed retained snapshot/).waitFor();
  await page.goto(`${origin.origin}/nexus/runtime?host=${registered.collectorId}`);
  await connect();
  await page.getByRole('heading',{name:'Entities and relationships',exact:true}).waitFor();
  const targetCapturing=captureResponse('POST', '/api/browse/nexus/captures').then(async response=>{assert.equal(response.status(),201);return response.json();});
  await page.getByRole('button',{name:'Capture current canonical view',exact:true}).click();
  const runtimeTargetCapture=await targetCapturing;
  assert.equal(runtimeTargetCapture.scopeDigest,runtimeBaselineCapture.scopeDigest);
  assert.equal(runtimeTargetCapture.manifest.facts.bounds.loadedWorkloadCount,0);
  const compareQuery=new URLSearchParams({captureId:runtimeTargetCapture.captureId,baselineId:runtimeBaselineCapture.captureId,sceneType:runtimeTargetCapture.sceneType,scopeDigest:runtimeTargetCapture.scopeDigest});
  await page.goto(`${origin.origin}/nexus/time?${compareQuery}`);
  await connect();
  await page.getByRole('heading',{name:'Two-capture comparison',exact:true}).waitFor();
  await page.getByText(runtimeBaselineCapture.manifest.coverage.complete&&runtimeTargetCapture.manifest.coverage.complete?/it does not mean resolved, fixed or deleted/:/Absence comparisons are unknown/).waitFor();
  const canonicalFinding=await page.request.get(`${origin.origin}/api/browse/findings/${verified.items[0].findingId}`,{headers:{'x-repocheck-user':'local-admin'}});
  assert.equal(canonicalFinding.status(),200);assert.equal((await canonicalFinding.json()).state,'active');
  const timeQuery=new URLSearchParams({sceneType:runtimeBaselineCapture.sceneType,scopeDigest:runtimeBaselineCapture.scopeDigest,at:runtimeBaselineCapture.capturedAt});
  await page.goto(`${origin.origin}/nexus/time?${timeQuery}`);
  await connect();
  await page.getByRole('link',{name:'Open this capture',exact:true}).click();
  await page.getByRole('heading',{name:'Frozen capture',exact:true}).waitFor();
  await page.getByRole('button',{name:'web',exact:true}).waitFor();
  const absentTime=new URLSearchParams({sceneType:runtimeBaselineCapture.sceneType,scopeDigest:runtimeBaselineCapture.scopeDigest,at:'2000-01-01T00:00:00.000000Z'});
  await page.goto(`${origin.origin}/nexus/time?${absentTime}`);
  await connect();
  await page.getByText(/No retained capture exists at or before this time/).waitFor();
  await page.goto(`${origin.origin}/lab/challenges`);
  await connect();
  await page.getByLabel('Curated registration JSON', { exact: true }).fill(readFileSync(fileURLToPath(new URL('../../../fixtures/benchmarks/python-http-upload-v1/registration.json', import.meta.url)), 'utf8'));
  await page.getByRole('button', { name: 'Review challenge metadata', exact: true }).click();
  const labRegistering = captureResponse('POST', '/api/browse/lab/challenges');
  await page.getByRole('button', { name: 'Register reviewed challenge version', exact: true }).click();
  const labRegisteredHttp = await labRegistering;
  assert.equal(labRegisteredHttp.status(), 201);
  const labChallenge = await labRegisteredHttp.json();
  assert.equal(labChallenge.readiness.reason, 'LAB_EXECUTOR_UNQUALIFIED');
  assert.equal(labChallenge.manifest.functionalSuite.caseIds.length, 5);
  assert.equal(labChallenge.manifest.securitySuite.caseIds.length, 9);
  assert.equal(JSON.stringify(labChallenge).includes('Deliberately incomplete Agent Lab starter'), false);
  await page.waitForURL(new RegExp(`/lab/challenges/${labChallenge.challengeVersionId}$`));
  await page.getByText(/Challenge registration does not authorize execution/).waitFor();
  await page.getByRole('button', { name: 'Withdraw challenge version', exact: true }).click();
  const labWithdrawing = captureResponse('POST', `/api/browse/lab/challenges/${labChallenge.challengeVersionId}/withdraw`);
  await page.getByRole('button', { name: 'Confirm withdraw challenge version', exact: true }).click();
  const labWithdrawnHttp = await labWithdrawing;
  assert.equal(labWithdrawnHttp.status(), 200);
  const labWithdrawn = await labWithdrawnHttp.json();
  assert.equal(labWithdrawn.manifestDigest, labChallenge.manifestDigest);
  assert.ok(labWithdrawn.withdrawnAt);
  await page.getByText(/Challenge version withdrawn\. Its immutable manifest/).waitFor();
  await page.goto(`${origin.origin}/settings?section=intelligence`);
  await connect();
  await page.getByRole('heading', { name: 'Intelligence feeds', exact: true }).waitFor();
  await page.getByText(/Intelligence dispatch is disabled by the operator/).waitFor();
  const feedChange = provider => captureResponse('POST', `/api/browse/intelligence/providers/${provider}/configuration`)
    .then(async response => { assert.equal(response.status(), 200); return response.json(); });
  await page.getByRole('checkbox', { name: 'Enable cisa-kev refresh', exact: true }).check();
  const kevSaving = feedChange('cisa-kev');
  await page.getByRole('button', { name: 'Save cisa-kev configuration', exact: true }).click();
  const kevConfiguration = readIntelligenceManagement(await kevSaving, runtimeBaselineCapture.organisationId);
  assert.ok(kevConfiguration && kevConfiguration.providers[0].enabled && !kevConfiguration.dispatchAvailable);
  assert.equal(kevConfiguration.providers[0].snapshotId, null);
  await page.getByLabel('EPSS CVE selection', { exact: true }).fill('CVE-2026-2000, CVE-2026-1000');
  await page.getByRole('checkbox', { name: 'Enable first-epss refresh', exact: true }).check();
  const epssSaving = feedChange('first-epss');
  await page.getByRole('button', { name: 'Save first-epss configuration', exact: true }).click();
  const epssConfiguration = readIntelligenceManagement(await epssSaving, runtimeBaselineCapture.organisationId);
  assert.ok(epssConfiguration && epssConfiguration.providers[1].enabled && !epssConfiguration.dispatchAvailable);
  assert.deepEqual(epssConfiguration.providers[1].requestedCves, ['CVE-2026-1000', 'CVE-2026-2000']);
  assert.ok(epssConfiguration.providers.every(provider => provider.snapshotId === null && provider.lastSuccessfulRefreshAt === null));
  for (const provider of ['cisa-kev', 'first-epss']) {
    await page.getByRole('checkbox', { name: `Enable ${provider} refresh`, exact: true }).uncheck();
    const disabling = feedChange(provider);
    await page.getByRole('button', { name: `Save ${provider} configuration`, exact: true }).click();
    const disabled = readIntelligenceManagement(await disabling, runtimeBaselineCapture.organisationId);
    assert.ok(disabled && !disabled.providers.find(row => row.provider === provider).enabled);
  }
  await page.goto(`${origin.origin}/settings?section=human-access`);
  await connect();
  await page.getByRole('heading', { name: 'Human access', exact: true }).waitFor();
  const membersResponse = await page.request.get(`${origin.origin}/api/browse/admin/human-access?limit=25&offset=0`, { headers });
  assert.equal(membersResponse.status(), 200);
  const members = readHumanAccess(await membersResponse.json(), runtimeBaselineCapture.organisationId);
  assert.ok(members);
  const accessMember = members.items.find(item => item.displayName === 'Workflow access member');
  assert.ok(accessMember && accessMember.role === 'viewer' && accessMember.revision === 1);
  const projectsResponse = await page.request.get(`${origin.origin}/api/browse/admin/human-access/projects?limit=25&offset=0`, { headers });
  assert.equal(projectsResponse.status(), 200);
  const accessProjects = readHumanAccessProjects(await projectsResponse.json(), runtimeBaselineCapture.organisationId);
  const accessProject = accessProjects?.items.find(item => item.name === 'Workflow access project');
  assert.ok(accessProject);
  await page.goto(`${origin.origin}/settings?section=human-access&projectId=${accessProject.projectId}`);
  await connect();
  await page.getByRole('button', { name: 'Choose member to assign', exact: true }).click();
  await page.getByRole('searchbox', { name: 'Member display name', exact: true }).fill('Workflow access member');
  const memberSearchResponse = page.waitForResponse(response => {
    const url = new URL(response.url());
    return response.request().method() === 'GET' && url.pathname === '/api/browse/admin/human-access'
      && !url.searchParams.has('projectId') && url.searchParams.get('search') === 'Workflow access member';
  });
  await page.getByRole('button', { name: 'Search members', exact: true }).click();
  assert.equal((await memberSearchResponse).status(), 200);
  await page.getByRole('row').filter({ hasText: 'Workflow access member' }).getByRole('button', { name: 'Start assignment draft', exact: true }).click();
  await page.getByRole('button', { name: 'Review local access change', exact: true }).click();
  const projectAssignmentSaved = captureResponse('POST', `/api/browse/admin/human-access/${accessMember.userId}`);
  await page.getByRole('button', { name: 'Apply reviewed local access', exact: true }).click();
  const projectAssignmentResponse = await projectAssignmentSaved;
  assert.equal(projectAssignmentResponse.status(), 200);
  const projectAssignment = (await projectAssignmentResponse.json()).member;
  assert.equal(projectAssignment.role, 'viewer');
  assert.equal(projectAssignment.revision, 2);
  assert.deepEqual(projectAssignment.projectIds, [accessProject.projectId]);
  await page.getByRole('table', { name: 'Explicit project assignments', exact: true }).getByRole('row').filter({ hasText: 'Workflow access member' }).waitFor();
  await page.getByRole('link', { name: 'Clear project filter', exact: true }).click();
  const organisationMembers = page.getByRole('table', { name: 'Existing organisation members', exact: true });
  await organisationMembers.getByRole('row').filter({ hasText: 'Workflow access member' }).getByRole('button', { name: 'Edit local access', exact: true }).click();
  await page.getByRole('combobox', { name: 'Local role', exact: true }).selectOption('developer');
  await page.getByRole('checkbox', { name: /^Workflow access project/ }).check();
  await page.getByRole('button', { name: 'Review local access change', exact: true }).click();
  const accessSaved = captureResponse('POST', `/api/browse/admin/human-access/${accessMember.userId}`);
  await page.getByRole('button', { name: 'Apply reviewed local access', exact: true }).click();
  const accessSavedResponse = await accessSaved;
  assert.equal(accessSavedResponse.status(), 200);
  const updatedMember = (await accessSavedResponse.json()).member;
  assert.equal(updatedMember.role, 'developer');
  assert.equal(updatedMember.revision, 3);
  assert.deepEqual(updatedMember.projectIds, [accessProject.projectId]);
  const staleAccess = await page.request.post(`${origin.origin}/api/browse/admin/human-access/${accessMember.userId}`, { headers, data: { schemaVersion: 'human-access-change-v1', expectedRevision: 1, role: 'viewer', projectIds: [] } });
  assert.equal(staleAccess.status(), 409);
  assert.equal((await staleAccess.json()).error.code, 'ACCESS_REVISION_CONFLICT');
  await page.goto(`${origin.origin}/settings?section=human-access&projectId=${accessProject.projectId}`);
  await connect();
  await page.getByRole('row').filter({ hasText: 'Workflow access member' }).getByRole('button', { name: 'Start removal draft', exact: true }).click();
  await page.getByRole('button', { name: 'Review local access change', exact: true }).click();
  const removalSaved = captureResponse('POST', `/api/browse/admin/human-access/${accessMember.userId}`);
  await page.getByRole('button', { name: 'Apply reviewed local access', exact: true }).click();
  const removalResponse = await removalSaved;
  assert.equal(removalResponse.status(), 200);
  const removedAssignment = (await removalResponse.json()).member;
  assert.equal(removedAssignment.role, 'developer');
  assert.equal(removedAssignment.revision, 4);
  assert.deepEqual(removedAssignment.projectIds, []);
  await page.getByText('No explicit assignments to this project.', { exact: true }).waitFor();
  await page.getByRole('link', { name: 'Clear project filter', exact: true }).click();
  await organisationMembers.waitFor();
  await page.getByRole('button', { name: 'Refresh local access', exact: true }).click();
  const meAccessResponse = await page.request.get(`${origin.origin}/api/browse/me`, { headers });
  const meAccess = await meAccessResponse.json();
  await organisationMembers.getByRole('row').filter({ has: page.getByLabel(`Identifier ${meAccess.actor_id}`, { exact: true }) }).getByRole('button', { name: 'Edit local access', exact: true }).click();
  await page.getByRole('combobox', { name: 'Local role', exact: true }).selectOption('viewer');
  await page.getByRole('button', { name: 'Review local access change', exact: true }).click();
  const lastAdminRefused = captureResponse('POST', `/api/browse/admin/human-access/${meAccess.actor_id}`);
  await page.getByRole('button', { name: 'Apply reviewed local access', exact: true }).click();
  const lastAdminResponse = await lastAdminRefused;
  assert.equal(lastAdminResponse.status(), 409);
  assert.equal((await lastAdminResponse.json()).error.code, 'ACCESS_LAST_ADMIN');
  assert.equal((await (await page.request.get(`${origin.origin}/api/browse/me`, { headers })).json()).role, 'administrator');
  // The runtime scan above supplies a real active Finding and linked scan.
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto(origin.origin + '/actions');
  await connect();
  const queue = page.getByRole('region', { name: 'Finding action queue', exact: true });
  const findingLink = queue.getByRole('rowheader').getByRole('link').filter({
    has: page.getByLabel(`Identifier ${verified.items[0].findingId}`, { exact: true }),
  });
  await findingLink.waitFor();
  await fitsViewport();
  assert.ok(await queue.evaluate(element => element.scrollWidth <= element.clientWidth + 1));
  assert.equal(await queue.getByRole('columnheader').count(), 6);
  await tabTo(findingLink);
  await page.keyboard.press('Enter');
  const history = page.getByRole('region', { name: 'Linked scan records', exact: true });
  await history.waitFor();
  await fitsViewport();
  const checkScroll = async region => {
    await tabTo(region);
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(element => element.scrollLeft > 0, await region.elementHandle());
  };
  await tabTo(page.getByText('Stored contribution records', { exact: true }));
  await page.keyboard.press('Enter');
  await checkScroll(page.getByRole('region', { name: 'Stored risk contributions' }));
  await checkScroll(history);
  assert.deepEqual(errors, []);
  console.log('Workflow browser passed: API persistence/replay, release trust/Passport, Collector enrollment/inventory/runtime scans, estate record/replay/policies plus scheduled system decisions and CAS conflicts, Time Machine capture/export/comparison, Agent Lab catalogue, intelligence feed configuration/disable with dispatch off, scoped writes, audit and mobile interaction. SQLite, memory evidence and synthetic Docker/scanner fixtures; no live feed, native Docker/Trivy or release qualification.');
} finally {
  await browser.close();
}
