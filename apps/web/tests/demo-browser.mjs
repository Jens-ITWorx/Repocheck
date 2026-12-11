// Actual seeded domain services -> API -> production Next -> normal record views.
// Owned SQLite/memory evidence only; no native executor, live feed or SSO claim.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { readDemoStoryIndex } from '../lib/demo-stories.ts';
import { DEMO_SHARED_RUNTIME_CONFIG } from '../lib/demo-runtime-artifact.ts';
import { readNexusCapture, verifyNexusCapture, verifyNexusCaptureExport } from '../lib/nexus-history.ts';
import { readPassport } from '../lib/passports.ts';
import { readInventoryDetail } from '../lib/runtime-inventory.ts';

const { chromium } = createRequire(import.meta.url)('playwright');
const origin = new URL(process.env.REPOCHECK_WORKFLOW_BASE_URL ?? '');
assert.equal(origin.protocol, 'http:');
assert.equal(origin.hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 1000 }, reducedMotion: 'reduce' });
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const headers = { 'x-repocheck-user': 'local-admin' };
  const connect = async (view = page) => {
    await view.getByLabel('Development subject', { exact: true }).fill('local-admin');
    await view.getByRole('button', { name: 'Connect development identity', exact: true }).click();
    await view.locator('main.workspace-main').waitFor();
    await view.getByText('Northstar Labs', { exact: true }).first().waitFor();
  };
  const home = async () => {
    await page.goto(origin.origin);
    await connect();
    await page.getByRole('heading', { name: 'Explore the product workflow', exact: true }).waitFor();
    await page.getByRole('heading', { name: 'Explore the synthetic runtime estate', exact: true }).waitFor();
  };
  await home();
  await page.getByText('Demo dataset — synthetic security data', { exact: true }).waitFor();
  const meResponse = await page.request.get(`${origin.origin}/api/browse/me`, { headers });
  assert.equal(meResponse.status(), 200);
  const me = await meResponse.json();
  const organisationResponse = await page.request.get(`${origin.origin}/api/browse/organisations/${me.organisation_id}`, { headers });
  assert.equal(organisationResponse.status(), 200);
  const organisation = await organisationResponse.json();
  assert.equal(organisation.id, me.organisation_id);
  assert.equal(organisation.mode, 'demo');
  const indexResponse = await page.request.get(`${origin.origin}/api/browse/demo/stories`, { headers });
  assert.equal(indexResponse.status(), 200);
  const index = readDemoStoryIndex(await indexResponse.json(), organisation.id);
  assert.ok(index && index.schemaVersion === 'demo-story-index-v4');
  assert.equal(index.agents.status, 'prepared');
  assert.deepEqual(index.agents.execution, { source: 'synthetic', providerInvoked: false, modelInvoked: false, externalConsumerVerified: false });
  await page.locator('#demo-runtime-title').waitFor({ state: 'detached' });
  const fixtureIndexBytes = JSON.stringify(index);
  assert.ok(!fixtureIndexBytes.includes('vwce.') && !fixtureIndexBytes.includes('vwci.'));

  await page.getByRole('link', { name: 'Open the prepared agent task', exact: true }).click();
  await page.waitForURL(new RegExp(`/findings/${index.agents.findingId}#agent-tasks-${index.agents.findingId}$`));
  await page.getByRole('heading', { name: 'Agent remediation', exact: true }).waitFor();
  await page.getByText('Prepared', { exact: true }).first().waitFor();
  await page.getByText('Inconclusive', { exact: true }).first().waitFor();
  const tasksResponse = await page.request.get(`${origin.origin}/api/browse/agent-tasks?findingId=${index.agents.findingId}`, { headers });
  assert.equal(tasksResponse.status(), 200);
  const tasks = await tasksResponse.json();
  assert.ok(tasks.items.some(item => item.taskId === index.agents.taskId && item.status === 'prepared'));
  await home();

  await page.getByRole('link', { name: 'Open the reviewed lesson', exact: true }).click();
  await page.waitForURL(new RegExp(`/lessons/${index.learning.activeLessonId}$`));
  await page.getByRole('heading', { name: 'DEMO-DEPENDENCY-REVIEW', exact: true }).waitFor();
  await page.getByRole('heading', { name: 'Versions', exact: true }).waitFor();
  await home();
  await page.getByRole('link', { name: 'Follow the remediation flow', exact: true }).click();
  await page.getByRole('heading', { name: 'Remediation Flow', exact: true }).waitFor();
  await page.getByRole('heading', { name: 'Recorded relationships', exact: true }).waitFor();
  assert.ok(page.url().includes(`finding=${index.remediation.findingId}`));

  await home();
  await page.getByRole('link', { name: 'Open the synthetic Runtime Constellation', exact: true }).click();
  await page.getByRole('heading', { name: 'Runtime Constellation', exact: true }).waitFor();
  await page.getByRole('heading', { name: 'Entities and relationships', exact: true }).waitFor();
  assert.equal(new URL(page.url()).searchParams.getAll('host').length, 2);

  await home();
  const sharedHost = index.runtime.hosts.find(host => host.hostIdentity === 'nova-02');
  assert.ok(sharedHost);
  await page.getByRole('link', { name: 'Try the synthetic runtime artifact proof', exact: true }).click();
  await page.waitForURL(url => url.pathname === `/runtime/${sharedHost.collectorId}/artifacts` &&
    url.searchParams.get('snapshotId') === sharedHost.snapshotId &&
    url.searchParams.get('configDigest') === DEMO_SHARED_RUNTIME_CONFIG);
  const sample = page.getByRole('button', { name: 'Load synthetic manifest example', exact: true });
  const query = page.getByRole('button', { name: 'Query matching SBOMs', exact: true });
  await sample.click();
  await page.getByText('demo-index.json', { exact: false }).waitFor();
  await page.getByText('demo-manifest.json', { exact: false }).waitFor();
  assert.equal(await query.isDisabled(), true);
  await page.getByRole('button', { name: 'Review proof', exact: true }).click();
  const proofReply = page.waitForResponse(response => response.request().method() === 'POST' &&
    new URL(response.url()).pathname === `/api/browse/collectors/${sharedHost.collectorId}/inventory/snapshots/${sharedHost.snapshotId}/artifact-links/query`);
  await query.click();
  const proofResponse = await proofReply;
  assert.equal(proofResponse.status(), 200);
  const proof = await proofResponse.json();
  assert.equal(proof.configDigest, DEMO_SHARED_RUNTIME_CONFIG);
  assert.equal(proof.observedWorkloadCount, 2);
  assert.equal(proof.path.length, 2);
  const [linkedSbom] = proof.sboms;
  assert.equal(proof.sboms.length, 1);
  assert.equal(linkedSbom.componentCount, 1);
  await page.getByRole('button', { name: `Show in content graph for SBOM ${linkedSbom.sbomId}`, exact: true }).click();
  const selectedDeclaration = page.getByRole('complementary', { name: 'Selected entity' });
  const sbomLink = selectedDeclaration.getByRole('link', { name: 'Open SBOM declaration', exact: true });
  const detailUrl = new URL(await sbomLink.getAttribute('href'), origin);
  assert.equal(detailUrl.pathname, `/sboms/${linkedSbom.sbomId}`);
  assert.equal(detailUrl.searchParams.get('artifactDigest'), proof.artifactDigest);
  assert.equal(detailUrl.searchParams.get('evidenceId'), linkedSbom.evidenceId);
  const [sbomPage] = await Promise.all([page.waitForEvent('popup'), sbomLink.click()]);
  sbomPage.on('pageerror', error => errors.push(error.message));
  await connect(sbomPage);
  await sbomPage.getByRole('heading', { name: 'Document', exact: true }).waitFor();
  await sbomPage.getByRole('link', { name: 'synthetic-forge-utility 1.0.0', exact: true }).waitFor();
  await sbomPage.close();
  await selectedDeclaration.getByRole('link', { name: 'Open SBOM declaration', exact: true }).waitFor();

  await home();
  const runtimeHost = index.runtime.hosts.find(host => host.previousSnapshotId);
  assert.ok(runtimeHost);
  const { collectorId, hostIdentity, previousSnapshotId: snapshotId } = runtimeHost;
  const observation = await page.request.get(`${origin.origin}/api/browse/collectors/${collectorId}/inventory/snapshots/${snapshotId}`, { headers });
  assert.equal(observation.status(), 200);
  const inventory = readInventoryDetail(await observation.json(), collectorId, hostIdentity, snapshotId);
  assert.ok(inventory?.snapshot.complete && inventory.images.length);
  const { manifestDigest } = inventory.snapshot;
  const { configDigest } = inventory.images[0];
  const selectors = new URLSearchParams({ snapshotId, configDigest, manifestDigest });
  const inventoryHref = `/runtime/${collectorId}?${selectors}`;
  const proofHref = `/runtime/${collectorId}/artifacts?${selectors}`;
  const inventoryLinkName = 'Open configuration in selected inventory';
  const proofLinkName = 'Review artifact content proof';
  await page.getByRole('link', { name: `Inspect the earlier ${hostIdentity} snapshot`, exact: true }).click();
  await page.getByRole('link', { name: 'Explore this inventory in Nexus', exact: true }).click();
  const nexusPin = `${collectorId}:${snapshotId}:${manifestDigest}`;
  await page.waitForURL(url => url.pathname === '/nexus/runtime' && url.searchParams.get('snapshot') === nexusPin);
  const configRow = page.getByRole('row').filter({ has: page.getByRole('cell', { name: `${collectorId}/${configDigest}`, exact: true }) });
  await configRow.getByRole('button').click();
  const inspector = page.getByRole('complementary', { name: 'Selected entity' });
  await inspector.getByRole('link', { name: proofLinkName, exact: true }).waitFor();
  assert.equal(await inspector.getByRole('link', { name: proofLinkName, exact: true }).getAttribute('href'), proofHref);
  assert.equal(await inspector.getByRole('link', { name: inventoryLinkName, exact: true }).getAttribute('href'), inventoryHref);
  await page.getByRole('link', { name: 'Estate overview', exact: true }).click();
  await page.waitForURL(url => url.searchParams.get('view') === 'overview' && url.searchParams.get('snapshot') === nexusPin);
  const overviewUrl = new URL(page.url());
  const overviewInventoryLink = configRow.getByRole('link', { name: inventoryLinkName, exact: true });
  assert.equal(await overviewInventoryLink.getAttribute('href'), inventoryHref);
  await overviewInventoryLink.click();
  await page.waitForURL(url => url.pathname + url.search === inventoryHref);
  await page.getByText('Snapshot ID and manifest SHA-256 match the Collector receipt.').waitFor();
  const focusedProof = page.getByRole('link', { name: 'Verify artifact content and matching SBOMs', exact: true });
  assert.equal(await focusedProof.getAttribute('href'), proofHref);
  await focusedProof.click();
  await page.getByRole('heading', { name: 'Selected observation', exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Query matching SBOMs', exact: true }).isDisabled(), true);

  assert.notEqual(index.passport.manifestDigest, manifestDigest);
  overviewUrl.searchParams.set('snapshot', `${collectorId}:${snapshotId}:${index.passport.manifestDigest}`);
  await page.goto(overviewUrl.href);
  await connect();
  await page.getByText('The runtime response does not match the selected scope or evidence contract.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('link', { name: proofLinkName, exact: true }).count(), 0);

  await home();
  await page.getByRole('link', { name: 'Compare the seeded Time Machine captures', exact: true }).click();
  await page.getByRole('heading', { name: 'Two-capture comparison', exact: true }).waitFor();
  for (const captureId of [index.history.beforeCaptureId, index.history.afterCaptureId]) {
    const response = await page.request.get(`${origin.origin}/api/browse/nexus/captures/${captureId}`, { headers });
    assert.equal(response.status(), 200);
    const capture = readNexusCapture(await response.json(), organisation.id, captureId);
    assert.ok(capture && await verifyNexusCapture(capture));
    assert.equal(capture.scopeDigest, index.history.scopeDigest);
  }
  const selectedResponse = await page.request.get(`${origin.origin}/api/browse/nexus/captures/${index.history.afterCaptureId}`, { headers });
  const selectedCapture = readNexusCapture(await selectedResponse.json(), organisation.id, index.history.afterCaptureId);
  assert.ok(selectedCapture);
  const downloading = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download verified captured manifest', exact: true }).click();
  const download = await downloading;
  assert.equal(download.suggestedFilename(), `nexus-capture-${index.history.afterCaptureId}.json`);
  const downloadedPath = await download.path();
  assert.ok(downloadedPath);
  assert.ok(await verifyNexusCaptureExport(new Uint8Array(readFileSync(downloadedPath)), selectedCapture.manifestDigest));

  await home();
  await page.getByRole('link', { name: 'Open the synthetic Security Passport', exact: true }).click();
  await page.waitForURL(url => url.pathname === `/passports/${index.passport.passportId}` &&
    url.searchParams.get('manifestDigest') === index.passport.manifestDigest);
  await page.getByRole('heading', { name: 'Evidence coverage and gaps', exact: true }).waitFor();
  const passportResponse = await page.request.get(`${origin.origin}/api/browse/passports/${index.passport.passportId}`, { headers });
  assert.equal(passportResponse.status(), 200);
  const passport = readPassport(await passportResponse.json(), index.passport.passportId, organisation.id);
  assert.ok(passport && passport.gaps.length > 0);
  assert.equal(passport.manifestDigest, index.passport.manifestDigest);

  await home();
  const attributedLink = page.getByRole('link', { name: 'Inspect the attributed Passport supplement', exact: true });
  const attributedUrl = new URL(await attributedLink.getAttribute('href'), origin);
  assert.equal(attributedUrl.pathname, `/passports/${index.evidence.passportId}`);
  assert.equal(attributedUrl.hash, '#passport-supplements-title');
  assert.deepEqual([...attributedUrl.searchParams], [
    ['manifestDigest', index.evidence.passportManifestDigest],
    ['supplementId', index.evidence.supplementId],
    ['supplementManifestDigest', index.evidence.supplementManifestDigest],
  ]);
  await attributedLink.click();
  await page.getByRole('heading', { name: 'Retained attributed evidence', exact: true }).waitFor();
  const attributed = page.getByRole('region', { name: 'Attributed source and test supplements', exact: true });
  await attributed.getByText(index.evidence.supplementManifestDigest, { exact: true }).waitFor();
  await attributed.getByText('2 total · 1 passed · 1 failed · 0 errors · 0 skipped', { exact: true }).waitFor();
  await attributed.getByText(/test execution not independently verified/i).waitFor();

  attributedUrl.searchParams.set('supplementManifestDigest', index.passport.manifestDigest);
  const retainedDetailPath = `/api/browse/passports/${index.evidence.passportId}/supplements/${index.evidence.supplementId}`;
  const retainedDetail = page.waitForResponse(response => new URL(response.url()).pathname === retainedDetailPath);
  await page.goto(attributedUrl.href);
  await connect();
  assert.equal((await retainedDetail).status(), 200);
  await attributed.getByRole('heading', { name: 'The service could not complete this request', exact: true }).waitFor();
  assert.equal(await attributed.getByRole('heading', { name: 'Retained attributed evidence', exact: true }).count(), 0);
  assert.equal(await attributed.getByRole('button', { name: 'Download supplement JSON', exact: true }).count(), 0);
  assert.deepEqual(errors, []);
  console.log('Demo browser passed: seeded v4 workflow, exact runtime artifact proof and SBOM graph, Time Machine, and exact Passports and supplement with a wrong-digest refusal. SQLite and memory evidence with synthetic input.');
} finally {
  await browser.close();
}
