import { assert, writeNativeBrowserChecks } from "./qualification_assertions.mjs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REVISION = /^[0-9a-f]{40}$/;
const DIGEST = /^[0-9a-f]{64}$/i;

export function assertManagedInvocation(env = process.env, platform = process.platform) {
  if (Object.hasOwn(env, "REPOCHECK_QUALIFICATION_PROVIDER")) {
    // The Python parent verifies the immutable context and actual resource map
    // before spawning this browser-only child. These flags grant no authority.
    if (
      platform !== "linux" ||
      env.REPOCHECK_QUALIFICATION_PROVIDER !== "itworx.native-source-qualification/v2" ||
      Object.hasOwn(env, "GITEA_ACTIONS") ||
      env.REQUESTED_PROFILE !== "full" ||
      env.REPOCHECK_TEST_SERVICES !== "1" ||
      !/^vwqualification-[0-9a-f]{32}$/.test(env.REPOCHECK_TEST_COMPOSE_PROJECT ?? "")
    ) {
      throw new Error("Dogfood browser native invocation is invalid.");
    }
    return;
  }
  if (
    platform !== "linux" ||
    env.GITEA_ACTIONS !== "true" ||
    env.REQUESTED_PROFILE !== "full" ||
    env.REPOCHECK_TEST_SERVICES !== "1" ||
    !/^vwevidence-[0-9]+-[0-9]+$/.test(env.REPOCHECK_TEST_COMPOSE_PROJECT ?? "")
  ) {
    throw new Error("Dogfood browser acceptance requires the isolated managed FULL runner.");
  }
}

function required(env, name) {
  const value = env[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function identifier(env, name) {
  const value = required(env, name);
  if (!UUID.test(value)) throw new Error(`Invalid identifier in ${name}`);
  return value;
}

function parseFindingIds(value) {
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error("Invalid JSON in REPOCHECK_DOGFOOD_BROWSER_FINDING_IDS");
  }
  if (
    !Array.isArray(parsed) ||
    parsed.length > 1_000 ||
    parsed.some((id) => typeof id !== "string" || !UUID.test(id)) ||
    new Set(parsed).size !== parsed.length
  ) {
    throw new Error("Invalid findings list in REPOCHECK_DOGFOOD_BROWSER_FINDING_IDS");
  }
  return parsed;
}

export function readDogfoodBrowserInputs(env = process.env) {
  const rawBaseUrl = required(env, "REPOCHECK_DOGFOOD_BROWSER_BASE_URL");
  let base;
  try {
    base = new URL(rawBaseUrl);
  } catch {
    throw new Error("Invalid browser base URL");
  }
  const localOrigin = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/?$/.exec(rawBaseUrl);
  if (!localOrigin || Number(localOrigin[1]) > 65_535 || base.pathname !== "/") {
    throw new Error("Invalid browser base URL");
  }

  const token = required(env, "REPOCHECK_DOGFOOD_BROWSER_TOKEN");
  const organisationName = required(env, "REPOCHECK_DOGFOOD_BROWSER_ORG_NAME");
  const organisationId = identifier(env, "REPOCHECK_DOGFOOD_BROWSER_ORG_ID");
  const projectName = required(env, "REPOCHECK_DOGFOOD_BROWSER_PROJECT_NAME");
  const projectId = identifier(env, "REPOCHECK_DOGFOOD_BROWSER_PROJECT_ID");
  const scanId = identifier(env, "REPOCHECK_DOGFOOD_BROWSER_SCAN_ID");
  const evidenceId = identifier(env, "REPOCHECK_DOGFOOD_BROWSER_EVIDENCE_ID");
  const sourceRevision = required(env, "REPOCHECK_DOGFOOD_BROWSER_SOURCE_REVISION");
  if (!REVISION.test(sourceRevision)) {
    throw new Error("Invalid source revision in REPOCHECK_DOGFOOD_BROWSER_SOURCE_REVISION");
  }
  const reportDigest = required(env, "REPOCHECK_DOGFOOD_BROWSER_REPORT_DIGEST");
  if (!/^sha256:[0-9a-f]{64}$/i.test(reportDigest)) {
    throw new Error("Invalid report digest in REPOCHECK_DOGFOOD_BROWSER_REPORT_DIGEST");
  }
  const retainedReportSha256 = required(
    env,
    "REPOCHECK_DOGFOOD_BROWSER_RETAINED_REPORT_SHA256",
  );
  if (!DIGEST.test(retainedReportSha256)) {
    throw new Error("Invalid retained report digest in REPOCHECK_DOGFOOD_BROWSER_RETAINED_REPORT_SHA256");
  }

  const rawObservationCount = required(env, "REPOCHECK_DOGFOOD_BROWSER_OBSERVATION_COUNT");
  if (!/^(0|[1-9][0-9]{0,8})$/.test(rawObservationCount)) {
    throw new Error("Invalid observation count in REPOCHECK_DOGFOOD_BROWSER_OBSERVATION_COUNT");
  }
  const observationCount = Number(rawObservationCount);
  const findingIds = parseFindingIds(
    required(env, "REPOCHECK_DOGFOOD_BROWSER_FINDING_IDS"),
  );
  if ((findingIds.length === 0) !== (observationCount === 0)) {
    throw new Error("Finding and observation counts do not describe a consistent scan result");
  }

  const foreignToken = env.REPOCHECK_DOGFOOD_BROWSER_FOREIGN_TOKEN;
  const foreignName = env.REPOCHECK_DOGFOOD_BROWSER_FOREIGN_ORG_NAME;
  const foreignId = env.REPOCHECK_DOGFOOD_BROWSER_FOREIGN_ORG_ID;
  const hasForeignValues = [foreignToken, foreignName, foreignId].some(
    (value) => value !== undefined && value !== "",
  );
  let foreign = null;
  if (hasForeignValues) {
    if (![foreignToken, foreignName, foreignId].every((value) => typeof value === "string" && value.length > 0)) {
      throw new Error("Foreign-organisation browser inputs must be supplied together");
    }
    if (foreignToken === token || !UUID.test(foreignId) || foreignId === organisationId) {
      throw new Error("Invalid foreign-organisation browser inputs");
    }
    foreign = { token: foreignToken, name: foreignName, id: foreignId };
  }

  return {
    baseUrl: base.toString().replace(/\/$/, ""),
    token,
    organisationName,
    organisationId,
    projectName,
    projectId,
    scanId,
    evidenceId,
    sourceRevision,
    reportDigest,
    retainedReportSha256,
    observationCount,
    findingIds,
    foreign,
  };
}

async function connect(page, baseUrl, token, organisationName, organisationId) {
  const input = page.getByLabel("API token");
  await input.waitFor({ state: "visible" });
  assert.equal(await input.getAttribute("type"), "password");
  const baseOrigin = new URL(baseUrl).origin;
  const meResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.origin === baseOrigin && url.pathname === "/api/browse/me";
  });
  const organisationResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.origin === baseOrigin && url.pathname === `/api/browse/organisations/${organisationId}`;
  });
  const meResult = meResponse;
  const organisationResult = organisationResponse;
  await input.fill(token);
  await page.getByRole("button", { name: "Connect securely" }).click();
  await page.getByText(organisationName, { exact: true }).waitFor({ state: "visible" });
  await page.locator(".mode-badge--real").getByText("Live", { exact: true }).waitFor({
    state: "visible",
  });
  const [me, organisation] = await Promise.all([
    readJsonResponse(page, meResult, "/api/browse/me", token),
    readJsonResponse(page, organisationResult, `/api/browse/organisations/${organisationId}`, token),
  ]);
  assert.equal(me.status, 200);
  assert.equal(organisation.status, 200);
  const actor = me.body;
  const organisationRecord = organisation.body;
  assert.equal(actor.organisation_id, organisationId);
  assert.equal(organisationRecord.id, organisationId);
  assert.equal(organisationRecord.name, organisationName);
  assert.equal(organisationRecord.mode, "real");
}

// The workspace aborts and repeats some reads, so the observed browser response may
// have no retained body. Check that the UI request succeeded, then read the same
// tenant-scoped resource directly with the in-memory credential.
async function readJsonResponse(page, pending, path, token) {
  const response = await pending;
  const direct = await page.evaluate(async ({ path, token }) => {
    const reply = await fetch(path, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      cache: "no-store",
    });
    return { status: reply.status, body: reply.ok ? await reply.json() : null };
  }, { path, token });
  return { status: response.status() === 200 ? direct.status : response.status(), body: direct.body };
}

async function assertNoCredentialPersistence(page, tokens) {
  const inspected = await page.evaluate(() => ({
    local: Object.values(localStorage),
    session: Object.values(sessionStorage),
    html: document.documentElement.outerHTML,
  }));
  for (const token of tokens) {
    assert.equal(inspected.local.some((value) => value.includes(token)), false);
    assert.equal(inspected.session.some((value) => value.includes(token)), false);
    assert.equal(inspected.html.includes(token), false, "credential appeared in rendered HTML");
  }
}

async function openVisibleLink(page, href) {
  const link = page.locator(`a[href="${href}"]`).first();
  await link.waitFor({ state: "visible" });
  await link.click();
}

async function verifyPrimaryFlow(page, inputs) {
  await page.goto(inputs.baseUrl, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();

  await page.keyboard.press("Tab");
  assert.equal(
    await page.evaluate(() => document.activeElement?.textContent?.trim()),
    "Skip to content",
    "keyboard focus should expose the skip link first",
  );
  await page.keyboard.press("Enter");
  assert.equal(new URL(page.url()).hash, "#main-content");

  await connect(page, inputs.baseUrl, inputs.token, inputs.organisationName, inputs.organisationId);
  await assertNoCredentialPersistence(page, [inputs.token]);

  await page.getByRole("link", { name: "Projects", exact: true }).click();
  await page.getByRole("heading", { name: "Projects", exact: true }).waitFor();
  await openVisibleLink(page, `/projects/${inputs.projectId}`);
  await page.getByRole("heading", { name: inputs.projectName, exact: true }).waitFor();

  const scanResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.origin === new URL(inputs.baseUrl).origin &&
      url.pathname === `/api/browse/scans/${inputs.scanId}`;
  });
  await openVisibleLink(page, `/scans/${inputs.scanId}`);
  await page.getByRole("heading", { name: "Scan detail", exact: true }).waitFor();
  const scanMetadataResponse = await readJsonResponse(
    page, scanResponse, `/api/browse/scans/${inputs.scanId}`, inputs.token,
  );
  assert.equal(scanMetadataResponse.status, 200);
  const scanMetadata = scanMetadataResponse.body;
  assert.equal(scanMetadata.scanId, inputs.scanId);
  assert.equal(scanMetadata.state, "completed");
  assert.equal(scanMetadata.evidenceId, inputs.evidenceId);
  assert.equal(scanMetadata.target.identity, `git:sha1:${inputs.sourceRevision}`);
  assert.equal(scanMetadata.source.reportDigest, inputs.reportDigest);
  const scanText = await page.locator("body").innerText();
  assert.match(scanText, /\bCompleted\b/i, "actual scan should be complete");

  const sourceIdentity = await page
    .locator("dt")
    .filter({ hasText: /^Target identity$/ })
    .locator("xpath=following-sibling::dd")
    .innerText();
  assert.equal(
    sourceIdentity.trim(),
    `git:sha1:${inputs.sourceRevision}`,
    "scan target should identify the actual dogfood source revision",
  );
  const reportDigest = await page
    .locator("dt")
    .filter({ hasText: /^Report SHA-256$/ })
    .locator("xpath=following-sibling::dd")
    .innerText();
  assert.equal(reportDigest.trim(), inputs.reportDigest);
  await page.locator(`a[href="/evidence/${inputs.evidenceId}"]`).waitFor({ state: "visible" });

  const evidenceResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.origin === new URL(inputs.baseUrl).origin &&
      url.pathname === `/api/browse/evidence/${inputs.evidenceId}/metadata`;
  });
  await openVisibleLink(page, `/evidence/${inputs.evidenceId}`);
  await page.getByRole("heading", { name: "Evidence metadata", exact: true }).waitFor();
  await page.getByRole("heading", { name: "Retained object", exact: true }).waitFor();
  const evidenceMetadataResponse = await readJsonResponse(
    page, evidenceResponse, `/api/browse/evidence/${inputs.evidenceId}/metadata`, inputs.token,
  );
  assert.equal(evidenceMetadataResponse.status, 200);
  const evidenceMetadata = evidenceMetadataResponse.body;
  assert.equal(evidenceMetadata.evidenceId, inputs.evidenceId);
  assert.equal(evidenceMetadata.immutable, true);
  assert.equal(evidenceMetadata.sha256, inputs.retainedReportSha256);
  assert.match(evidenceMetadata.sha256, DIGEST);
  const evidenceText = await page.locator("body").innerText();
  assert.match(evidenceText, /raw evidence bytes are not served/i);
  const retainedDigest = await page
    .locator("dt")
    .filter({ hasText: /^SHA-256$/ })
    .locator("xpath=following-sibling::dd")
    .innerText();
  assert.equal(retainedDigest.trim(), inputs.retainedReportSha256);

  await page.goBack();
  await page.getByRole("heading", { name: "Scan detail", exact: true }).waitFor();
  await page.getByRole("link", { name: "Open observed Findings", exact: true }).click();
  await page.waitForURL((url) =>
    url.pathname === "/findings" && url.searchParams.get("scanId") === inputs.scanId,
  );
  await page.getByRole("heading", { name: "Findings Explorer", exact: true }).waitFor();

  if (inputs.findingIds.length === 0) {
    assert.equal(inputs.observationCount, 0);
    await page.getByText("No findings match these filters.", { exact: false }).waitFor({
      state: "visible",
    });
  } else {
    // Open a listed Finding of this scan the way a user would; a full reload would
    // drop the deliberately unpersisted in-memory credential.
    const listed = new Set(inputs.findingIds);
    await page.locator('a[href^="/findings/"]').first().waitFor({ state: "visible" });
    const hrefs = await page.locator('a[href^="/findings/"]').evaluateAll((links) =>
      links.map((link) => link.getAttribute("href")),
    );
    const findingId = hrefs
      .map((href) => href?.slice("/findings/".length) ?? "")
      .find((id) => listed.has(id));
    assert(findingId, "the scan's Findings Explorer must list one of its canonical Findings");
    const findingResponse = page.waitForResponse((response) => {
      const url = new URL(response.url());
      return url.origin === new URL(inputs.baseUrl).origin &&
        url.pathname === `/api/browse/findings/${findingId}`;
    });
    await page.locator(`a[href="/findings/${findingId}"]`).first().click();
    await page.getByRole("heading", { name: "Current state", exact: true }).waitFor();
    await page.getByRole("heading", { name: "Current risk explanation", exact: true }).waitFor();
    await page.getByRole("heading", { name: "Lifecycle history", exact: true }).waitFor();
    const findingResponseValue = await readJsonResponse(
      page, findingResponse, `/api/browse/findings/${findingId}`, inputs.token,
    );
    assert.equal(findingResponseValue.status, 200);
    const findingRecord = findingResponseValue.body;
    assert.equal(findingRecord.findingId, findingId);
    assert.equal(findingRecord.organisationId, inputs.organisationId);
    assert.equal(findingRecord.projectId, inputs.projectId);
    const riskState = /Stored score and band|Risk has not been evaluated for this finding/i;
    await page.locator('section[aria-labelledby="risk-explanation-title"]')
      .getByText(riskState).waitFor({ state: "visible" });
    const findingText = await page.locator("body").innerText();
    assert.match(
      findingText,
      riskState,
      "finding page should show its actual risk evaluation state",
    );
  }

  await page.setViewportSize({ width: 390, height: 844 });
  const menu = page.locator('button[aria-controls="primary-navigation"]');
  await menu.waitFor({ state: "visible" });
  assert.equal(await menu.getAttribute("aria-expanded"), "false");
  await menu.focus();
  await page.keyboard.press("Enter");
  assert.equal(await menu.getAttribute("aria-expanded"), "true");
  await page.getByRole("link", { name: "Projects", exact: true }).waitFor({ state: "visible" });

  await page.getByRole("link", { name: "Projects", exact: true }).click();
  await page.getByRole("heading", { name: "Projects", exact: true }).waitFor();
  assert.equal(await menu.getAttribute("aria-expanded"), "false");

  await page.getByRole("button", { name: "Disconnect" }).click();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  assert.equal(await page.locator(`a[href="/projects/${inputs.projectId}"]`).count(), 0);
  assert.equal((await page.locator("body").innerText()).includes(inputs.projectName), false);
  await assertNoCredentialPersistence(page, [inputs.token]);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
}

async function verifyForeignBoundary(page, inputs) {
  if (!inputs.foreign) return;
  await page.setViewportSize({ width: 1440, height: 1000 });
  await connect(page, inputs.baseUrl, inputs.foreign.token, inputs.foreign.name, inputs.foreign.id);
  await assertNoCredentialPersistence(page, [inputs.token, inputs.foreign.token]);
  await page.getByRole("link", { name: "Projects", exact: true }).click();
  await page.getByRole("heading", { name: "Projects", exact: true }).waitFor();
  assert.equal(await page.locator(`a[href="/projects/${inputs.projectId}"]`).count(), 0);
  assert.equal((await page.locator("body").innerText()).includes(inputs.projectName), false);
}

async function main() {
  assertManagedInvocation();
  const inputs = readDogfoodBrowserInputs();
  const { chromium } = await import("playwright");
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    const page = await context.newPage();
    await verifyPrimaryFlow(page, inputs);
    await verifyForeignBoundary(page, inputs);
    await assertNoCredentialPersistence(page, [
      inputs.token,
      ...(inputs.foreign ? [inputs.foreign.token] : []),
    ]);
    await context.close();
  } finally {
    await browser.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then(
    () => console.log("PASS: managed dogfood browser acceptance completed."),
    () => {
      process.stderr.write("Dogfood browser acceptance failed; diagnostics are redacted.\n");
      process.exitCode = 1;
    },
  ).finally(() => writeNativeBrowserChecks("dogfood-release"));
}
