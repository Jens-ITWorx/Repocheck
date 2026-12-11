import { assert, writeNativeBrowserChecks } from '../../../scripts/qualification_assertions.mjs';
import { chromium } from "playwright";
import { acceptNexus, measureNexus } from './nexus-browser.mjs';

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

const baseUrl = required("REPOCHECK_BROWSER_BASE_URL").replace(/\/$/, "");
const tokenA = required("REPOCHECK_BROWSER_TOKEN_A");
const tokenB = required("REPOCHECK_BROWSER_TOKEN_B");
const orgA = required("REPOCHECK_BROWSER_ORG_A");
const orgB = required("REPOCHECK_BROWSER_ORG_B");
const projectNameA = required("REPOCHECK_BROWSER_PROJECT_NAME_A");
const projectNameB = required("REPOCHECK_BROWSER_PROJECT_NAME_B");
const projectA = required("REPOCHECK_BROWSER_PROJECT_A");
const scanA = required("REPOCHECK_BROWSER_SCAN_A");
const findingA = required("REPOCHECK_BROWSER_FINDING_A");
const evidenceA = required("REPOCHECK_BROWSER_EVIDENCE_A");

async function connect(page, token, organisation) {
  const tokenInput = page.getByLabel("API token");
  await tokenInput.waitFor({ state: "visible" });
  assert.equal(await tokenInput.getAttribute("type"), "password");
  await tokenInput.fill(token);
  await page.getByRole("button", { name: "Connect securely" }).click();
  await page.getByText(organisation, { exact: true }).waitFor({ state: "visible" });
}

function seconds(value) {
  if (value.endsWith("ms")) return Number.parseFloat(value) / 1000;
  if (value.endsWith("s")) return Number.parseFloat(value);
  throw new Error(`Unexpected CSS time value: ${value}`);
}

const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
  });
  const page = await context.newPage();

  // Hold client scripts so the server-rendered form cannot accept credentials
  // before React attaches its input handlers. No sleep or hydration-speed guess.
  let releaseHydration;
  const clientScripts = new Promise((resolve) => { releaseHydration = resolve; });
  const scriptUrl = /\.js(?:\?|$)/;
  await page.route(scriptUrl, async (route) => {
    await clientScripts;
    await route.continue();
  });
  await page.goto(baseUrl, { waitUntil: "commit" });
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  assert.equal(await page.getByLabel("API token").isDisabled(), true,
    "credentials must wait for the client input handlers");
  releaseHydration();
  await page.waitForLoadState("domcontentloaded");
  await page.unroute(scriptUrl);

  await page.keyboard.press("Tab");
  assert.equal(
    await page.evaluate(() => document.activeElement?.textContent?.trim()),
    "Skip to content",
    "first keyboard focus should expose the skip link",
  );
  await page.keyboard.press("Enter");
  assert.equal(new URL(page.url()).hash, "#main-content");

  await connect(page, tokenA, orgA);

  const storageA = await page.evaluate(() => ({
    local: Object.values(localStorage),
    session: Object.values(sessionStorage),
    html: document.documentElement.outerHTML,
  }));
  assert(!storageA.local.some((value) => value.includes(tokenA)));
  assert(!storageA.session.some((value) => value.includes(tokenA)));
  assert(!storageA.html.includes(tokenA), "credential leaked into rendered HTML");

  const attention = page.getByRole("region", { name: "Needs attention", exact: true });
  await attention.getByRole("link", { name: "Open action queue", exact: true }).waitFor();
  await attention.getByText("Immediate", { exact: true }).waitFor();
  assert(await attention.evaluate((section) => section.nextElementSibling?.getAttribute("aria-labelledby") === "portfolio-risk-title"));

  await page.getByRole("button", { name: /Search or jump/ }).click();
  const palette = page.getByRole("combobox", { name: "Search pages and actions" });
  for (let step = 0; step < 18; step++) await palette.press("ArrowDown");
  assert(await palette.evaluate((input) => {
    const list = document.getElementById(input.getAttribute("aria-controls"));
    const active = document.getElementById(input.getAttribute("aria-activedescendant"));
    if (!list || !active) return false;
    const container = list.getBoundingClientRect();
    const option = active.getBoundingClientRect();
    return list.scrollTop > 0 && option.top >= container.top && option.bottom <= container.bottom + 1;
  }), "The active command must stay visible during keyboard navigation");
  await palette.press("Escape");

  const projectLink = page.getByRole("region", { name: "Project risk", exact: true })
    .getByRole("link", { name: projectNameA, exact: true });
  await projectLink.click();
  await page.waitForURL((url) => url.pathname === `/projects/${projectA}` && url.searchParams.get("window") === "30");
  await page.getByRole("heading", { name: projectNameA, exact: true }).waitFor();

  await page.setViewportSize({ width: 390, height: 844 });
  const projectScans = page.getByRole("region", { name: "Scan history", exact: true });
  const scanLink = projectScans.locator(`a[href="/scans/${scanA}"]`);
  await scanLink.waitFor({ state: "visible" });
  const fits = (element) => element.scrollWidth <= element.clientWidth + 1;
  assert(await projectScans.locator(".table-wrap").evaluate(fits));
  await projectScans.getByRole("link", { name: "All project scans", exact: true }).click();
  await page.waitForURL((url) => url.pathname === "/scans" && url.searchParams.get("projectId") === projectA);
  const scanHistory = page.getByRole("table", { name: "Scan records sorted by creation time, newest first", exact: true });
  const currentScan = scanHistory.getByRole("row").filter({ has: page.locator(`a[href="/scans/${scanA}"]`) });
  await currentScan.locator(`a[href="/scans/${scanA}"]`).waitFor();
  assert(await scanHistory.locator("..").evaluate(fits));
  assert.deepEqual(await scanHistory.getByRole("columnheader").allTextContents(), ["Scan", "Status / stage", "Created", "Trace"]);
  const scanDetails = currentScan.getByText("Scan metadata", { exact: true });
  await scanDetails.click();
  assert(await scanDetails.evaluate((summary) => summary.parentElement.open));
  await currentScan.locator(`a[href="/scans/${scanA}"]`).click();
  await page.getByRole("heading", { name: "Scan detail" }).waitFor();

  await page.getByRole("link", { name: "Open observed Findings" }).click();
  await page.waitForURL((url) => url.pathname === "/findings" && url.searchParams.get("scanId") === scanA);

  const scanFilter = new URLSearchParams({ scanId: scanA }).toString();
  const findingHref = `/findings/${findingA}?${new URLSearchParams({ queue: scanFilter })}`;
  const findingRow = page.getByRole("row").filter({ has: page.locator(`a[href="${findingHref}"]`) });
  const findingDetails = findingRow.getByText("Finding details", { exact: true });
  await findingDetails.click();
  assert(await findingDetails.evaluate((summary) => summary.parentElement.open));
  await page.getByRole("region", { name: "Results", exact: true })
    .locator(`a[href="${findingHref}"]`).click();
  await page.getByRole("heading", { name: "Current state" }).waitFor();
  await page.getByRole("heading", { name: "Current risk explanation" }).waitFor();
  assert.equal(await page.getByRole("link", { name: "Back to filtered Findings", exact: true })
    .getAttribute("href"), `/findings?${scanFilter}`);

  const evidenceLink = page.getByRole("region", { name: "Observed evidence", exact: true })
    .locator(`a[href="/evidence/${evidenceA}"]`).first();
  await evidenceLink.waitFor({ state: "visible" });
  await evidenceLink.click();
  await page.getByRole("heading", { name: "Evidence metadata" }).waitFor();
  await page.getByRole("region", { name: "Evidence identity", exact: true })
    .getByLabel(`Identifier ${evidenceA}`, { exact: true }).waitFor();
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.getByRole("button", { name: /Search or jump/ }).click();
  await palette.fill("settings");
  await page.getByRole("option", { name: /^Settings / }).click();
  await page.getByRole("heading", { name: "Settings", exact: true, level: 1 }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  const sectionPicker = page.getByLabel("Settings section", { exact: true });
  await sectionPicker.selectOption("appearance");
  await page.waitForURL((url) => url.pathname === "/settings" && url.searchParams.get("section") === "appearance");
  await page.getByRole("region", { name: "Appearance", exact: true }).getByRole("heading", { name: "Colour scheme", exact: true }).waitFor();
  await page.setViewportSize({ width: 1440, height: 1000 });
  await acceptNexus(page, { projectA, findingA, projectNameA, projectB: required('REPOCHECK_BROWSER_PROJECT_B') });

  await page.setViewportSize({ width: 390, height: 844 });
  const menuButton = page.locator('button[aria-controls="primary-navigation"]');
  await menuButton.waitFor({ state: "visible" });
  assert.equal(await menuButton.getAttribute("aria-expanded"), "false");
  assert.equal(await page.getByRole("button", { name: "Open navigation", exact: true }).count(), 1);
  await menuButton.click();
  assert.equal(await menuButton.getAttribute("aria-expanded"), "true");
  assert.equal(await menuButton.getByText("Close navigation", { exact: true }).count(), 1);
  await page.getByRole("link", { name: "Projects", exact: true }).waitFor({ state: "visible" });

  await page.emulateMedia({ reducedMotion: "reduce" });
  const transitionDuration = await page.locator(".button").first().evaluate(
    (element) => getComputedStyle(element).transitionDuration,
  );
  assert(
    transitionDuration.split(",").every((value) => seconds(value.trim()) <= 0.001),
    `reduced-motion transition was not effectively disabled: ${transitionDuration}`,
  );

  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.getByRole("button", { name: "Disconnect" }).click();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();

  const storageAfterReload = await page.evaluate(() => ({
    local: Object.values(localStorage),
    session: Object.values(sessionStorage),
  }));
  assert(!storageAfterReload.local.some((value) => value.includes(tokenA)));
  assert(!storageAfterReload.session.some((value) => value.includes(tokenA)));

  await connect(page, tokenB, orgB);
  await page.getByRole("link", { name: "Projects", exact: true }).click();
  await page.getByRole("heading", { name: "Projects", exact: true }).waitFor();
  await page.locator(`a[href="/projects/${required("REPOCHECK_BROWSER_PROJECT_B")}"]`).waitFor({
    state: "visible",
  });
  assert.equal(await page.locator(`a[href="/projects/${projectA}"]`).count(), 0);
  assert(!(await page.locator("body").innerText()).includes(projectNameA));
  assert((await page.locator("body").innerText()).includes(projectNameB));

  await page.getByRole("link", { name: "Findings", exact: true }).click();
  await page.getByRole("heading", { name: "Findings Explorer", exact: true }).waitFor();
  const projectFilter = page.getByRole("combobox", { name: "Project", exact: true });
  assert.equal(await projectFilter.locator(`option[value="${projectA}"]`).count(), 0);
  await projectFilter.selectOption(required("REPOCHECK_BROWSER_PROJECT_B"));
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await page.waitForURL((url) => url.pathname === "/findings" && url.searchParams.get("projectId") === required("REPOCHECK_BROWSER_PROJECT_B"));
  // The current select only offers this tenant's projects. A forged foreign
  // URL must still be refused by the server without a reload clearing auth.
  await page.evaluate((id) => history.pushState(null, "", `/findings?projectId=${encodeURIComponent(id)}`), projectA);
  await page.waitForURL((url) => url.pathname === "/findings" && url.searchParams.get("projectId") === projectA);
  await page.getByRole("alert").getByRole("heading", {
    name: "This resource is no longer available",
    exact: true,
  }).waitFor({ state: "visible" });

  await page.getByRole('link', { name: 'Nexus', exact: true }).click();
  await page.getByLabel('Search loaded entities').waitFor();
  assert.equal(await page.locator(`[data-nexus-row="node:project:${projectA}"]`).count(), 0);
  assert(!(await page.locator('body').innerText()).includes(projectNameA));
  await measureNexus(context, baseUrl);
  console.log('Slice 9 managed browser trace and synthetic renderer benchmark passed. Ordinary-hardware acceptance remains separate.');
  await context.close();
} finally {
  await browser.close();
  writeNativeBrowserChecks('browser');
}
