import { assert } from '../../../scripts/qualification_assertions.mjs';
import { build } from 'esbuild';
import { retainNativeCanvasFailure } from '../../../scripts/qualification_canvas_failure.mjs';

export async function acceptNexus(page, { projectA, findingA, projectNameA, projectB }) {
  // Exercise out-of-page resolution by omitting one genuine fixture record from the list response.
  const listPattern = '**/api/browse/findings?limit=250';
  let omitted = false;
  let findingDetails = 0;
  let projectDetails = 0;
  const recordRequest = (request) => {
    const path = new URL(request.url()).pathname;
    if (path === `/api/browse/findings/${findingA}`) findingDetails += 1;
    if (path === `/api/browse/projects/${projectA}`) projectDetails += 1;
  };
  page.on('request', recordRequest);
  const omitFinding = async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    assert(data.items.some((row) => row.findingId === findingA), 'genuine fixture finding must be present before omission');
    omitted = true;
    await route.fulfill({ response, json: { ...data, items: data.items.filter((row) => row.findingId !== findingA) } });
  };
  await page.route(listPattern, omitFinding);
  try {
    await page.getByRole('link', { name: 'Nexus', exact: true }).click();
    await page.getByRole('heading', { name: 'Nexus', exact: true }).waitFor();
    const search = page.getByLabel('Search loaded entities');
    await search.waitFor({ state: 'visible' });
    assert(omitted, 'out-of-page fixture interception must run');
    assert.equal(await page.locator(`[data-nexus-row="node:finding:${findingA}"]`).count(), 0);
    const laidOutStage = page.locator('[data-layout-milliseconds]');
    await laidOutStage.waitFor();
    const layoutWatcher = await laidOutStage.evaluateHandle((stage) => {
      const state = { changes: 0 };
      const observer = new MutationObserver((records) => { state.changes += records.length; });
      observer.observe(stage, { attributes: true, attributeFilter: ['data-layout-milliseconds'] });
      return { observer, state };
    });
    await search.fill(projectA);
    const projectRow = page.locator(`[data-nexus-row="node:project:${projectA}"]`);
    await projectRow.getByRole('button', { name: projectNameA, exact: true }).focus();
    await page.keyboard.press('Enter');
    await page.locator(`[data-nexus-selected="node:project:${projectA}"]`).waitFor();
    await page.waitForFunction((id) => document.querySelector('[data-nexus-canvas]')?.dataset.nexusFocusId === id, `node:project:${projectA}`);
    const layoutChanges = await layoutWatcher.evaluate(({ observer, state }) => {
      const count = state.changes + observer.takeRecords().length;
      observer.disconnect();
      return count;
    });
    await layoutWatcher.dispose();
    assert.equal(layoutChanges, 0, 'focusing a loaded project must retain its existing layout');
    assert.equal(new URL(page.url()).searchParams.get('focus'), `project:${projectA}`);
    await page.getByRole('link', { name: 'Open project details', exact: true }).waitFor();
    const cameraBefore = await page.locator('[data-nexus-canvas]').evaluate((element) => {
      element.dataset.testContinuity = 'preserved';
      return { position: JSON.parse(element.dataset.nexusCameraPosition), target: JSON.parse(element.dataset.nexusCameraTarget) };
    });
    await page.evaluate(() => history.pushState(null, '', '/nexus'));
    await page.waitForFunction(() => !document.querySelector('[data-nexus-selected]'));
    await page.waitForFunction(() => document.querySelector('[data-layout-milliseconds]') && !document.querySelector('[data-nexus-canvas]')?.dataset.nexusFocusId);
    const cameraAfter = await page.locator('[data-nexus-canvas]').evaluate((element) => ({ continuity: element.dataset.testContinuity,
      position: JSON.parse(element.dataset.nexusCameraPosition), target: JSON.parse(element.dataset.nexusCameraTarget) }));
    assert.equal(cameraAfter.continuity, 'preserved', 'same-scene worker refresh must keep the canvas mounted');
    for (const field of ['position', 'target']) for (let axis = 0; axis < 3; axis++) {
      assert(Math.abs(cameraBefore[field][axis] - cameraAfter[field][axis]) < .05, 'clearing selection must preserve the current camera pose');
    }
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusPickId);
    const pick = await page.locator('[data-nexus-canvas]').evaluate((element) => ({ id: element.dataset.nexusPickId,
      x: Number(element.dataset.nexusPickX), y: Number(element.dataset.nexusPickY) }));
    const box = await page.locator('[data-nexus-canvas] canvas').boundingBox();
    assert(box && pick.id && Number.isFinite(pick.x) && Number.isFinite(pick.y));
    let failurePhase = 'click';
    try {
      await page.mouse.click(box.x + pick.x, box.y + pick.y);
      failurePhase = 'selection-wait';
      await page.locator(`[data-nexus-selected="${pick.id}"]`).waitFor();
    } catch (error) {
      try {
        await retainNativeCanvasFailure(page, failurePhase, pick, box, cameraAfter);
      } finally {
        throw error;
      }
    }
    assert.equal(new URL(page.url()).searchParams.get('focus'), pick.id.slice('node:'.length), 'real canvas picking must preserve canonical typed identity');
    await page.evaluate((focus) => history.pushState(null, '', `/nexus?focus=${encodeURIComponent(focus)}`), `finding:${findingA}`);
    await page.locator(`[data-nexus-selected="node:finding:${findingA}"]`).waitFor();
    assert(findingDetails > 0, 'out-of-page focus must resolve through a real tenant-scoped detail GET');
    await page.waitForFunction((id) => document.querySelector('[data-nexus-canvas]')?.dataset.nexusFocusId === id, `node:finding:${findingA}`);
    await page.getByRole('link', { name: 'Open finding details', exact: true }).waitFor();
    await page.evaluate((focus) => history.pushState(null, '', `/nexus?focus=${encodeURIComponent(focus)}`), `project:${projectB}`);
    await page.locator('[data-nexus-focus-unavailable]').waitFor();
    assert.equal(await page.locator('[data-nexus-selected]').count(), 0);
    await page.evaluate(() => history.pushState(null, '', '/nexus?focus=project:invalid'));
    await page.locator('[data-nexus-focus-unavailable]').waitFor();
    assert.equal(await page.locator('[data-nexus-selected]').count(), 0);
    await page.evaluate(() => history.pushState(null, '', '/nexus'));
    const rail = page.getByRole('navigation', { name: 'Scene modes and layers' });
    await rail.getByText('Risk legend', { exact: true }).press('Enter');
    for (const viewport of [{ width: 1440, height: 900 }, { width: 1000, height: 600 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(viewport);
      await page.waitForFunction(() => {
        const rail = document.querySelector('.nexus-hud--left');
        return rail && getComputedStyle(rail).overflowY === 'visible' && rail.scrollHeight <= rail.clientHeight + 1 &&
          document.documentElement.scrollWidth <= innerWidth + 1 && Boolean(rail.querySelector('details[open]'));
      });
      await rail.getByRole('link', { name: 'Security Time Machine' }).waitFor();
      if (viewport.width === 390) {
        assert(await rail.evaluate((navigation) => {
          const viewport = document.querySelector(".nexus-stage__canvas");
          if (!viewport) return false;
          const gap = navigation.getBoundingClientRect().top - viewport.getBoundingClientRect().bottom;
          return gap >= 0 && gap <= 24;
        }), "Mobile layer controls must sit directly after the canvas");
      }
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await rail.getByText('Risk legend', { exact: true }).press('Enter');
    await page.locator('[data-nexus-canvas] canvas').evaluate((canvas) => {
      const extension = canvas.getContext('webgl2')?.getExtension('WEBGL_lose_context');
      if (!extension) throw new Error('Context-loss test extension is unavailable');
      extension.loseContext();
    });
    await page.getByText('The spatial view is unavailable. Search, selection and details remain available below.', { exact: true }).waitFor();
    await search.fill(projectA);
    await page.getByRole('button', { name: 'Use structured view', exact: true }).click();
    const detailCountBefore = projectDetails;
    await projectRow.getByRole('button').click();
    await page.locator(`[data-nexus-selected="node:project:${projectA}"]`).waitFor();
    await page.waitForTimeout(100);
    assert.equal(projectDetails, detailCountBefore, 'loaded canonical selection must avoid a redundant detail GET');
    assert.equal(await page.locator('[data-nexus-focus-unavailable]').count(), 0);
    await page.getByRole('link', { name: 'Open project details', exact: true }).waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.getByRole('heading', { name: 'Entity inspector', exact: true }).waitFor();
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'mobile workspace must not overflow horizontally');
    await page.setViewportSize({ width: 1440, height: 1000 });
  } finally { page.off('request', recordRequest); await page.unroute(listPattern, omitFinding); }
}

export async function measureNexus(context, baseUrl) {
  const [client, worker] = await Promise.all([
    build({ entryPoints: ['apps/web/tests/nexus-benchmark.tsx'], bundle: true, write: false, platform: 'browser', format: 'iife', minify: true, define: { 'process.env.NODE_ENV': '"production"' } }),
    build({ entryPoints: ['apps/web/components/nexus/layout-worker.ts'], bundle: true, write: false, platform: 'browser', format: 'iife', minify: true }),
  ]);
  const pattern = `${baseUrl}/__nexus-*`;
  const handler = async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === '/__nexus-client.js') return route.fulfill({ contentType: 'application/javascript', body: client.outputFiles[0].text });
    if (pathname === '/__nexus-worker.js') return route.fulfill({ contentType: 'application/javascript', body: worker.outputFiles[0].text });
    return route.fulfill({ contentType: 'text/html', body: '<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{background:#0c1117;color:#edf3f7;margin:0}main{max-width:1200px;margin:auto}button{margin:8px}</style></head><body><div id="root"></div><script src="/__nexus-client.js"></script></body></html>' });
  };
  await context.route(pattern, handler);
  const page = await context.newPage();
  try {
    await page.goto(`${baseUrl}/__nexus-benchmark`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => document.querySelector('main')?.dataset.benchmarkLayoutMs !== undefined);
    const fixture = await page.locator('main').evaluate((element) => ({ ...element.dataset }));
    assert.equal(fixture.benchmarkSource, 'synthetic_benchmark');
    assert.equal(Number(fixture.benchmarkNodes), 2000);
    assert.equal(Number(fixture.benchmarkEdges), 5000);
    assert.equal(Number(fixture.benchmarkClusters), 25);
    assert(Number(fixture.benchmarkLayoutMs) < 500, `initial worker layout exceeded 500ms: ${fixture.benchmarkLayoutMs}`);
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusMetricsReady === 'true');
    const metrics = await page.locator('[data-nexus-canvas]').evaluate((element) => ({ ...element.dataset }));
    assert.equal(metrics.nexusDetail, 'overview');
    assert(Number(metrics.nexusInstances) > 0 && Number(metrics.nexusInstances) <= 640);
    assert(Number(metrics.nexusGroupCount) > 0 && Number(metrics.nexusGroupCount) <= 128);
    assert(Number(metrics.nexusBundleCount) > 0 && Number(metrics.nexusBundleCount) <= 256);
    assert(Number(metrics.nexusDrawCalls) > 0 && Number(metrics.nexusDrawCalls) <= 150);
    assert(Number(metrics.nexusTriangles) > 0);
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusPickId);
    const point = await page.locator('[data-nexus-canvas]').evaluate((element) => ({ id: element.dataset.nexusPickId, x: Number(element.dataset.nexusPickX), y: Number(element.dataset.nexusPickY) }));
    const bounds = await page.locator('[data-nexus-canvas] canvas').boundingBox();
    assert(bounds && point.id && Number.isFinite(point.x) && Number.isFinite(point.y));
    await page.mouse.click(bounds.x + point.x, bounds.y + point.y);
    await page.waitForFunction((id) => document.querySelector('main')?.dataset.benchmarkSelected === id, point.id);
    await page.getByRole('button', { name: 'Toggle reduced motion' }).click();
    await page.getByRole('button', { name: 'Focus project' }).click();
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusFocusId?.startsWith('node:project:'));
    await page.getByRole('button', { name: 'Clear selection' }).click();
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusLocalDetail?.startsWith('cluster:project:'));
    await page.mouse.move(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
    await page.mouse.wheel(0, 3600);
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusLocalDetail === undefined);
    await page.mouse.wheel(0, -3600);
    await page.waitForFunction(() => document.querySelector('[data-nexus-canvas]')?.dataset.nexusLocalDetail?.startsWith('cluster:project:'));
    await page.getByRole('button', { name: 'Focus finding' }).click();
    await page.waitForFunction(() => document.querySelector('main')?.dataset.benchmarkSelected?.startsWith('node:finding:'));
    const renderer = await page.locator('canvas').evaluate((canvas) => {
      const gl = canvas.getContext('webgl2');
      const extension = gl?.getExtension('WEBGL_debug_renderer_info');
      return gl && extension ? String(gl.getParameter(extension.UNMASKED_RENDERER_WEBGL)) : 'unavailable';
    });
    await page.getByRole('button', { name: 'Toggle hidden' }).click();
    assert.equal(await page.locator('[data-nexus-canvas]').getAttribute('aria-hidden'), 'true');
    await page.getByRole('button', { name: 'Toggle hidden' }).click();
    await page.locator('canvas').evaluate((canvas) => {
      const gl = canvas.getContext('webgl2');
      const extension = gl?.getExtension('WEBGL_lose_context');
      if (!extension) throw new Error('Context-loss test extension is unavailable');
      extension.loseContext();
    });
    await page.locator('[data-benchmark-failed]').waitFor();
    console.log(JSON.stringify({ nexusBenchmark: { source: 'synthetic_benchmark', nodes: 2000, edges: 5000, clusters: 25,
      workerMilliseconds: Number(fixture.benchmarkLayoutMs), drawCalls: Number(metrics.nexusDrawCalls), triangles: Number(metrics.nexusTriangles), instances: Number(metrics.nexusInstances), renderer,
      ordinaryHardwareAcceptance: 'not_proven_by_headless_runner', picking: 'passed', zoomDetail: 'passed', contextLoss: 'passed' } }));
  } finally { await page.close(); await context.unroute(pattern, handler); }
}
