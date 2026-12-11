// Native failure evidence only; never execution authority or passing checks.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { canonicalNativeJson, nativeBrowserContext } from './qualification_assertions.mjs';

const OUTPUT = '/run/itworx/qualification/output/browser.canvas-failure.json';
const VECTORS = { expectedBox: 4, plannedPoint: 2, currentCanvasBox: 4, currentPickPoint: 2,
  cameraPosition: 3, cameraTarget: 3, previouslyObservedCameraPosition: 3,
  previouslyObservedCameraTarget: 3, viewport: 2 };
const BOOLEANS = ['hitCanvas', 'pickIdMatchesExpected', 'selectedMatchesExpected', 'focusMatchesExpected'];
const exact = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const need = (value) => { if (!value) throw new Error('Invalid native failure evidence.'); };
const number = (value) => value === null || (typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= 1e9);

export function validateCanvasFailure(value) {
  need(exact(value, ['phase', 'snapshotUnavailable', 'values']));
  need(['click', 'selection-wait'].includes(value.phase) && typeof value.snapshotUnavailable === 'boolean');
  if (value.snapshotUnavailable) { need(value.values === null); return; }
  const data = value.values;
  need(exact(data, [...Object.keys(VECTORS), ...BOOLEANS, 'selectedCount']));
  for (const [key, length] of Object.entries(VECTORS)) {
    need(data[key] === null || (Array.isArray(data[key]) && data[key].length === length && data[key].every(number)));
  }
  for (const key of BOOLEANS) need(data[key] === null || typeof data[key] === 'boolean');
  need(data.selectedCount === null || (Number.isInteger(data.selectedCount) && data.selectedCount >= 0 && data.selectedCount <= 100000));
}


// Failure-only bounded observations. No error text, IDs or credentials are retained.
export async function observeCanvasFailure(page, phase, pick, box, baselineCamera) {
  try {
    const values = await page.evaluate(({ expectedId, expectedPoint, expectedBox, expectedCamera }) => {
      const number = (value) => typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= 1e9 ? value : null;
      const rect = (value) => value ? [value.x, value.y, value.width, value.height].map(number) : null;
      const vector = (raw) => {
        try { const value = JSON.parse(raw); return Array.isArray(value) && value.length === 3 ? value.map(number) : null; } catch { return null; }
      };
      const container = document.querySelector('[data-nexus-canvas]');
      const canvas = container?.querySelector('canvas');
      const selected = [...document.querySelectorAll('[data-nexus-selected]')];
      const point = [expectedBox.x + expectedPoint.x, expectedBox.y + expectedPoint.y];
      const validPoint = point.every((value) => number(value) !== null);
      const hit = validPoint ? document.elementFromPoint(point[0], point[1]) : null;
      return {
        expectedBox: rect(expectedBox), plannedPoint: point.map(number),
        currentCanvasBox: rect(canvas?.getBoundingClientRect()),
        currentPickPoint: container ? [Number(container.dataset.nexusPickX), Number(container.dataset.nexusPickY)].map(number) : null,
        cameraPosition: vector(container?.dataset.nexusCameraPosition),
        previouslyObservedCameraPosition: Array.isArray(expectedCamera.position) && expectedCamera.position.length === 3 ? expectedCamera.position.map(number) : null,
        cameraTarget: vector(container?.dataset.nexusCameraTarget),
        previouslyObservedCameraTarget: Array.isArray(expectedCamera.target) && expectedCamera.target.length === 3 ? expectedCamera.target.map(number) : null,
        viewport: [innerWidth, innerHeight].map(number),
        hitCanvas: canvas ? hit === canvas : null,
        pickIdMatchesExpected: container ? container.dataset.nexusPickId === expectedId : null,
        selectedMatchesExpected: selected.some((element) => element.dataset.nexusSelected === expectedId),
        selectedCount: selected.length <= 100000 ? selected.length : null,
        focusMatchesExpected: new URL(location.href).searchParams.get('focus') === expectedId.slice('node:'.length),
      };
    }, { expectedId: pick.id, expectedPoint: { x: pick.x, y: pick.y }, expectedBox: box, expectedCamera: baselineCamera });
    return { phase, snapshotUnavailable: false, values };
  } catch {
    return { phase, snapshotUnavailable: true, values: null };
  }
}

export async function retainNativeCanvasFailure(page, phase, pick, box, baselineCamera) {
  const context = nativeBrowserContext('browser');
  if (!context) return;
  const failure = await observeCanvasFailure(page, phase, pick, box, baselineCamera);
  validateCanvasFailure(failure);
  const report = { schemaVersion: 'vulnweave.native-canvas-failure/v1', step: 'browser',
    qualificationId: context.qualificationId, sourceRevision: context.sourceRevision, sourceTree: context.sourceTree,
    contextSha256: createHash('sha256').update(canonicalNativeJson(context)).digest('hex'), ...failure };
  const encoded = canonicalNativeJson(report);
  if (Buffer.byteLength(encoded) > 8192) throw new Error('Native failure evidence budget exceeded.');
  writeFileSync(OUTPUT, encoded, { flag: 'wx', mode: 0o600 });
}
