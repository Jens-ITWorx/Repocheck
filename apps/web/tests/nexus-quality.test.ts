import assert from "node:assert/strict";
import test from "node:test";

import {
  fitNexusOverview,
  getNexusQualityProfile,
  NexusQualityController,
} from "../components/nexus/quality.ts";

test("adaptive quality ignores idle samples and isolated slow frames", () => {
  const controller = new NexusQualityController("high");

  for (let index = 0; index < 50; index += 1) {
    controller.observeActiveFrame(80);
  }
  assert.equal(controller.tier, "high");

  controller.beginActivePeriod();
  for (let index = 0; index < 17; index += 1) controller.observeActiveFrame(35);
  for (let index = 0; index < 7; index += 1) controller.observeActiveFrame(16);
  assert.equal(controller.tier, "high");

  for (let index = 0; index < 18; index += 1) controller.observeActiveFrame(35);
  assert.equal(controller.tier, "balanced");
});

test("quality degrades one tier per sustained window at increasingly low frame rates", () => {
  const controller = new NexusQualityController("high");
  controller.beginActivePeriod();

  for (let index = 0; index < 24; index += 1) controller.observeActiveFrame(29);
  assert.equal(controller.tier, "balanced");

  for (let index = 0; index < 24; index += 1) controller.observeActiveFrame(34);
  assert.equal(controller.tier, "reduced");
});

test("sustained slow active frames above 100ms still downshift quality", () => {
  const controller = new NexusQualityController("high");
  controller.beginActivePeriod();

  for (let index = 0; index < 23; index += 1) controller.observeActiveFrame(120);
  assert.equal(controller.tier, "high");
  controller.observeActiveFrame(120);

  assert.equal(controller.tier, "balanced");
});

test("recovery waits for sustained smooth active interaction and advances gradually", () => {
  const controller = new NexusQualityController("reduced");
  controller.beginActivePeriod();

  for (let index = 0; index < 179; index += 1) controller.observeActiveFrame(16);
  assert.equal(controller.tier, "reduced");
  controller.observeActiveFrame(16);
  assert.equal(controller.tier, "balanced");

  for (let index = 0; index < 90; index += 1) controller.observeActiveFrame(16);
  controller.observeActiveFrame(19);
  for (let index = 0; index < 179; index += 1) controller.observeActiveFrame(16);
  assert.equal(controller.tier, "balanced");
  controller.observeActiveFrame(16);
  assert.equal(controller.tier, "high");
});

test("ending an active period discards partial measurements and invalid samples", () => {
  const controller = new NexusQualityController("high");
  controller.beginActivePeriod();
  for (let index = 0; index < 15; index += 1) controller.observeActiveFrame(40);
  controller.observeActiveFrame(Number.NaN);
  controller.observeActiveFrame(Number.POSITIVE_INFINITY);
  for (let index = 0; index < 9; index += 1) controller.observeActiveFrame(16);
  assert.equal(controller.tier, "high");

  for (let index = 0; index < 15; index += 1) controller.observeActiveFrame(40);
  controller.endActivePeriod();
  controller.beginActivePeriod();
  for (let index = 0; index < 15; index += 1) controller.observeActiveFrame(40);

  assert.equal(controller.tier, "high");
});

test("quality profiles reduce only canvas pixel ratio", () => {
  assert.deepEqual(getNexusQualityProfile("high"), { pixelRatio: 1.35 });
  assert.deepEqual(getNexusQualityProfile("balanced"), { pixelRatio: 1 });
  assert.deepEqual(getNexusQualityProfile("reduced"), { pixelRatio: 0.78 });
});

test("overview fitting encloses distant layout bounds for portrait and landscape views", () => {
  const positions = [
    [-70, -40, -28],
    [70, 40, 28],
    [42, -18, 11],
  ] as const;
  const landscape = fitNexusOverview(positions, 48, 1.8);
  const portrait = fitNexusOverview(positions, 48, 0.65);
  const verticalHalfFov = (48 * Math.PI) / 360;
  const landscapeHorizontalHalfFov = Math.atan(Math.tan(verticalHalfFov) * 1.8);
  const portraitHorizontalHalfFov = Math.atan(Math.tan(verticalHalfFov) * 0.65);

  assert.deepEqual(landscape.center, [0, 0, 0]);
  assert.ok(landscape.distance * Math.sin(Math.min(verticalHalfFov, landscapeHorizontalHalfFov)) >= landscape.radius);
  assert.ok(portrait.distance * Math.sin(Math.min(verticalHalfFov, portraitHorizontalHalfFov)) >= portrait.radius);
  assert.ok(portrait.distance > landscape.distance);
  assert.ok(landscape.maxDistance > landscape.distance);
  assert.ok(landscape.far > landscape.maxDistance + landscape.radius);
});

test("overview fitting has a finite fallback for an empty scene", () => {
  assert.deepEqual(fitNexusOverview([], 48, 1.5), {
    center: [0, 0, 0],
    radius: 1,
    distance: 3,
    maxDistance: 42,
    far: 250,
  });
});
