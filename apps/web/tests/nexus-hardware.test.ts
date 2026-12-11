import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rmdir, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import {
  classifyHardwareRenderer,
  summarizeActiveCapture,
} from "./nexus-hardware-metrics.ts";

function captureFixture(overrides: Partial<Parameters<typeof summarizeActiveCapture>[0]> = {}) {
  return {
    durationMs: 13_000,
    activeMotionSpanMs: 11_980,
    manualCameraInteractionObserved: true,
    motionFrameCount: 542,
    activeMotionIntervalsMs: Array.from({ length: 540 }, (_, index) =>
      index % 10 === 0 ? 40 : 1000 / 60,
    ),
    sustainedInputStallIntervalsMs: [420],
    demandIdleGapsMs: [1_300],
    renderCallDurationsMs: Array.from({ length: 542 }, (_, index) => 1 + (index % 50) / 100),
    canvasFrameSamplesMs: Array.from({ length: 24 }, () => 16.7),
    maxDrawCalls: 12,
    maxTriangles: 90_000,
    maxInstances: 2_000,
    ...overrides,
  };
}

test("active frame statistics use consecutive camera-motion intervals, not demand gaps", () => {
  const summary = summarizeActiveCapture(captureFixture());

  assert.equal(summary.adequate, true);
  assert.equal(summary.intervalCount, 541);
  assert.equal(summary.longFrameCount, 55);
  assert.ok(Math.abs(summary.activeMotionDurationMs - 10_680) < 0.01);
  assert.equal(summary.sustainedInputStallCount, 1);
  assert.equal(summary.longestSustainedInputStallMs, 420);
  assert.equal(summary.demandIdleGapCount, 1);
  assert.equal(summary.longestDemandIdleGapMs, 1_300);
  assert.ok(summary.p50Fps !== null && summary.p50Fps > 59);
  assert.ok(summary.p95Fps !== null && summary.p95Fps > 24);
  assert.ok(summary.p95FrameMs !== null && summary.p95FrameMs === 40);
  assert.ok(summary.p95RenderCallMs !== null && summary.p95RenderCallMs < 2);
});

test("fast-looking results remain insufficient without duration and real sample volume", () => {
  const fastIntervals = Array.from({ length: 60 }, () => 1000 / 60);
  const base = captureFixture({ activeMotionIntervalsMs: fastIntervals });

  assert.equal(summarizeActiveCapture({ ...base, durationMs: 9_999 }).adequate, false);
  assert.equal(summarizeActiveCapture({ ...base, activeMotionSpanMs: 7_999 }).adequate, false);
  assert.equal(summarizeActiveCapture({ ...base, manualCameraInteractionObserved: false }).adequate, false);
  assert.equal(summarizeActiveCapture({ ...base, activeMotionIntervalsMs: fastIntervals.slice(0, 59) }).adequate, false);
  assert.equal(summarizeActiveCapture({ ...base, canvasFrameSamplesMs: Array(19).fill(16.7) }).adequate, false);
  const invalidSamples = summarizeActiveCapture({
    ...base,
    activeMotionIntervalsMs: Array(60).fill(Number.NaN),
    sustainedInputStallIntervalsMs: [Number.POSITIVE_INFINITY],
    canvasFrameSamplesMs: Array(20).fill(Number.POSITIVE_INFINITY),
  });
  assert.equal(invalidSamples.adequate, false);
  assert.equal(invalidSamples.intervalCount, 0);
  assert.equal(invalidSamples.p50Fps, null);
});

test("separated high-FPS bursts cannot use elapsed idle time to meet active-motion duration", () => {
  const bursts = Array.from({ length: 60 }, () => 1000 / 60);
  const summary = summarizeActiveCapture(
    captureFixture({
      durationMs: 12_000,
      activeMotionSpanMs: 10_500,
      motionFrameCount: 62,
      activeMotionIntervalsMs: bursts,
      sustainedInputStallIntervalsMs: [],
      demandIdleGapsMs: [9_500],
    }),
  );

  assert.equal(summary.intervalCount, 60);
  assert.ok(Math.abs(summary.activeMotionDurationMs - 1_000) < 0.01);
  assert.equal(summary.activeMotionSpanMs, 10_500);
  assert.equal(summary.demandIdleGapCount, 1);
  assert.equal(summary.adequate, false);
});

test("sustained-input stalls remain in frame statistics even when adequate sampling is slow", () => {
  const sustainedStalls = Array(60).fill(300);
  const summary = summarizeActiveCapture(
    captureFixture({
      durationMs: 20_000,
      activeMotionSpanMs: 18_000,
      motionFrameCount: 61,
      activeMotionIntervalsMs: [],
      sustainedInputStallIntervalsMs: sustainedStalls,
      demandIdleGapsMs: [],
    }),
  );

  assert.equal(summary.adequate, true);
  assert.equal(summary.activeMotionDurationMs, 18_000);
  assert.equal(summary.intervalCount, 60);
  assert.equal(summary.sustainedInputStallCount, 60);
  assert.equal(summary.longFrameCount, 60);
  assert.equal(summary.p95FrameMs, 300);
  assert.ok(summary.p95Fps !== null && summary.p95Fps <= 1000 / 300);
});

test("software, unavailable, and masked renderer strings cannot establish hardware evidence", () => {
  assert.equal(classifyHardwareRenderer(null, false, false).status, "unavailable");
  assert.equal(
    classifyHardwareRenderer("ANGLE (Google, Vulkan SwiftShader Device)", true, true).status,
    "software",
  );
  assert.equal(classifyHardwareRenderer("WebGL Renderer", false, true).status, "generic");
  assert.equal(
    classifyHardwareRenderer("ANGLE (Intel UHD Graphics)", true, true).status,
    "reported",
  );
});

test("dirty tracked input cannot be packaged as commit evidence", () => {
  const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
  const moduleUrl = pathToFileURL(join(repositoryRoot, "scripts/package-nexus-benchmark.mjs")).href;
  const checkSource = [
    "import { assertTrackedSourceAllowed } from " + JSON.stringify(moduleUrl) + ";",
    "let refused = false;",
    "try { assertTrackedSourceAllowed(['apps/web/components/nexus/canvas.tsx'], false); }",
    "catch (error) { refused = String(error).includes('Refusing to package commit evidence'); }",
    "if (!refused) process.exit(1);",
    "assertTrackedSourceAllowed(['apps/web/components/nexus/canvas.tsx'], true);",
  ].join("\n");
  const check = spawnSync(process.execPath, ["--input-type=module", "-e", checkSource], {
    cwd: repositoryRoot,
    encoding: "utf8",
  });
  assert.equal(check.status, 0, check.stderr);
});

test("packager emits one provenance-stamped offline HTML with its worker inline", async () => {
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "vulnweave-nexus-hardware-"));
  const outputPath = join(temporaryDirectory, "nexus-hardware.html");
  try {
    const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
    const packageScript = join(repositoryRoot, "scripts/package-nexus-benchmark.mjs");
    const packaged = spawnSync(
      process.execPath,
      [packageScript, "--output", outputPath, "--allow-dirty"],
      {
        cwd: repositoryRoot,
        encoding: "utf8",
        // Provenance must come from this checkout, never ambient Git overrides.
        env: {
          ...process.env,
          GIT_DIR: join(temporaryDirectory, "foreign.git"),
          GIT_WORK_TREE: temporaryDirectory,
          GIT_INDEX_FILE: join(temporaryDirectory, "foreign-index"),
          GIT_CONFIG_COUNT: "not-a-config-count",
        },
      },
    );
    assert.equal(packaged.status, 0, packaged.stderr);
    const html = await readFile(outputPath, "utf8");
    const scriptStart = html.indexOf("<script>");
    const scriptEnd = html.lastIndexOf("</script>");
    const documentHead = html.slice(0, scriptStart);
    const inlineClient = html.slice(scriptStart + "<script>".length, scriptEnd);

    assert.ok(scriptStart > 0 && scriptEnd > scriptStart);
    assert.ok(!/<script\b[^>]*\bsrc\s*=|<link\b[^>]*\bhref\s*=/i.test(documentHead), "HTML head has no external scripts or stylesheets");
    assert.ok(!/<script\b[^>]*>/i.test(documentHead), "the sole client script is inline in the body");
    assert.ok(/connect-src 'none'/.test(html), "CSP blocks network connections");
    assert.ok(/worker-src blob:/.test(html), "CSP permits the inlined Blob worker");
    assert.ok(html.includes("nexus-layout-benchmark"), "the worker protocol is bundled");
    assert.ok(html.includes("LAYOUT_UNAVAILABLE"), "the worker failure fallback is bundled");
    assert.ok(html.includes("ordinaryHardwareAcceptance"), "the artifact avoids self-certifying hardware acceptance");
    assert.ok(/new Worker/.test(inlineClient), "the benchmark creates its inline worker");
    assert.equal((html.match(/<\/script>/gi) ?? []).length, 1);
    const gitReadOptions = [
      "--no-optional-locks", "-c", `safe.directory=${repositoryRoot}`,
      "-c", "core.hooksPath=", "-c", "core.fsmonitor=false",
    ];
    const worktreeLines = spawnSync("git", [...gitReadOptions, "status", "--porcelain=v1", "--untracked-files=all"], {
      cwd: repositoryRoot,
      encoding: "utf8",
    });
    assert.equal(worktreeLines.status, 0, worktreeLines.stderr);
    const changedPaths = worktreeLines.stdout.split(/\r?\n/).filter(Boolean);
    const bundledInputs = new Set([
      "apps/web/tests/nexus-hardware.tsx",
      "apps/web/tests/nexus-hardware-metrics.ts",
      "apps/web/components/nexus/canvas.tsx",
      "apps/web/components/nexus/celestial.tsx",
      "apps/web/components/nexus/effects.tsx",
      "apps/web/components/nexus/quality.ts",
      "apps/web/components/nexus/render-detail.ts",
      "apps/web/components/nexus/layout-worker.ts",
      "packages/nexus/src/fixtures.ts",
      "packages/nexus/src/layout.ts",
      "packages/nexus/src/types.ts",
      "packages/nexus/package.json",
      "apps/web/package.json",
      "package.json",
      "package-lock.json",
      "scripts/package-nexus-benchmark.mjs",
    ]);
    const hasTrackedChanges = changedPaths.some((line) => !line.startsWith("??"));
    const hasUntrackedBundledInputs = changedPaths.some(
      (line) => line.startsWith("??") && bundledInputs.has(line.slice(3)),
    );
    const expectedSourceStatus = hasTrackedChanges
      ? "dirty-tracked-working-tree"
      : hasUntrackedBundledInputs
        ? "uncommitted-benchmark-source"
        : "clean-commit-source";
    const actualSourceStatus = packaged.stdout.match(/source status ([a-z-]+)/i)?.[1];
    assert.equal(actualSourceStatus, expectedSourceStatus, "packager status matches the current Git state");

    const expectedHead = spawnSync("git", [...gitReadOptions, "rev-parse", "HEAD"], {
      cwd: repositoryRoot,
      encoding: "utf8",
    });
    assert.equal(expectedHead.status, 0, expectedHead.stderr);
    const provenance = packaged.stdout.match(/HEAD ([0-9a-f]{40})/i)?.[1];
    assert.ok(provenance, "packager reports the exact source HEAD");
    assert.equal(provenance, expectedHead.stdout.trim(), "artifact provenance points to the current commit");
    assert.ok(html.includes(provenance), "the current commit is embedded in the artifact");
    const expectedTree = spawnSync("git", [...gitReadOptions, "rev-parse", "HEAD^{tree}"], {
      cwd: repositoryRoot,
      encoding: "utf8",
    });
    assert.equal(expectedTree.status, 0, expectedTree.stderr);
    const sourceTree = packaged.stdout.match(/tree ([0-9a-f]{40})/i)?.[1];
    const sourceDigest = packaged.stdout.match(/input digest ([0-9a-f]{64})/i)?.[1];
    assert.equal(sourceTree, expectedTree.stdout.trim(), "artifact provenance points to the current commit tree");
    assert.ok(sourceTree && html.includes(sourceTree), "the exact commit tree is embedded");
    assert.ok(sourceDigest && html.includes(sourceDigest), "source input digests are embedded");
    const clientHash = createHash("sha256").update(inlineClient, "utf8").digest("base64");
    assert.ok(documentHead.includes("script-src 'sha256-" + clientHash + "'"));
    assert.ok(html.length > 1_000_000, "client and worker dependencies are inlined into one file");
  } finally {
    try {
      await unlink(outputPath);
    } catch (error) {
      if (!(error instanceof Error) || !("code" in error) || error.code !== "ENOENT") throw error;
    }
    await rmdir(temporaryDirectory);
  }
});
