import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const bundledInputPaths = [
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
];

const inlineStyle = [
  ":root { color-scheme: dark; --vw-bg-canvas:#0c1117; --vw-bg-surface-1:#111922; --vw-bg-surface-2:#17222d; --vw-bg-elevated:#1c2935; --vw-border-subtle:#273541; --vw-border-strong:#405261; --vw-text-primary:#edf3f7; --vw-text-secondary:#becbd5; --vw-text-muted:#91a1ae; --vw-risk-low:#62d3a6; --vw-risk-moderate:#e5bd70; --vw-risk-high:#f5a36a; --vw-risk-severe:#ef817f; --vw-risk-immediate:#ff6f79; --vw-flow-telemetry:#71c9d6; --vw-flow-intelligence:#aa98ef; --vw-flow-evidence:#8bb7e9; --vw-font-ui:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif; --vw-font-mono:\"SFMono-Regular\",Consolas,\"Liberation Mono\",Menlo,monospace; }",
  "* { box-sizing: border-box; }",
  "html { min-width:320px; min-height:100%; background:var(--vw-bg-canvas); }",
  "body { margin:0; min-width:320px; min-height:100vh; color:var(--vw-text-primary); background:var(--vw-bg-canvas); font:15px/1.55 var(--vw-font-ui); }",
  "button,select,input { font:inherit; }",
  "button { min-height:40px; padding:8px 12px; border:1px solid var(--vw-border-strong); border-radius:8px; color:var(--vw-text-primary); background:var(--vw-bg-elevated); cursor:pointer; }",
  "button:hover:not(:disabled) { border-color:var(--vw-flow-telemetry); color:var(--vw-flow-telemetry); }",
  "button:focus-visible,select:focus-visible,input:focus-visible { outline:3px solid color-mix(in srgb,var(--vw-flow-telemetry) 55%,transparent); outline-offset:2px; }",
  "button:disabled { opacity:.55; cursor:not-allowed; }",
  "h1,h2,h3,p { margin-top:0; } h1 { margin-bottom:8px; font-size:clamp(28px,4vw,40px); line-height:1.15; letter-spacing:-.025em; } h2 { margin-bottom:8px; font-size:20px; } h3 { margin-bottom:8px; font-size:16px; }",
  ".page { width:min(1480px,calc(100% - 32px)); margin:0 auto; padding:32px 0 56px; } .page-header { max-width:880px; margin-bottom:24px; }",
  ".eyebrow { margin-bottom:6px; color:var(--vw-flow-telemetry); font-size:11px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; } .lede { max-width:760px; color:var(--vw-text-secondary); font-size:17px; } .muted { color:var(--vw-text-muted); }",
  ".notice-panel,.control-panel,.canvas-panel,.results-panel,.instructions-panel { border:1px solid var(--vw-border-subtle); border-radius:14px; background:var(--vw-bg-surface-1); box-shadow:0 12px 30px rgba(0,0,0,.13); }",
  ".source-panel { padding:12px 16px; margin-bottom:14px; border:1px solid var(--vw-border-subtle); border-radius:10px; background:var(--vw-bg-surface-2); overflow-wrap:anywhere; font-size:12px; } .source-panel p { margin:5px 0 0; } .source-panel code { font-family:var(--vw-font-mono); }",
  ".notice-panel { display:flex; align-items:center; justify-content:space-between; gap:24px; padding:18px 20px; margin-bottom:14px; } .notice-panel p:last-child { margin-bottom:0; } .status-stack { min-width:280px; text-align:right; } .status-stack p { margin-bottom:4px; }",
  ".control-panel { padding:16px 18px; margin-bottom:16px; } .control-row { display:flex; flex-wrap:wrap; gap:8px; } .control-panel>p { margin:10px 0 0; } .instructions { max-width:1020px; }",
  ".workspace { display:grid; grid-template-columns:minmax(0,1.4fr) minmax(340px,.9fr); gap:16px; align-items:start; } .canvas-panel,.results-panel { min-width:0; padding:16px; }",
  ".panel-heading { display:flex; align-items:center; justify-content:space-between; gap:16px; } .panel-heading h2,.panel-heading h3 { margin-bottom:4px; } .panel-heading.compact { align-items:center; }",
  ".canvas-stage { height:min(68vh,700px); min-height:440px; overflow:hidden; border:1px solid var(--vw-border-subtle); border-radius:10px; background:radial-gradient(ellipse at 50% 42%,#14212c 0%,#0c1117 72%); } .canvas-stage [data-nexus-canvas] { min-height:100%; } .canvas-stage canvas { display:block; } .canvas-help { margin:10px 2px 0; color:var(--vw-text-muted); font-size:13px; }",
  ".state-pill { display:inline-flex; align-items:center; min-height:24px; padding:2px 8px; border:1px solid color-mix(in srgb,var(--vw-risk-low) 48%,var(--vw-border-subtle)); border-radius:999px; color:var(--vw-risk-low); font-size:11px; font-weight:700; white-space:nowrap; }",
  ".state-pill.paused,.state-pill.state-software,.state-pill.state-unavailable { border-color:color-mix(in srgb,var(--vw-risk-high) 55%,var(--vw-border-subtle)); color:var(--vw-risk-high); } .state-pill.state-generic,.state-pill.state-pending { border-color:var(--vw-border-strong); color:var(--vw-text-muted); } .state-pill.active { border-color:var(--vw-flow-telemetry); color:var(--vw-flow-telemetry); }",
  ".measurements { margin:14px 0; } .measurements>div { display:grid; grid-template-columns:minmax(130px,.8fr) minmax(0,1.2fr); gap:10px; padding:8px 0; border-bottom:1px solid var(--vw-border-subtle); } .measurements dt { color:var(--vw-text-muted); font-size:12px; } .measurements dd { min-width:0; margin:0; overflow-wrap:anywhere; font-family:var(--vw-font-mono); font-size:12px; } .renderer-value { color:var(--vw-flow-telemetry); }",
  ".evidence-note { padding:11px 12px; border:1px solid color-mix(in srgb,var(--vw-flow-telemetry) 38%,var(--vw-border-subtle)); border-radius:9px; background:color-mix(in srgb,var(--vw-flow-telemetry) 6%,var(--vw-bg-surface-2)); } .evidence-note p { margin:5px 0 0; color:var(--vw-text-secondary); font-size:13px; } .evidence-note.warning { border-color:color-mix(in srgb,var(--vw-risk-high) 50%,var(--vw-border-subtle)); background:color-mix(in srgb,var(--vw-risk-high) 7%,var(--vw-bg-surface-2)); }",
  ".hardware-fieldset { margin:14px 0; padding:12px; border:1px solid var(--vw-border-subtle); border-radius:9px; } .hardware-fieldset legend { padding:0 5px; color:var(--vw-text-secondary); font-size:13px; font-weight:700; } .hardware-fieldset label { display:grid; gap:5px; color:var(--vw-text-muted); font-size:12px; }",
  ".hardware-fieldset select { min-height:38px; padding:6px 8px; border:1px solid var(--vw-border-strong); border-radius:7px; color:var(--vw-text-primary); background:var(--vw-bg-elevated); } .hardware-fieldset .check-label { display:flex; align-items:start; gap:8px; margin-top:10px; color:var(--vw-text-secondary); } .check-label input { margin-top:4px; accent-color:var(--vw-flow-telemetry); } .hardware-fieldset p { margin:8px 0 0; font-size:12px; }",
  ".capture-card { padding:12px; margin-top:12px; border:1px solid var(--vw-border-subtle); border-radius:9px; background:var(--vw-bg-surface-2); } .capture-card>p { margin:8px 0; font-size:13px; } .capture-card .muted { font-size:12px; }",
  ".stat-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:7px; margin:10px 0; } .stat-grid>div { display:grid; gap:3px; padding:8px; border:1px solid var(--vw-border-subtle); border-radius:7px; background:var(--vw-bg-surface-1); } .stat-grid span { color:var(--vw-text-muted); font-size:11px; } .stat-grid strong { font-family:var(--vw-font-mono); font-size:14px; }",
  ".fallback { display:grid; align-content:center; min-height:440px; padding:24px; color:var(--vw-text-secondary); } .instructions-panel { margin-top:16px; padding:18px 20px; } .instructions-panel ol { padding-left:22px; color:var(--vw-text-secondary); } .instructions-panel li { margin:6px 0; } .instructions-panel p { max-width:1000px; }",
  "@media (max-width:980px) { .workspace { grid-template-columns:minmax(0,1fr); } .notice-panel { align-items:start; flex-direction:column; } .status-stack { min-width:0; text-align:left; } }",
  "@media (max-width:560px) { .page { width:min(100% - 20px,1480px); padding-top:20px; } .canvas-panel,.results-panel,.instructions-panel { padding:12px; } .canvas-stage { height:58vh; min-height:340px; } .control-row { display:grid; grid-template-columns:1fr 1fr; } .control-row button { min-height:48px; } .stat-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } }",
  "@media (prefers-reduced-motion:reduce) { *,*::before,*::after { scroll-behavior:auto !important; transition-duration:.01ms !important; animation-duration:.01ms !important; } }",
].join("\n");

function gitOutput(argumentsList) {
  const nullDevice = process.platform === "win32" ? "NUL" : "/dev/null";
  // Native qualification deliberately keeps .git Root-owned and read-only.
  // Trust only this module's checkout, without inheriting Git redirection,
  // injected config, credentials, hooks, fsmonitor or replacement objects.
  const env = {
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_SYSTEM: nullDevice,
    GIT_CONFIG_GLOBAL: nullDevice,
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_ALLOW_PROTOCOL: "",
    GIT_PAGER: "cat",
    GIT_NO_REPLACE_OBJECTS: "1",
  };
  for (const key of ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"]) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  return execFileSync("git", [
    "--no-pager", "--no-optional-locks",
    "-c", `safe.directory=${repositoryRoot}`,
    "-c", `core.hooksPath=${nullDevice}`,
    "-c", "core.fsmonitor=false",
    "-c", `core.attributesFile=${nullDevice}`,
    "-c", `core.excludesFile=${nullDevice}`,
    "-c", "core.untrackedCache=false",
    "-c", "diff.external=",
    "-c", "credential.helper=",
    ...argumentsList,
  ], {
    cwd: repositoryRoot,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 10_000,
    maxBuffer: 4 * 1024 * 1024,
  }).trim();
}

function readSourceStatus() {
  let head;
  let tree;
  let branch;
  let statusLines;
  try {
    head = gitOutput(["rev-parse", "HEAD"]);
    tree = gitOutput(["rev-parse", "HEAD^{tree}"]);
    branch = gitOutput(["branch", "--show-current"]);
    statusLines = gitOutput(["status", "--porcelain=v1", "--untracked-files=all"])
      .split(/\r?\n/)
      .filter(Boolean);
  } catch (error) {
    throw new Error(
      "Git source provenance is unavailable; refusing to package an untraceable benchmark.",
      { cause: error },
    );
  }

  const trackedDirtyPaths = statusLines
    .filter((line) => !line.startsWith("??"))
    .map((line) => line.slice(3));
  const untrackedPaths = statusLines
    .filter((line) => line.startsWith("??"))
    .map((line) => line.slice(3));
  const untrackedInputPaths = bundledInputPaths.filter((path) => untrackedPaths.includes(path));
  const status =
    trackedDirtyPaths.length > 0
      ? "dirty-tracked-working-tree"
      : untrackedInputPaths.length > 0
        ? "uncommitted-benchmark-source"
        : "clean-commit-source";

  return { head, tree, branch, status, trackedDirtyPaths, untrackedInputPaths };
}

export function assertTrackedSourceAllowed(trackedDirtyPaths, allowDirty) {
  if (trackedDirtyPaths.length > 0 && !allowDirty) {
    const examples = trackedDirtyPaths.slice(0, 8).join(", ");
    throw new Error(
      "Tracked source is dirty (" + examples +
      "). Refusing to package commit evidence; use --allow-dirty only for an explicitly exploratory artifact.",
    );
  }
}

async function hashBundledInputs() {
  const inputDigests = {};
  for (const inputPath of bundledInputPaths) {
    const contents = await readFile(resolve(repositoryRoot, inputPath));
    inputDigests[inputPath] = createHash("sha256").update(contents).digest("hex");
  }
  const sourceDigest = createHash("sha256")
    .update(
      Object.entries(inputDigests)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([path, digest]) => path + "\0" + digest + "\n")
        .join(""),
    )
    .digest("hex");
  return { inputDigests, sourceDigest };
}

function escapeScriptEndTag(source) {
  return source.replace(/<\/script/gi, "<\\/script");
}

function buildHtml(clientSource) {
  const safeClientSource = escapeScriptEndTag(clientSource);
  const clientHash = createHash("sha256").update(safeClientSource, "utf8").digest("base64");
  const contentSecurityPolicy = [
    "default-src 'none'",
    "script-src 'sha256-" + clientHash + "'",
    "worker-src blob:",
    "style-src 'unsafe-inline'",
    "img-src data: blob:",
    "connect-src 'none'",
    "font-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-src 'none'",
  ].join("; ");

  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    '<meta name="color-scheme" content="dark">',
    '<meta http-equiv="Content-Security-Policy" content="' + contentSecurityPolicy + '">',
    "<title>Offline Nexus hardware benchmark</title>",
    "<style>" + inlineStyle + "</style>",
    "</head>",
    "<body>",
    '<div id="root"></div>',
    "<script>" + safeClientSource + "</script>",
    "</body>",
    "</html>",
    "",
  ].join("\n");
}

export async function packageNexusBenchmark({ outputPath, allowDirty = false, fixture = "medium" } = {}) {
  if (fixture !== "medium" && fixture !== "large") {
    throw new Error("Nexus benchmark fixture must be medium or large.");
  }
  const sourceStatus = readSourceStatus();
  assertTrackedSourceAllowed(sourceStatus.trackedDirtyPaths, allowDirty);
  const inputStatus = await hashBundledInputs();
  const sourceMetadata = { ...sourceStatus, ...inputStatus };

  const workerBuild = await build({
    absWorkingDir: repositoryRoot,
    entryPoints: ["apps/web/components/nexus/layout-worker.ts"],
    bundle: true,
    write: false,
    platform: "browser",
    format: "iife",
    target: "es2022",
    minify: true,
    sourcemap: false,
  });
  const workerSource = workerBuild.outputFiles[0]?.text;
  if (!workerSource) throw new Error("The inline layout worker bundle is empty.");

  const clientBuild = await build({
    absWorkingDir: repositoryRoot,
    entryPoints: ["apps/web/tests/nexus-hardware.tsx"],
    bundle: true,
    write: false,
    platform: "browser",
    format: "iife",
    target: "es2022",
    jsx: "automatic",
    minify: true,
    sourcemap: false,
    define: {
      "process.env.NODE_ENV": '"production"',
      __NEXUS_LAYOUT_WORKER_SOURCE__: JSON.stringify(workerSource),
      __NEXUS_SOURCE_METADATA__: JSON.stringify(sourceMetadata),
      __NEXUS_BENCHMARK_FIXTURE__: JSON.stringify(fixture),
    },
  });
  const clientSource = clientBuild.outputFiles[0]?.text;
  if (!clientSource) throw new Error("The benchmark client bundle is empty.");

  const html = buildHtml(clientSource);
  const finalSourceStatus = readSourceStatus();
  const finalInputStatus = await hashBundledInputs();
  if (
    finalSourceStatus.head !== sourceMetadata.head ||
    finalSourceStatus.tree !== sourceMetadata.tree ||
    finalSourceStatus.status !== sourceMetadata.status ||
    JSON.stringify(finalSourceStatus.trackedDirtyPaths) !== JSON.stringify(sourceMetadata.trackedDirtyPaths) ||
    JSON.stringify(finalSourceStatus.untrackedInputPaths) !== JSON.stringify(sourceMetadata.untrackedInputPaths) ||
    finalInputStatus.sourceDigest !== sourceMetadata.sourceDigest
  ) {
    throw new Error("Tracked or bundled source changed during packaging; no artifact was written.");
  }
  const resolvedOutputPath = resolve(
    outputPath ?? resolve(repositoryRoot, "dist/nexus-hardware.html"),
  );
  await mkdir(dirname(resolvedOutputPath), { recursive: true });
  await writeFile(resolvedOutputPath, html, "utf8");
  return {
    outputPath: resolvedOutputPath,
    byteLength: Buffer.byteLength(html, "utf8"),
    workerByteLength: Buffer.byteLength(workerSource, "utf8"),
    source: sourceMetadata,
    fixture,
  };
}

function parseArguments(argumentsList) {
  let outputPath;
  let allowDirty = false;
  let fixture;
  for (let index = 0; index < argumentsList.length; index += 1) {
    const argument = argumentsList[index];
    if (argument === "--allow-dirty") {
      allowDirty = true;
      continue;
    }
    if (argument === "--fixture") {
      fixture = argumentsList[index + 1];
      if (fixture !== "medium" && fixture !== "large") {
        throw new Error("Use --fixture medium or --fixture large.");
      }
      index += 1;
      continue;
    }
    if (argument === "--output") {
      outputPath = argumentsList[index + 1];
      if (!outputPath || outputPath.startsWith("--")) {
        throw new Error("Usage: node scripts/package-nexus-benchmark.mjs [--fixture medium|large] [--output path.html] [--allow-dirty]");
      }
      index += 1;
      continue;
    }
    throw new Error("Unknown argument: " + argument);
  }
  return {
    outputPath: outputPath ? resolve(process.cwd(), outputPath) : undefined,
    allowDirty,
    fixture,
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await packageNexusBenchmark(parseArguments(process.argv.slice(2)));
    process.stdout.write(
      "Built offline HTML at " + result.outputPath +
      " (" + result.byteLength + " bytes; inline worker " + result.workerByteLength +
      " bytes; source status " + result.source.status + "; HEAD " + result.source.head +
      "; tree " + result.source.tree + "; input digest " + result.source.sourceDigest + ").\n",
    );
  } catch (error) {
    process.stderr.write(
      (error instanceof Error ? error.message : "Nexus benchmark packaging failed.") + "\n",
    );
    process.exitCode = 1;
  }
}
