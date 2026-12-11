"use client";

import Link from "next/link";

import type { EvidenceMetadataDTO, ScanDetailDTO } from "../../lib/types";
import { useApiQuery } from "../connection-provider";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { elapsedText } from "../../lib/durations";
import { baselinePickerPage } from "../../lib/scan-comparison";
import { readRuntimeScanObservation, runtimeArtifactPage, runtimeInventoryPage } from "../../lib/runtime-artifact-links";
import { runtimeNexusObservationPage } from "../../lib/nexus-runtime";
import type { readObservationScanReturn } from "../../lib/runtime-inventory";
import { runtimeScanJobPage } from "../../lib/runtime-scans";
import { EvidenceRawAvailability } from "./evidence-raw-availability";

type StepTone = "done" | "current" | "failed" | "pending";

/** Received → processing → completed or failed, from the scan's own timestamps. */
function ScanPipeline({ scan }: { scan: ScanDetailDTO }) {
  const failed = scan.state === "failed";
  const steps: { key: string; label: string; time: string | null; tone: StepTone; detail: string | null; missing?: string }[] = [
    { key: "received", label: "Received", time: scan.createdAt, tone: "done", detail: `${scan.source.kind} ${scan.source.scannerVersion}` },
    {
      key: "processing",
      label: "Processing",
      time: scan.startedAt,
      tone: scan.state === "processing" ? "current" : scan.startedAt || scan.state === "completed" ? "done" : failed ? "failed" : "pending",
      detail: scan.stage ? humanize(scan.stage) : elapsedText(scan.createdAt, scan.startedAt) ? `queued ${elapsedText(scan.createdAt, scan.startedAt)}` : null,
    },
    failed
      ? { key: "end", label: "Failed", time: scan.completedAt, tone: "failed", missing: "Time not recorded", detail: scan.error.stage ? `at ${humanize(scan.error.stage)}` : scan.error.code }
      : {
          key: "end",
          label: "Completed",
          time: scan.completedAt,
          tone: scan.state === "completed" ? "done" : "pending",
          detail: elapsedText(scan.startedAt, scan.completedAt) ? `processed in ${elapsedText(scan.startedAt, scan.completedAt)}` : null,
        },
  ];
  return (
    <ol className="scan-pipeline" aria-label="Scan processing">
      {steps.map((step) => (
        <li key={step.key} data-tone={step.tone} aria-current={step.tone === "current" ? "step" : undefined}>
          <span className="scan-pipeline__node" aria-hidden="true" />
          <strong>{step.label}</strong>
          <span className="scan-pipeline__time">{step.time ? formatTimestamp(step.time) : step.missing ?? (step.tone === "current" ? "In progress" : "Not yet")}</span>
          {step.detail && <span className="scan-pipeline__detail">{step.detail}</span>}
        </li>
      ))}
    </ol>
  );
}

function shortDigest(digest: string): string {
  const [algorithm, value] = digest.includes(":") ? digest.split(":", 2) : ["sha256", digest];
  return `${algorithm}:${value.slice(0, 12)}…`;
}

/** Report digest → immutable evidence → canonical findings. */
function EvidenceChain({ scan, immutable, unavailable }: { scan: ScanDetailDTO; immutable: boolean | null; unavailable: boolean }) {
  return (
    <ol className="evidence-chain" aria-label="Evidence chain">
      <li>
        <span className="evidence-chain__label">Scanner report</span>
        <code className="code" title={scan.source.reportDigest}>{shortDigest(scan.source.reportDigest)}</code>
        <span className="muted">{scan.source.reportFormat}</span>
      </li>
      <li>
        <span className="evidence-chain__label">Evidence identity</span>
        <Link href={`/evidence/${scan.evidenceId}`}><ShortId value={scan.evidenceId} /></Link>
        <span className="muted">{immutable !== null ? (immutable ? "Immutable" : "Mutable") : unavailable ? "Metadata unavailable" : "Metadata loading"}</span>
      </li>
      <li>
        <span className="evidence-chain__label">Canonical findings</span>
        <Link href={`/findings?scanId=${encodeURIComponent(scan.scanId)}`}>Observed by this scan</Link>
        <span className="muted">Current state, not a snapshot</span>
      </li>
    </ol>
  );
}

export function ScanScreen({ scanId, observationScanReturn }: { scanId: string; observationScanReturn: ReturnType<typeof readObservationScanReturn> }) {
  const scan = useApiQuery<ScanDetailDTO>(`/api/v1/scans/${scanId}`);
  const evidenceId = scan.data?.evidenceId ?? null;
  const evidence = useApiQuery<EvidenceMetadataDTO>(
    evidenceId ? `/api/v1/evidence/${evidenceId}/metadata` : null,
  );
  const baselinePicker = scan.data?.scanId === scanId ? baselinePickerPage(scan.data) : null;
  const observation = scan.data?.scanId === scanId && scan.data.target.type === "runtime_image"
    ? readRuntimeScanObservation(scan.data.runtimeObservation, scan.data.target.identity) : null;
  const runtimeProof = observation && runtimeArtifactPage(observation.collectorId, observation.snapshotId,
    observation.configDigest, null, null, observation.manifestDigest);
  const returnContext = observationScanReturn?.context;
  const runtimeInventory = observation && runtimeInventoryPage(observation.collectorId, observation.snapshotId,
    returnContext?.componentId ?? null, observation.configDigest, returnContext?.artifactDigest ?? null,
    observation.manifestDigest, returnContext?.sbomId ?? null);
  const observationScans = runtimeInventory && observationScanReturn
    ? `${runtimeInventory}&${new URLSearchParams({
      observationScanOffset: String(observationScanReturn.offset), observationScanId: scanId,
    })}#runtime-observation-scans` : null;
  const runtimeGraph = observation && runtimeNexusObservationPage(observation);
  const runtimeJob = observation && typeof scan.data?.runtimeJobId === "string" && runtimeScanJobPage(observation.collectorId, scan.data.runtimeJobId);

  return (
    <div className="workspace-page">
      <PageHeader eyebrow="Scan status and provenance" title="Scan detail" description={scan.data ? `${scan.data.source.kind} · ${scan.data.source.scannerVersion} · ${formatTimestamp(scan.data.createdAt)}` : "Current scan state, safe source metadata, and retained evidence."} actions={<><Link className="button button--quiet" href="/scans">Scan history</Link>{baselinePicker && <Link className="button button--quiet" href={baselinePicker}>Compare with baseline</Link>}</>} />
      <AsyncState loading={scan.loading} error={scan.error} onRetry={scan.reload} />

      {scan.data && (
        <>
          <section className="scan-overview" aria-label="Scan pipeline and evidence chain">
            <ScanPipeline scan={scan.data} />
            <EvidenceChain scan={scan.data} immutable={evidence.data ? evidence.data.immutable : null} unavailable={Boolean(evidence.error)} />
          </section>
          {evidence.data?.evidenceId === evidenceId && evidenceId && <EvidenceRawAvailability evidenceId={evidenceId} />}
          <section className="section" aria-labelledby="scan-status-title">
            <div className="section-heading"><h2 id="scan-status-title">Current status</h2><div className="stack"><StateBadge state={scan.data.state} />{scan.data.stage && <StateBadge state={scan.data.stage} />}</div></div>
            <dl className="key-values">
              <div><dt>Scan identifier</dt><dd><ShortId value={scan.data.scanId} /></dd></div>
              <div><dt>State</dt><dd>{humanize(scan.data.state)}</dd></div>
              <div><dt>Current stage</dt><dd>{scan.data.stage ? humanize(scan.data.stage) : "No active stage"}</dd></div>
              <div><dt>Created</dt><dd>{formatTimestamp(scan.data.createdAt)}</dd></div>
              <div><dt>Processing started</dt><dd>{formatTimestamp(scan.data.startedAt)}</dd></div>
              <div><dt>Processing completed</dt><dd>{formatTimestamp(scan.data.completedAt)}</dd></div>
              <div><dt>Source reported start</dt><dd>{formatTimestamp(scan.data.sourceStartedAt)}</dd></div>
              <div><dt>Source reported completion</dt><dd>{formatTimestamp(scan.data.sourceCompletedAt)}</dd></div>
            </dl>
            {(scan.data.state === "accepted" || scan.data.state === "processing") && (
              <button className="button button--quiet" type="button" onClick={scan.reload} disabled={scan.loading}>Refresh scan status</button>
            )}
          </section>

          <section className="section" aria-labelledby="scan-source-title">
            <div className="section-heading"><h2 id="scan-source-title">Source and target</h2></div>
            <dl className="key-values">
              <div><dt>Scanner kind</dt><dd>{scan.data.source.kind}</dd></div>
              <div><dt>Scanner version</dt><dd>{scan.data.source.scannerVersion}</dd></div>
              <div><dt>Adapter</dt><dd>{scan.data.source.adapterHint ?? "Not supplied"}</dd></div>
              <div><dt>Report format</dt><dd>{scan.data.source.reportFormat}</dd></div>
              <div><dt>Report SHA-256</dt><dd><code className="code">{scan.data.source.reportDigest}</code></dd></div>
              <div><dt>Target type</dt><dd>{scan.data.target.type === "runtime_image" ? "Runtime image configuration" : humanize(scan.data.target.type)}</dd></div>
              <div><dt>Target identity</dt><dd><code className="code">{scan.data.target.identity}</code></dd></div>
              <div><dt>Scope fingerprint version</dt><dd>{scan.data.scopeFingerprintVersion}</dd></div>
              <div><dt>Scope fingerprint</dt><dd><code className="code">{scan.data.scopeFingerprint}</code></dd></div>
            </dl>
            {scan.data.state === "failed" && scan.data.error.summary && <div className="async-state async-state--error" role="status"><div><strong>Scan failed</strong><p>{scan.data.error.summary}</p><p className="muted">{scan.data.error.code ? `${scan.data.error.code} · ` : ""}{scan.data.error.stage ? humanize(scan.data.error.stage) : "Stage unavailable"}{scan.data.error.adapterVersion ? ` · adapter ${scan.data.error.adapterVersion}` : ""}</p></div></div>}
            <p className="muted">Scanner and target labels are display metadata. They do not establish project membership on their own.</p>
            {scan.data.target.type === "runtime_image" && <p>This scan identifies a Docker image configuration. Its digest is separate from a registry manifest digest and is not a release-artifact approval.</p>}
            {observation && <p className="inline-links">
              {observationScans ? <Link href={observationScans} prefetch={false}>Back to completed scans in this observation</Link>
                : runtimeInventory && <Link href={runtimeInventory} prefetch={false}>Open the scan’s inventory observation</Link>}
              {runtimeGraph && <Link href={runtimeGraph} prefetch={false}>Focus the scan’s configuration in Runtime Nexus</Link>}
              {runtimeProof && <Link href={runtimeProof} prefetch={false}>Verify image content from the scan’s inventory observation</Link>}
              {runtimeJob && <Link href={runtimeJob} prefetch={false}>Open the originating runtime scan job</Link>}
            </p>}
            {scan.data.target.type === "assessment_source" && <p>This scan binds a public repository assessment source and its retained provider/SHA/tree identity. It does not establish an owned repository branch head or a release artifact.</p>}
          </section>

          <section className="section" aria-labelledby="scan-findings-title">
            <div className="section-heading"><h2 id="scan-findings-title">Findings observed by this scan</h2></div>
            <p>Open the current canonical Finding records linked to observations from this scan. Their displayed state is current; it is not a historical snapshot as of this scan.</p>
            <Link className="button button--primary" href={`/findings?scanId=${encodeURIComponent(scan.data.scanId)}`}>Open observed Findings</Link>
          </section>

          <section className="section" aria-labelledby="scan-evidence-title">
            <div className="section-heading"><h2 id="scan-evidence-title">Retained report evidence</h2></div>
            {evidenceId ? <>
              <AsyncState loading={evidence.loading} error={evidence.error} onRetry={evidence.reload} />
              {evidence.data && <dl className="key-values">
                <div><dt>Evidence</dt><dd><Link href={`/evidence/${evidenceId}`}><ShortId value={evidenceId} /> · metadata</Link></dd></div>
                <div><dt>SHA-256</dt><dd><code className="code">{evidence.data.sha256}</code></dd></div>
                <div><dt>Size</dt><dd>{evidence.data.sizeBytes.toLocaleString()} bytes</dd></div>
                <div><dt>Content type</dt><dd>{evidence.data.contentType}</dd></div>
                <div><dt>Evidence class</dt><dd>{humanize(evidence.data.evidenceClass)}</dd></div>
                <div><dt>Immutable</dt><dd>{evidence.data.immutable ? "Yes" : "No"}</dd></div>
                <div><dt>Created</dt><dd>{formatTimestamp(evidence.data.createdAt)}</dd></div>
                <div><dt>Retention until</dt><dd>{evidence.data.retentionUntil ? formatTimestamp(evidence.data.retentionUntil) : "No retention deadline supplied"}</dd></div>
              </dl>}
            </> : <p className="muted">Open this scan from the scan list to follow its retained evidence identifier, or use the direct Evidence link there.</p>}
          </section>
        </>
      )}
    </div>
  );
}
