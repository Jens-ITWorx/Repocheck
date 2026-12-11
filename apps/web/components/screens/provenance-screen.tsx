"use client";

import Link from "next/link";
import { artifactProvenancePage, artifactRuntimePage } from "../../lib/artifact-digest";
import { useSearchParams } from "next/navigation";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import { artifactEvidenceListPath, evidenceDigest, evidenceUuid, provenanceArtifactEvidenceHref, readArtifactEvidenceList, readArtifactEvidenceSelection, readSelectedArtifactEvidence, type ArtifactEvidenceSelection } from "../../lib/artifact-evidence";
import { REASON_TEXT, readProvenance, readVerificationHistory, readVerificationSelection, verificationHistoryPath, verifyBody, type Verification } from "../../lib/provenance";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, Pagination, ShortId, StateBadge } from "../ui";
import { ArtifactEvidenceFacts } from "./artifact-evidence-facts";

function invalid(): ApiError {
  return new ApiError("The provenance response could not be verified.", 502, "INVALID_PROVENANCE_RESPONSE");
}

const RESULT_TEXT = { trusted: "Trusted", untrusted: "Not trusted", unverified: "Unverified" } as const;

function TrustLine({ verification }: { verification: Verification }) {
  return <p className={`trust-line trust-line--${verification.result}`}>
    <strong>{RESULT_TEXT[verification.result]}</strong> · {REASON_TEXT[verification.reason]}
    <span className="muted"> {verification.signatureCount} signature{verification.signatureCount === 1 ? "" : "s"}
      {verification.keyId ? <> · key <code className="code">{verification.keyId.slice(0, 19)}…</code></> : null}
      {" "}· {formatTimestamp(verification.verifiedAt)}</span>
  </p>;
}

function VerificationHistory({ organisationId, provenanceId }: { organisationId: string; provenanceId: string }) {
  const [open, setOpen] = useState(false);
  const [positions, setPositions] = useState<number[]>([]);
  const before = positions.at(-1) ?? null;
  const query = useApiQuery<unknown>(open ? verificationHistoryPath(provenanceId, before) : null);
  const data = query.data === null ? null : readVerificationHistory(query.data, organisationId, provenanceId, before);
  const next = data?.nextBeforeSequence ?? null;
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Verification history</summary>
    <AsyncState loading={query.loading} error={query.error ?? (query.data !== null && !data ? invalid() : null)} onRetry={query.reload}
      empty={data?.items.length === 0} emptyMessage="No recorded decisions on this page." />
    {data && data.items.length > 0 && <ol className="stack">{data.items.map(item => <li key={item.verificationId}>
      <Link href={`/provenance/${provenanceId}?${new URLSearchParams({ verificationId: item.verificationId })}`}>Open verification {item.sequence}</Link>
      <TrustLine verification={item} />
    </li>)}</ol>}
    <nav className="filter-bar" aria-label="Verification history pages">
      <button type="button" className="button button--quiet" disabled={query.loading || before === null} onClick={() => setPositions(current => current.slice(0, -1))}>Newer decisions</button>
      <button type="button" className="button button--quiet" disabled={query.loading || next === null} onClick={() => { if (next !== null) setPositions(current => current.at(-1) === next ? current : [...current, next]); }}>Older decisions</button>
    </nav>
  </details>;
}

function ProvenanceArtifactEvidence({ organisationId, provenanceId, artifactDigest, selected }: {
  organisationId: string; provenanceId: string; artifactDigest: string; selected: ArtifactEvidenceSelection | null | undefined;
}) {
  const [open, setOpen] = useState(false);
  const [offset, setOffset] = useState(0);
  const binding = { organisationId, provenanceId, artifactDigest };
  const list = useApiQuery<unknown>(open ? artifactEvidenceListPath(artifactDigest, offset, provenanceId) : null);
  const page = !list.loading && !list.error ? readArtifactEvidenceList(list.data, binding, offset) : null;
  const detail = useApiQuery<unknown>(selected ? `/api/v1/artifact-evidence/${selected.recordId}` : null);
  const record = selected && !detail.loading && !detail.error ? readSelectedArtifactEvidence(detail.data, binding, selected) : null;
  const invalidClaim = new ApiError('The artifact evidence response did not match this statement or the selected record.', 502, 'INVALID_ARTIFACT_EVIDENCE_RESPONSE');

  return <section className="section" aria-labelledby="provenance-evidence-title">
    <h2 id="provenance-evidence-title">Attributed source and test claims</h2>
    {selected === null && <p role="alert">The claim link must specify one record ID and one metadata SHA-256.</p>}
    {selected && <>
      <AsyncState loading={detail.loading} error={detail.error ?? (!detail.loading && detail.data !== null && !record ? invalidClaim : null)} onRetry={detail.reload} />
      {record && <div className="card">
        <h3>Selected claim</h3>
        <ArtifactEvidenceFacts value={record} />
        <dl className="key-values">
          <div><dt>Metadata SHA-256</dt><dd><code className="code">{record.metadataDigest}</code></dd></div>
          <div><dt>Statement SHA-256</dt><dd><code className="code">{record.statementDigest}</code></dd></div>
          <div><dt>Evidence object</dt><dd><Link href={`/evidence/${record.evidenceId}`} prefetch={false}><ShortId value={record.evidenceId} /></Link></dd></div>
        </dl>
      </div>}
      <Link href={`/provenance/${provenanceId}`} prefetch={false}>Clear selected claim</Link>
    </>}
    <details onToggle={event => setOpen(event.currentTarget.open)}>
      <summary>Browse registered claims</summary>
      {open && <>
        <AsyncState loading={list.loading} error={list.error ?? (!list.loading && list.data !== null && !page ? invalidClaim : null)} onRetry={list.reload}
          empty={page?.items.length === 0} emptyMessage="No attributed claims on this page." />
        {page && page.items.length > 0 && <ul className="stack">{page.items.map(item => <li key={item.recordId}>
          <Link href={provenanceArtifactEvidenceHref(provenanceId, item)!} prefetch={false}>Open claim <ShortId value={item.recordId} /></Link>
          {' · '}{formatTimestamp(item.createdAt)} · {item.counts.total} declared test outcomes
        </li>)}</ul>}
        <Pagination nextCursor={page?.nextOffset == null ? null : String(page.nextOffset)} loading={list.loading}
          onNext={() => { if (page?.nextOffset != null) setOffset(page.nextOffset); }} onReset={offset ? () => setOffset(0) : undefined} />
      </>}
    </details>
  </section>;
}

export function ProvenanceScreen({ provenanceId }: { provenanceId: string }) {
  const { connection, send, sessionVersion } = useConnection();
  const search = useSearchParams();
  const { verificationId, invalid: invalidSelection } = readVerificationSelection(search);
  const evidenceSelection = readArtifactEvidenceSelection(search);
  const apiBase = `/api/v1/provenance/${provenanceId}`;
  const path = verificationId ? `${apiBase}?${new URLSearchParams({ verificationId })}` : apiBase;
  const query = useApiQuery<unknown>(invalidSelection ? null : path);
  const data = query.data === null ? null : readProvenance(query.data, provenanceId, verificationId);
  const [notice, setNotice] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const actor = connection?.actor;
  const canVerify = verificationId === null && actor?.actor_type === "user" && (actor.role === "security_analyst" || actor.role === "administrator");

  function verifyNow() {
    if (pending || !data || !canVerify) return;
    setNotice(null);
    void run(signal => send<unknown>(`/api/v1/provenance/${provenanceId}/verifications`, verifyBody(), signal), {
      onSuccess: () => {},
      onError: error => setNotice(error.message),
      onSettled: query.reload,
    });
  }

  const verification = verificationId ? data?.selectedVerification : data?.latestVerification;
  const runtimeHref = artifactRuntimePage(data?.artifactDigest);
  const catalogueHref = artifactProvenancePage(data?.artifactDigest);
  return <div className="workspace-page">
    <PageHeader eyebrow="Build provenance" title={data ? data.predicateType.replace("https://slsa.dev/", "SLSA ") : "Provenance"}
      description="What the build system says about how this artifact was built, and whether a key this organisation trusts signed it."
      actions={<>
        {(verificationId || invalidSelection) && <Link className="button button--quiet" href={`/provenance/${provenanceId}`}>Latest verification</Link>}
        <Link className="button button--quiet" href={data ? `/releases?${new URLSearchParams({ artifactDigest: data.artifactDigest })}` : "/releases"}>Artifact readiness</Link>
      </>} />
    {invalidSelection && <p role="alert">The verification link must contain exactly one valid verification ID.</p>}
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null)} onRetry={query.reload} />
    {data && <>
      <section className="section" aria-labelledby="provenance-trust-title">
        <div className="section-heading">
          <h2 id="provenance-trust-title">{verificationId ? "Recorded signature verification" : "Signature and trust"}</h2>
          <StateBadge state={verification?.result ?? "unverified"} />
        </div>
        {verificationId && <p className="muted">Decision <ShortId value={verificationId} /> records the trust result at the time of verification.</p>}
        {verification ? <TrustLine verification={verification} /> : <p className="muted">Not checked yet. Verification compares the signatures with this organisation&apos;s trust roots (Settings → Trust).</p>}
        {notice && !verificationId ? <p role="alert">{notice}</p> : null}
        {canVerify ? <div><button type="button" className="button button--primary" disabled={pending} onClick={() => void verifyNow()}>{verification ? "Verify again" : "Verify signatures"}</button></div> : null}
        {verificationId === null && connection && data.latestVerification && <VerificationHistory
          key={JSON.stringify([sessionVersion, connection.organisation.id, provenanceId, data.latestVerification.verificationId])}
          organisationId={connection.organisation.id} provenanceId={provenanceId} />}
      </section>
      <section className="section" aria-labelledby="provenance-title">
        <div className="section-heading"><h2 id="provenance-title">Statement</h2></div>
        <dl className="key-values">
          <div><dt>Artifact</dt><dd><code className="code">{data.artifactDigest}</code>
            {runtimeHref && <div><Link href={runtimeHref}>Verify this artifact against a runtime observation</Link></div>}
            <div><Link href={`/sboms?${new URLSearchParams({ artifactDigest: data.artifactDigest })}`}>SBOM readings for this digest</Link></div>
            {catalogueHref && <div><Link href={catalogueHref}>Provenance statements for this digest</Link></div>}
          </dd></div>
          <div><dt>Bound by</dt><dd>{data.subjectBinding === "statement_subject" ? "The statement names this digest as its subject" : "The uploader only (the statement names no subject)"}</dd></div>
          <div><dt>Builder</dt><dd>{data.builderId ?? "Not identified by the build system"}</dd></div>
          <div><dt>Build type</dt><dd>{data.buildType ?? "Not stated"}</dd></div>
          <div><dt>Built</dt><dd>{data.buildStartedAt ? formatTimestamp(data.buildStartedAt) : "Unknown"}{data.buildFinishedAt ? ` – ${formatTimestamp(data.buildFinishedAt)}` : ""}</dd></div>
          <div><dt>Envelope</dt><dd>{data.envelope === "dsse" ? "DSSE signature envelope" : "Plain in-toto statement (unsigned)"}</dd></div>
          <div><dt>Statement digest</dt><dd><code className="code">{data.statementSha256}</code></dd></div>
          {verification?.trustRootId ? <div><dt>Trust root</dt><dd><ShortId value={verification.trustRootId} /> · {humanize(verification.reason)}</dd></div> : null}
        </dl>
        <h3>Materials ({data.materials.length}{data.materialsTruncated ? "+" : ""})</h3>
        {data.materials.length === 0 ? <p className="muted">None declared.</p> : <ul className="stack">
          {data.materials.map((item, index) => <li key={index}><code className="code">{item.uri ?? "unnamed"}</code>{item.digest && <span className="muted"> · {item.digest.slice(0, 19)}…</span>}</li>)}
        </ul>}
      </section>
      {!verificationId && connection && data.subjectBinding === 'statement_subject' && evidenceDigest(data.artifactDigest) && evidenceUuid(provenanceId) &&
        <ProvenanceArtifactEvidence key={JSON.stringify([sessionVersion, connection.organisation.id, provenanceId, data.artifactDigest])}
          organisationId={connection.organisation.id} provenanceId={provenanceId} artifactDigest={data.artifactDigest} selected={evidenceSelection} />}
    </>}
  </div>;
}
