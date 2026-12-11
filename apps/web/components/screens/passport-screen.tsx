"use client";

import Link from "next/link";
import { artifactRuntimePage } from "../../lib/artifact-digest";
import { useEffect, useMemo, useState } from "react";
import { ApiError } from "../../lib/api";
import { readPassport, verifyPassportExport, verifyPassportManifest, type SecurityPassport } from "../../lib/passports";
import type { PassportEvidenceSelection } from "../../lib/passport-evidence";
import type { PassportSupplementSelection } from "../../lib/passport-supplements";
import { releaseEvaluationPage } from "../../lib/releases";
import { sbomArtifactDetailUrl } from "../../lib/sboms";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { ReleaseTrustDetails } from "./release-trust";
import { PassportEvidenceSnapshots } from "./passport-evidence-snapshots";
import { PassportSupplements } from "./passport-supplements";
import { RetainedEvidenceLink } from "./retained-evidence-link";

type PassportSelection = { passportId: string; catalogueHref: string; expectedManifestDigest?: string | null; supplement?: PassportSupplementSelection | null; evidenceSnapshot?: PassportEvidenceSelection | null };

export function PassportScreen(selection: PassportSelection) {
  const { sessionVersion } = useConnection();
  const manifestKey = selection.expectedManifestDigest === null ? "invalid" : selection.expectedManifestDigest ?? "";
  return <PassportDetails key={`${sessionVersion}\u0000${selection.passportId}\u0000${manifestKey}`} {...selection} />;
}

function PassportDetails({ passportId, catalogueHref, expectedManifestDigest, supplement, evidenceSnapshot }: PassportSelection) {
  const { downloadPassport, connection } = useConnection();
  const query = useApiQuery<unknown>(expectedManifestDigest === null ? null : `/api/v1/passports/${passportId}`);
  const organisationId = connection?.organisation.id;
  const candidate = useMemo(() => expectedManifestDigest === null || query.data === null
    ? null : readPassport(query.data, passportId, organisationId, expectedManifestDigest),
  [query.data, passportId, organisationId, expectedManifestDigest]);
  const [checked, setChecked] = useState<{ candidate: SecurityPassport; valid: boolean } | null>(null);
  useEffect(() => {
    if (!candidate) return;
    let current = true;
    void verifyPassportManifest(candidate).then(valid => {
      if (current) setChecked({ candidate, valid });
    });
    return () => { current = false; };
  }, [candidate]);
  const verification = checked?.candidate === candidate ? checked : null;
  const data = verification?.valid ? verification.candidate : null;
  const verifying = candidate !== null && verification === null;
  const errorMessage = expectedManifestDigest
    ? "The retained passport could not be matched to the selected manifest SHA-256."
    : "The retained passport could not be verified.";
  const { pending, run } = useApiOperation();
  const [error, setError] = useState<ApiError | null>(null);
  const [downloaded, setDownloaded] = useState(false);
  const download = () => {
    if (!data) return;
    setError(null); setDownloaded(false);
    void run(async signal => {
      const bytes = await downloadPassport(`/api/v1/passports/${passportId}/export`, signal);
      if (!await verifyPassportExport(bytes, data)) throw new ApiError("The export does not match this retained passport or its manifest digest.", 502, "INVALID_PASSPORT_EXPORT");
      return bytes;
    }, {
      onSuccess: bytes => {
        const url = URL.createObjectURL(new Blob([bytes], { type: "application/json;charset=utf-8" }));
        const link = document.createElement("a");
        link.href = url; link.download = `security-passport-${passportId}.json`;
        document.body.append(link); link.click(); link.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 0);
        setDownloaded(true);
      }, onError: setError,
    });
  };
  const runtimeHref = artifactRuntimePage(data?.artifactDigest);
  const retainedSbom = data?.sbomEvidenceId && sbomArtifactDetailUrl(data.evaluation.sbomId, data.artifactDigest, data.sbomEvidenceId);
  return <div className="workspace-page">
    <PageHeader eyebrow="Release evidence" title="Security Passport" description="A retained metadata-only snapshot. New evidence or key changes require a new release decision and passport; they never rewrite this one." actions={<Link href={catalogueHref} className="button button--quiet">Back to passports</Link>} />
    {expectedManifestDigest === null
      ? <p role="alert">The passport link must specify one valid manifest SHA-256.</p>
      : <AsyncState loading={query.loading || verifying} error={query.error ?? (!query.loading && !verifying && query.data !== null && !data ? new ApiError(errorMessage, 502, "INVALID_PASSPORT_RESPONSE") : null)} onRetry={query.reload} />}
    {data && <>
      <section className="section" aria-labelledby="passport-subject-title">
        <div className="section-heading"><h2 id="passport-subject-title">Retained subject</h2></div>
        <dl className="key-values">
          <div><dt>Passport</dt><dd><ShortId value={data.passportId} /></dd></div>
          <div><dt>Artifact</dt><dd><code className="code">{data.artifactDigest}</code>
            {runtimeHref && <div><Link href={runtimeHref}>Verify this artifact against a runtime observation</Link></div>}</dd></div>
          <div><dt>Release decision</dt><dd><Link href={releaseEvaluationPage(data.evaluation)}><ShortId value={data.evaluationId} /></Link> · {data.version} · <StateBadge state={data.decision} /></dd></div>
          {retainedSbom && <div><dt>SBOM</dt><dd><Link href={retainedSbom}>Open retained SBOM</Link></dd></div>}
          <div><dt>Issued</dt><dd>{formatTimestamp(data.createdAt)} by {data.actorType} <ShortId value={data.actorId} /></dd></div>
          <div><dt>Manifest SHA-256</dt><dd><code className="code">{data.manifestDigest}</code></dd></div>
        </dl>
      </section>
      <section className="section" aria-labelledby="passport-coverage-title">
        <div className="section-heading"><h2 id="passport-coverage-title">Evidence coverage and gaps</h2></div>
        <p>Raw evidence files are not included and their storage availability is not checked by this metadata profile.</p>
        <ul className="card-grid">{data.sections.map(section => <li key={section.section} className="card"><strong>{humanize(section.section)}</strong><p>{humanize(section.state)}</p></li>)}</ul>
        {data.gaps.length > 0 && <><h3>Explicit gaps ({data.gaps.length})</h3><ul className="stack">{data.gaps.map((gap, index) => <li key={`${gap.section}:${gap.reason}:${index}`}>{humanize(gap.section)}: {humanize(gap.reason)}</li>)}</ul></>}
        {data.evidenceReferences.length > 0 && <><h3>Evidence retained in the manifest</h3><ul className="stack">{data.evidenceReferences.map(ref => <li key={ref.evidenceId}>
          <RetainedEvidenceLink evidenceId={ref.evidenceId} digest={ref.digest} /> · {humanize(ref.evidenceClass)} · {ref.sizeBytes.toLocaleString()} bytes · <code className="code">{ref.digest}</code>
        </li>)}</ul></>}
      </section>
      <section className="section" aria-labelledby="passport-trust-title"><div className="section-heading"><h2 id="passport-trust-title">Trust captured by the release decision</h2></div><ReleaseTrustDetails trust={data.evaluation.trust} assessed={data.evaluation.trustAssessed} /></section>
      <PassportEvidenceSnapshots passportId={data.passportId} passportManifestDigest={data.manifestDigest} artifactDigest={data.artifactDigest} evaluationId={data.evaluationId} initialSelection={evidenceSnapshot} />
      <PassportSupplements passportId={data.passportId} passportManifestDigest={data.manifestDigest} artifactDigest={data.artifactDigest} evaluationId={data.evaluationId} provenanceId={data.evaluation.trust?.provenanceId ?? null} initialSelection={supplement} />
      <section className="section" aria-labelledby="passport-export-title" aria-busy={pending}>
        <div className="section-heading"><h2 id="passport-export-title">Metadata export</h2></div>
        <p>The JSON file contains this immutable manifest, its policy input and result, evidence references and explicit gaps. The manifest digest is checked before download.</p>
        <button type="button" className="button button--primary" disabled={pending} onClick={download}>{pending ? "Checking export…" : "Download passport JSON"}</button>
        {downloaded && <p role="status">The manifest digest matched; the passport download was prepared.</p>}
        {error?.code === "INVALID_PASSPORT_EXPORT"
          ? <p role="alert">The export does not match this retained passport or its manifest digest.</p>
          : <AsyncState loading={false} error={error} onRetry={download} />}
      </section>
    </>}
  </div>;
}
