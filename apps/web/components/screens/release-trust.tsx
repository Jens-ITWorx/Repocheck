import Link from "next/link";
import type { ReleaseTrust } from "../../lib/releases";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { ShortId } from "../ui";
import { RetainedEvidenceLink } from "./retained-evidence-link";

export function ReleaseTrustDetails({ trust, assessed }: { trust: ReleaseTrust | null; assessed: boolean }) {
  if (!assessed) return <p className="muted">This policy does not assess provenance or signatures.</p>;
  if (!trust) return <p>No retained provenance was available for this digest at evaluation time.</p>;
  return <dl className="key-values" aria-label="Trust evidence used by this decision">
    <div><dt>Selected provenance</dt><dd><Link href={`/provenance/${trust.provenanceId}`}><ShortId value={trust.provenanceId} /></Link> · {humanize(trust.subjectBinding)}</dd></div>
    <div><dt>Builder</dt><dd>{trust.builderId ?? "Not identified"}</dd></div>
    <div><dt>Retained evidence</dt><dd><RetainedEvidenceLink evidenceId={trust.evidenceId} digest={trust.evidenceDigest} /></dd></div>
    <div><dt>Statement digest</dt><dd><code className="code">{trust.statementDigest}</code></dd></div>
    <div><dt>Evidence digest</dt><dd><code className="code">{trust.evidenceDigest}</code></dd></div>
    <div><dt>Signature verification</dt><dd>{trust.verificationId ? <>
      <Link href={`/provenance/${trust.provenanceId}?${new URLSearchParams({ verificationId: trust.verificationId })}`}>Open recorded verification <ShortId value={trust.verificationId} /></Link>
      {" · "}{trust.verificationResult} · {formatTimestamp(trust.verifiedAt)}
    </> : "Not verified"}</dd></div>
    <div><dt>Trust root at evaluation time</dt><dd>{trust.trustRootId ? <><ShortId value={trust.trustRootId} /> · {humanize(trust.rootState ?? "missing")} · {trust.rootBuilderAllowed ? "builder allowed" : "builder not allowed"}</> : "No matching root"}</dd></div>
    {trust.keyId && <div><dt>Signing key</dt><dd><code className="code">{trust.keyId}</code></dd></div>}
  </dl>;
}
