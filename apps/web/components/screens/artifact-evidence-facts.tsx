import Link from 'next/link';
import { provenanceArtifactEvidenceHref, type ArtifactEvidence } from '../../lib/artifact-evidence';
import { formatTimestamp } from '../../lib/view-models';
import { ShortId } from '../ui';

export function ArtifactEvidenceFacts({ value, linkToRecord = false }: { value: ArtifactEvidence; linkToRecord?: boolean }) {
  const href = linkToRecord ? provenanceArtifactEvidenceHref(value.provenanceId, value) : null;
  return <>
    <p>Authenticated registration claim by {value.createdBy.actorType} <ShortId value={value.createdBy.actorId} /> at {formatTimestamp(value.createdAt)}.</p>
    <dl className="key-values">
      <div><dt>Record</dt><dd>{href ? <Link href={href} prefetch={false}><ShortId value={value.recordId} /></Link> : <ShortId value={value.recordId} />}</dd></div>
      <div><dt>Source repository and revision</dt><dd><ShortId value={value.repositoryId} /> / <ShortId value={value.repositoryRevisionId} /> · <code>{value.commitSha}</code></dd></div>
      <div><dt>Execution identity</dt><dd><ShortId value={value.executionId} /></dd></div>
      <div><dt>Declared interval</dt><dd>{formatTimestamp(value.startedAt)} – {formatTimestamp(value.finishedAt)}</dd></div>
      <div><dt>Suite version</dt><dd><code>{value.suiteVersionDigest}</code></dd></div>
      <div><dt>Declared case outcomes</dt><dd>{value.counts.total} total · {value.counts.passed} passed · {value.counts.failed} failed · {value.counts.error} errors · {value.counts.skipped} skipped</dd></div>
      {linkToRecord && <div><dt>Exact provenance</dt><dd><Link href={`/provenance/${value.provenanceId}`} prefetch={false}><ShortId value={value.provenanceId} /></Link></dd></div>}
    </dl>
    <ul><li>The source-to-artifact link lacks independent verification.</li><li>The test execution lacks independent verification.</li></ul>
  </>;
}
