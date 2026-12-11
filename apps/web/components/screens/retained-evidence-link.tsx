import Link from 'next/link';
import { retainedEvidencePage } from '../../lib/evidence-links';
import { ShortId } from '../ui';

export function RetainedEvidenceLink({ evidenceId, digest }: { evidenceId: string; digest: string }) {
  const href = retainedEvidencePage(evidenceId, digest);
  return href
    ? <Link href={href} prefetch={false} aria-label={`Open evidence metadata for ${evidenceId}`}><ShortId value={evidenceId} /></Link>
    : <ShortId value={evidenceId} />;
}
