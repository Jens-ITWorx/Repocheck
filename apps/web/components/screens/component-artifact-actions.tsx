import Link from 'next/link';
import { componentArtifactLinks } from '../../lib/nexus-component';

export function ComponentArtifactActions({ componentId, subjectKind, subjectIdentity, sbomId }: {
  componentId: string;
  subjectKind: unknown;
  subjectIdentity: unknown;
  sbomId: string;
}) {
  const links = componentArtifactLinks(componentId, subjectKind, subjectIdentity, sbomId);
  if (!links) return null;
  return <div className="inline-links">
    {links.provenance && <Link href={links.provenance} prefetch={false}>Provenance for this artifact</Link>}
    <Link href={links.runtime} prefetch={false}>Check this SBOM against a runtime observation</Link>
  </div>;
}
