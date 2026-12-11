import { PassportScreen } from "../../../components/screens/passport-screen";
import { readPassportCatalogueReturn, readPassportManifestSelector } from "../../../lib/passports";
import { readPassportSupplementSelection } from "../../../lib/passport-supplements";
import { readPassportEvidenceSelection } from "../../../lib/passport-evidence";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/passports/[passportId]");

export default async function PassportPage({ params, searchParams }: {
  params: Promise<{ passportId: string }>;
  searchParams: Promise<{ manifestDigest?: string | string[]; catalogue?: string | string[]; supplementId?: string | string[]; supplementManifestDigest?: string | string[]; evidenceSnapshotId?: string | string[]; evidenceManifestDigest?: string | string[] }>;
}) {
  const [{ passportId }, { manifestDigest, catalogue, supplementId, supplementManifestDigest, evidenceSnapshotId, evidenceManifestDigest }] = await Promise.all([params, searchParams]);
  const parent = readPassportManifestSelector(manifestDigest);
  const evidence = readPassportEvidenceSelection(evidenceSnapshotId, evidenceManifestDigest);
  return <PassportScreen passportId={passportId} expectedManifestDigest={parent} catalogueHref={readPassportCatalogueReturn(catalogue)}
    evidenceSnapshot={evidence !== undefined && typeof parent !== 'string' ? null : evidence}
    supplement={readPassportSupplementSelection(supplementId, supplementManifestDigest)} />;
}
