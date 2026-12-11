import { SbomScreen } from "../../../components/screens/sbom-screen";
import { readSbomComponentOffset, readSbomReadingScope } from "../../../lib/sboms";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/sboms/[sbomId]");

export default async function Page({ params, searchParams }: PageProps<"/sboms/[sbomId]">) {
  const [{ sbomId }, search] = await Promise.all([params, searchParams]);
  const scope = readSbomReadingScope(search.artifactDigest, search.evidenceId);
  return <SbomScreen sbomId={sbomId} offset={readSbomComponentOffset(search.componentOffset)} scope={scope} />;
}
