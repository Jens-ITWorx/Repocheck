import { SbomPathsScreen } from "../../../../components/screens/sbom-paths-screen";
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/sboms/[sbomId]/paths");

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ sbomId: string }>;
  searchParams: Promise<{ to?: string | string[] }>;
}) {
  const { sbomId } = await params;
  const { to } = await searchParams;
  return <SbomPathsScreen sbomId={sbomId} bomRef={typeof to === "string" ? to.slice(0, 512) : ""} />;
}
