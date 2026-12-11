import { ReleaseEvaluationScreen } from "../../../components/screens/release-evaluation-screen";
import { readReleaseCatalogueReturn, readReleaseEvaluationSelector } from "../../../lib/releases";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/releases/[evaluationId]");

export default async function Page({ params, searchParams }: {
  params: Promise<{ evaluationId: string }>;
  searchParams: Promise<{ evaluationDigest?: string | string[]; catalogue?: string | string[] }>;
}) {
  const [{ evaluationId }, { evaluationDigest, catalogue }] = await Promise.all([params, searchParams]);
  return <ReleaseEvaluationScreen evaluationId={evaluationId} expectedDigest={readReleaseEvaluationSelector(evaluationDigest)}
    catalogueHref={readReleaseCatalogueReturn(catalogue)} />;
}
