import { EstateReferenceScreen } from "../../../../components/screens/estate-reference-screen";
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/runtime/estate-evaluations/[evaluationId]");

export default async function EstateReferencePage({ params }: { params: Promise<{ evaluationId: string }> }) {
  const { evaluationId } = await params;
  return <EstateReferenceScreen evaluationId={evaluationId} />;
}
