import { notFound } from "next/navigation";
import { FindingExceptionScreen } from "../../../../../components/screens/finding-exception-screen";
import { isFindingExceptionReference } from "../../../../../lib/finding-exceptions";
import { pageMetadata } from "../../../../../lib/page-titles";

export const metadata = pageMetadata("/findings/[findingId]/exceptions/[exceptionId]");

export default async function Page({ params }: { params: Promise<{ findingId: string; exceptionId: string }> }) {
  const { findingId, exceptionId } = await params;
  if (!isFindingExceptionReference(findingId, exceptionId)) notFound();
  return <FindingExceptionScreen findingId={findingId} exceptionId={exceptionId} />;
}
