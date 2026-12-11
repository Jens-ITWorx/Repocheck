import { AssessmentScreen } from "../../../components/screens/assessment-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/assessments/[jobId]");

export default async function AssessmentPage({ params }: { params: Promise<{ jobId: string }> }) {
  const { jobId } = await params;
  return <AssessmentScreen jobId={jobId} />;
}
