import { Suspense } from 'react';
import { LabPlanScreen } from '../../../../components/screens/lab-plan-screen';
import { isLabExecutionId } from '../../../../lib/lab-execution';
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/lab/plans/[planId]");

export default async function LabPlanPage({ params }: { params: Promise<{ planId: string }> }) {
  const { planId } = await params;
  if (!isLabExecutionId(planId)) return <p>Invalid candidate plan ID.</p>;
  return <Suspense fallback={<p role="status">Loading candidate plan…</p>}><LabPlanScreen planId={planId} /></Suspense>;
}
