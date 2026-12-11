import { Suspense } from 'react';
import { LabRunScreen } from '../../../../components/screens/lab-run-screen';
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/lab/runs/[runId]");

export default async function LabRunPage({ params }: { params: Promise<{ runId: string }> }) {
  const { runId } = await params;
  return <Suspense fallback={<p role="status">Loading Lab run…</p>}><LabRunScreen runId={runId} /></Suspense>;
}
