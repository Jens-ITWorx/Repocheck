import Link from 'next/link';
import { Suspense } from 'react';
import { LabComparisonScreen } from '../../../components/screens/lab-comparison-screen';
import { parseLabComparisonSelectors } from '../../../lib/lab-comparison';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/lab/comparison");

export default async function LabComparisonPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const runIds = parseLabComparisonSelectors(await searchParams);
  if (!runIds) return <p role="alert">Select two to four distinct canonical Lab runs using only repeated runId selectors. <Link href="/lab/runs">Open Lab runs</Link>.</p>;
  return <Suspense fallback={<p role="status">Loading selected Lab runs…</p>}><LabComparisonScreen runIds={runIds} /></Suspense>;
}
