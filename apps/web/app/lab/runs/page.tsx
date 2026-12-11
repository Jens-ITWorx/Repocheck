import Link from 'next/link';
import { Suspense } from 'react';
import { LabRunsScreen } from '../../../components/screens/lab-runs-screen';
import { LabExecutionControls } from '../../../components/screens/lab-execution-controls';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/lab/runs");

export default async function LabRunsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const params = await searchParams;
  const challengeVersionId = params.challengeVersionId;
  if (Object.keys(params).some(key => key !== 'challengeVersionId') || challengeVersionId !== undefined && (typeof challengeVersionId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(challengeVersionId))) {
    return <p role="alert">This Lab request link has invalid selectors. <Link href="/lab/runs">Open Lab runs</Link>.</p>;
  }
  return <Suspense fallback={<p role="status">Loading Lab execution…</p>}><LabRunsScreen challengeVersionId={challengeVersionId} /><LabExecutionControls /></Suspense>;
}
