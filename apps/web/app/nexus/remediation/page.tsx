import { Suspense } from 'react';
import { WorkflowNexusScreen } from '../../../components/screens/workflow-nexus-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/remediation");
export default function RemediationScenePage() { return <Suspense fallback={<p role="status">Loading remediation flow…</p>}><WorkflowNexusScreen mode="remediation" /></Suspense>; }
