import { Suspense } from 'react';
import { WorkflowNexusScreen } from '../../../components/screens/workflow-nexus-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/learning");
export default function LearningScenePage() { return <Suspense fallback={<p role="status">Loading learning convergence…</p>}><WorkflowNexusScreen mode="learning" /></Suspense>; }
