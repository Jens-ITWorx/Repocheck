import { Suspense } from 'react';
import { RuntimeNexusScreen } from '../../../../components/screens/runtime-nexus-screen';
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/blast/runtime");
export default function RuntimeBlastPage() { return <Suspense fallback={<p role="status">Loading runtime impact…</p>}><RuntimeNexusScreen blast /></Suspense>; }
