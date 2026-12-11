import { Suspense } from 'react';
import { BlastNexusScreen } from '../../../components/screens/blast-nexus-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/blast");
export default function BlastNexusPage() { return <Suspense fallback={<p role="status">Loading impact scene…</p>}><BlastNexusScreen /></Suspense>; }
