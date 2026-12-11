import { Suspense } from 'react';
import { RuntimeNexusScreen } from '../../../components/screens/runtime-nexus-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/runtime");
export default function RuntimeNexusPage() { return <Suspense fallback={<p role="status">Loading runtime scene…</p>}><RuntimeNexusScreen /></Suspense>; }
