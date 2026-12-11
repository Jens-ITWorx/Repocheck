import { Suspense } from 'react';
import { ComponentBlastScreen } from '../../../../components/screens/component-blast-screen';
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/blast/component");
export default function ComponentBlastPage() { return <Suspense fallback={<p role="status">Loading component impact…</p>}><ComponentBlastScreen /></Suspense>; }
