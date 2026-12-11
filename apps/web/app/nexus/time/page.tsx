import { Suspense } from 'react';
import { NexusHistoryScreen } from '../../../components/screens/nexus-history-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/nexus/time");
export default function NexusHistoryPage() { return <Suspense fallback={<p role="status">Loading retained Nexus history…</p>}><NexusHistoryScreen /></Suspense>; }
