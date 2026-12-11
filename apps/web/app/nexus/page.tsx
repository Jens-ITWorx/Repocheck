import { Suspense } from 'react';
import { NexusScreen } from '../../components/screens/nexus-screen';
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/nexus");

export default function NexusPage() {
  return <Suspense fallback={<p role="status">Loading Nexus…</p>}><NexusScreen /></Suspense>;
}
