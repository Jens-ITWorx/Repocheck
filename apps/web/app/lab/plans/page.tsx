import { Suspense } from 'react';
import { LabPlansScreen } from '../../../components/screens/lab-plans-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/lab/plans");

export default function LabPlansPage() {
  return <Suspense fallback={<p role="status">Loading candidate plans…</p>}><LabPlansScreen /></Suspense>;
}
