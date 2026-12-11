import { Suspense } from 'react';
import { LabChallengesScreen } from '../../../components/screens/lab-challenges-screen';
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/lab/challenges");
export default function LabChallengesPage() { return <Suspense fallback={<p role="status">Loading challenge catalogue…</p>}><LabChallengesScreen /></Suspense>; }
