import { LabChallengeScreen } from '../../../../components/screens/lab-challenge-screen';
import { pageMetadata } from "../../../../lib/page-titles";

export const metadata = pageMetadata("/lab/challenges/[challengeVersionId]");
export default async function LabChallengePage({ params }: { params: Promise<{ challengeVersionId: string }> }) { const { challengeVersionId } = await params; return <LabChallengeScreen challengeVersionId={challengeVersionId} />; }
