import { PolicyEvaluationScreen } from "../../../components/screens/policy-evaluation-screen";
import { readPolicyEvaluationSelector } from "../../../lib/policy";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/policy-evaluations/[evaluationId]");

export default async function Page({ params, searchParams }: PageProps<"/policy-evaluations/[evaluationId]">) {
  const [{ evaluationId }, search] = await Promise.all([params, searchParams]);
  const expectedDigest = readPolicyEvaluationSelector(search.evaluationDigest);
  return <PolicyEvaluationScreen key={JSON.stringify([evaluationId, expectedDigest === undefined ? "legacy" : expectedDigest])}
    evaluationId={evaluationId} expectedDigest={expectedDigest} />;
}
