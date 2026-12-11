import { CheckScreen } from "../../../components/screens/check-screen";
import { parsePullRequestOffset } from "../../../lib/gitea-checks";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/checks/[checkId]");

export default async function Page({ params, searchParams }: PageProps<"/checks/[checkId]">) {
  const [{ checkId }, { offset }] = await Promise.all([params, searchParams]);
  return <CheckScreen checkId={checkId} offset={parsePullRequestOffset(offset)} />;
}
