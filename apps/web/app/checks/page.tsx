import { ChecksScreen } from "../../components/screens/checks-screen";
import { parsePullRequestOffset } from "../../lib/gitea-checks";
import { pageMetadata } from "../../lib/page-titles";

export const metadata = pageMetadata("/checks");

export default async function Page({ searchParams }: PageProps<"/checks">) {
  return <ChecksScreen offset={parsePullRequestOffset((await searchParams).offset)} />;
}
