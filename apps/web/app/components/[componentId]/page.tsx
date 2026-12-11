import { ComponentScreen } from "../../../components/screens/component-screen";
import { readComponentImpactSelection } from "../../../lib/nexus-component";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/components/[componentId]");

export default async function Page({ params, searchParams }: PageProps<"/components/[componentId]">) {
  const [{ componentId }, search] = await Promise.all([params, searchParams]);
  return <ComponentScreen selection={readComponentImpactSelection(componentId, search)} />;
}
