import { ProjectScreen } from "../../../components/screens/project-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/projects/[projectId]");

export default async function Page({ params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params;
  return <ProjectScreen projectId={projectId} />;
}
