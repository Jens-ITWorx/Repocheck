import { LessonScreen } from "../../../components/screens/lesson-screen";
import { pageMetadata } from "../../../lib/page-titles";

export const metadata = pageMetadata("/lessons/[lessonId]");

export default async function Page({ params }: { params: Promise<{ lessonId: string }> }) {
  const { lessonId } = await params;
  return <LessonScreen lessonId={lessonId} />;
}
