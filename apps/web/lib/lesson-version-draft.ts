/** A new immutable proposal preserves every supported field of its reviewed base. */
import { isUuid, parseTags, validKey, type LessonDetail, type LessonVersion, type Confidence } from './lessons.ts';

export const LESSON_EVIDENCE_KINDS = ['finding', 'remediation', 'policy_evaluation', 'scan'] as const;
export interface LessonVersionDraft {
  title: string; problem: string; instruction: string; tags: string; confidence: Confidence;
  exceptions: string[]; evidence: { kind: string; id: string }[]; contradicts: string;
}
const contentText = (value: string, limit: number) => value.trim().length > 0 && [...value.trim()].length <= limit && value.isWellFormed() && !/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/.test(value);

export function lessonVersionDraft(base: LessonVersion): LessonVersionDraft {
  return { title: base.title, problem: base.problem, instruction: base.instruction, tags: base.appliesTo.join(', '), confidence: base.confidence, exceptions: [...base.exceptions], evidence: base.evidence.map(ref => ({ ...ref })), contradicts: base.contradicts.join(', ') };
}

/** Validation never silently drops evidence, exceptions or contradictions. */
export function lessonVersionBody(expectedVersion: number, draft: LessonVersionDraft): Record<string, unknown> | null {
  const appliesTo = parseTags(draft.tags), contradicts = [...new Set(draft.contradicts.split(/[,\s]+/).filter(Boolean))].sort();
  if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1 || !contentText(draft.title, 120) || !contentText(draft.problem, 2000) || !contentText(draft.instruction, 1000) || !appliesTo || !['low', 'medium', 'high'].includes(draft.confidence) || draft.exceptions.length > 5 || !draft.exceptions.every(value => contentText(value, 300)) || draft.evidence.length > 20 || !draft.evidence.every(ref => LESSON_EVIDENCE_KINDS.includes(ref.kind as typeof LESSON_EVIDENCE_KINDS[number]) && ref.id.length === 36 && isUuid(ref.id)) || contradicts.length > 10 || !contradicts.every(validKey)) return null;
  return { schemaVersion: 'lesson-version-v1', expectedVersion, content: { title: draft.title.trim(), problem: draft.problem.trim(), instruction: draft.instruction.trim(), appliesTo, confidence: draft.confidence, exceptions: draft.exceptions.map(value => value.trim()), evidence: draft.evidence.map(ref => ({ ...ref })), contradicts } };
}

/** Compare-and-swap always uses the latest server version, even when copying an older base. */
export function latestLessonVersion(lesson: LessonDetail): LessonVersion | null {
  if (!lesson.versions.length || lesson.versions.some(version => version.status === 'proposed')) return null;
  return lesson.versions.reduce((latest, version) => version.version > latest.version ? version : latest);
}
