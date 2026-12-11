import assert from 'node:assert/strict';
import test from 'node:test';
import { lessonVersionBody, lessonVersionDraft, latestLessonVersion } from '../lib/lesson-version-draft.ts';
import { readLesson, type LessonVersion, type LessonDetail } from '../lib/lessons.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const base: LessonVersion = { version: 2, status: 'active', title: 'Reviewed recommendation', problem: 'Problem', instruction: 'Do the safe thing', appliesTo: ['docker', 'python'], exceptions: ['Preserve this\nmultiline exception', 'A second exception'], evidence: [{ kind: 'scan', id: id(1) }, { kind: 'remediation', id: id(2) }, { kind: 'finding', id: id(3) }, { kind: 'policy_evaluation', id: id(4) }], contradicts: ['SEC-OLD-001'], confidence: 'medium', authorUserId: id(5), reviewedByUserId: id(6), createdAt: '2026-11-17T12:00:00.000000Z', statusChangedAt: '2026-11-17T12:00:00.000000Z', uses: 3, feedback: {} };
const detail = (): LessonDetail => ({ lessonId: id(7), key: 'SEC-REVISION-001', projectId: null, scope: 'organisation', activeVersion: 2, versions: [{ ...structuredClone(base), version: 1, status: 'superseded' }, structuredClone(base)] });

test('editing a new proposal preserves every evidence kind, exception and contradiction without mutating history', () => {
  const source = structuredClone(base), draft = lessonVersionDraft(source);
  const request = lessonVersionBody(4, draft); assert.ok(request);
  assert.equal(request.expectedVersion, 4);
  assert.deepEqual(request.content, { title: source.title, problem: source.problem, instruction: source.instruction, appliesTo: source.appliesTo, exceptions: source.exceptions, evidence: source.evidence, contradicts: source.contradicts, confidence: source.confidence });
  draft.evidence[0].id = id(9); draft.exceptions[0] = 'Changed';
  assert.deepEqual(source, base);
  const earlier = detail(); earlier.versions.push({ ...structuredClone(base), version: 4, status: 'rejected' });
  assert.equal(latestLessonVersion(earlier)?.version, 4);
  earlier.versions.push({ ...structuredClone(base), version: 5, status: 'proposed', reviewedByUserId: null });
  assert.equal(latestLessonVersion(earlier), null);
});

test('proposal validation refuses dropped/unsupported identity, control characters and bounded-content overflow', () => {
  for (const change of [{ evidence: [{ kind: 'future_kind', id: id(1) }] }, { evidence: [{ kind: 'scan', id: id(1) + '\n' }] }, { exceptions: [''] }, { exceptions: Array(6).fill('Too many') }, { evidence: Array(21).fill({ kind: 'scan', id: id(1) }) }, { contradicts: 'not-a-key' }, { instruction: 'bad\u0000text' }, { title: 'x'.repeat(121) }, { tags: '' }]) assert.equal(lessonVersionBody(2, { ...lessonVersionDraft(base), ...change }), null);
  assert.equal(lessonVersionBody(0, lessonVersionDraft(base)), null);
  // Empty evidence is a valid proposal, never permission to approve it.
  assert.ok(lessonVersionBody(2, { ...lessonVersionDraft(base), evidence: [] }));
});

test('lesson reader rejects ambiguous version order, duplicate versions and wrong project identity', () => {
  const value = detail(); assert.ok(readLesson(value, value.lessonId));
  for (const changed of [{ ...value, versions: [...value.versions].reverse() }, { ...value, versions: [value.versions[0], value.versions[0]] }, { ...value, scope: 'project', projectId: null }, { ...value, scope: 'organisation', projectId: id(9) }]) assert.equal(readLesson(changed, value.lessonId), null);
});
