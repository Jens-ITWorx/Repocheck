/** Paged curator catalogue, separate from bounded agent retrieval and legacy lists. */
import { isUuid, readLessonList, type LessonSummary } from './lessons.ts';

export type LessonCatalogueScope = 'all' | 'organisation' | 'project';
export interface LessonCatalogueSelection { scope: LessonCatalogueScope; projectId: string | null }
export interface LessonCataloguePage extends LessonCatalogueSelection {
  items: (LessonSummary & { projectId: string | null })[]; nextCursor: string | null;
}
const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value: Record<string, unknown>, keys: string[]) => JSON.stringify(Object.keys(value).sort()) === JSON.stringify(keys.sort());
const uuid = (value: unknown): value is string => typeof value === 'string' && value.length === 36 && isUuid(value);
const cursor = (value: unknown): value is string => typeof value === 'string' && value.length > 0 && value.length <= 4096 && !/[\u0000-\u001f\u007f]/.test(value) && value.isWellFormed();

export function lessonCataloguePath(selection: LessonCatalogueSelection, after: string | null): string | null {
  if (!['all', 'organisation', 'project'].includes(selection.scope) || (selection.scope === 'project' ? !uuid(selection.projectId) : selection.projectId !== null) || after !== null && !cursor(after)) return null;
  const query = new URLSearchParams({ scope: selection.scope, limit: '25' });
  if (selection.projectId) query.set('projectId', selection.projectId);
  if (after !== null) query.set('cursor', after);
  return `/api/v1/lessons/catalogue?${query}`;
}

export function readLessonCatalogue(value: unknown, organisationId: string, selection: LessonCatalogueSelection, after: string | null): LessonCataloguePage | null {
  if (!lessonCataloguePath(selection, after) || !object(value) || !exact(value, ['schemaVersion', 'organisationId', 'scope', 'projectId', 'items', 'nextCursor']) || value.schemaVersion !== 'lesson-catalogue-page-v1' || value.organisationId !== organisationId || value.scope !== selection.scope || value.projectId !== selection.projectId || !Array.isArray(value.items) || value.items.length > 25 || !(value.nextCursor === null || cursor(value.nextCursor)) || value.nextCursor !== null && (value.nextCursor === after || value.items.length !== 25)) return null;
  const items = readLessonList({ items: value.items }); if (!items) return null;
  const ids = new Set<string>(), keys = new Set<string>();
  const result: LessonCataloguePage['items'] = [];
  for (let index = 0; index < items.length; index++) {
    const item = items[index], raw = value.items[index];
    if (!object(raw) || !uuid(item.lessonId) || item.key.length > 64 || /[\u0000-\u001f\u007f]/.test(item.key) || !exact(raw, ['lessonId', 'key', 'scope', 'projectId', 'title', 'appliesTo', 'activeVersion', 'latestVersion', 'latestStatus', 'pendingReview']) || !(raw.projectId === null || uuid(raw.projectId)) || (item.scope === 'organisation') !== (raw.projectId === null) || item.latestVersion < 1 || item.activeVersion !== null && (item.activeVersion < 1 || item.activeVersion > item.latestVersion) || ids.has(item.lessonId) || keys.has(item.key) || index > 0 && items[index - 1].key >= item.key) return null;
    if (selection.scope === 'organisation' && raw.projectId !== null || selection.scope === 'project' && raw.projectId !== null && raw.projectId !== selection.projectId) return null;
    ids.add(item.lessonId); keys.add(item.key); result.push({ ...item, projectId: raw.projectId });
  }
  return { ...selection, items: result, nextCursor: value.nextCursor };
}
