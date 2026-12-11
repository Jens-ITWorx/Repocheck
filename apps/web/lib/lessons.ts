/** Curated lessons (L01): strict readers and request bodies. A lesson is never shown as policy. */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KEY = /^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$/;
const TAG = /^[a-z0-9][a-z0-9.+_-]{0,39}$/;
const MAX_LESSON_VERSION = 2_147_483_647;

export type LessonStatus = 'proposed' | 'active' | 'rejected' | 'superseded' | 'deprecated';
export type Confidence = 'low' | 'medium' | 'high';
const STATUSES = ['proposed', 'active', 'rejected', 'superseded', 'deprecated'] as const;
const CONFIDENCES = ['low', 'medium', 'high'] as const;
export const DEPRECATION_REASONS = ['practice_changed', 'incorrect', 'temporary_workaround', 'superseded_by_policy'] as const;

export interface LessonSummary {
  lessonId: string;
  key: string;
  scope: 'organisation' | 'project';
  title: string;
  appliesTo: string[];
  activeVersion: number | null;
  latestVersion: number;
  latestStatus: LessonStatus;
  pendingReview: boolean;
}

export interface LessonVersion {
  version: number;
  status: LessonStatus;
  title: string;
  problem: string;
  instruction: string;
  appliesTo: string[];
  exceptions: string[];
  evidence: { kind: string; id: string }[];
  contradicts: string[];
  confidence: Confidence;
  authorUserId: string;
  reviewedByUserId: string | null;
  createdAt: string;
  statusChangedAt: string;
  uses: number;
  feedback: Record<string, number>;
}

export const FEEDBACK_KINDS = ['relevant', 'irrelevant', 'ambiguous', 'conflict', 'false_positive'] as const;
export const DISMISS_REASONS = ['false_positive', 'not_generalisable', 'temporary_workaround', 'duplicate', 'contradicts_policy'] as const;
export const FLAG_TEXT: Readonly<Record<string, string>> = {
  regressed_after_fix: 'A verified fix later regressed',
  workaround_common: 'Accepted-risk exceptions are as common as fixes',
};

export interface LessonCandidate {
  candidateId: string;
  patternKey: string;
  confidence: Confidence;
  flags: string[];
  signals: { findings: number; repositories: number; verifiedFixes: number; agentVerifiedFixes: number; regressedAfterFix: number; falsePositiveExceptions: number };
  suggestion: { title: string; problem: string; instruction: string; suggestedTags: string[] };
  evidenceCount: number;
}

export interface LessonDetail {
  lessonId: string;
  key: string;
  scope: 'organisation' | 'project';
  projectId: string | null;
  activeVersion: number | null;
  versions: LessonVersion[];
}

export interface RetrievedLesson {
  key: string;
  version: number;
  title: string;
  scope: 'organisation' | 'project';
  matchedTags: string[];
  matchedBy: ('tags' | 'meaning')[];
  similarity: number | null;
  instruction: string;
  exceptions: string[];
  evidenceCount: number;
  confidence: Confidence;
  conflictsWith: string[];
}

export type SemanticStatus = 'used' | 'unavailable' | 'not_requested';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value);
}

function tags(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= 20 && value.every((tag) => typeof tag === 'string' && TAG.test(tag));
}

function keys(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= 10 && value.every((key) => typeof key === 'string' && KEY.test(key));
}

function scope(value: unknown): value is 'organisation' | 'project' {
  return value === 'organisation' || value === 'project';
}

export function readLessonList(value: unknown): LessonSummary[] | null {
  if (!isRecord(value) || !Array.isArray(value.items)) return null;
  const items: LessonSummary[] = [];
  for (const raw of value.items) {
    if (!isRecord(raw) || typeof raw.lessonId !== 'string' || !UUID.test(raw.lessonId) || typeof raw.key !== 'string' || !KEY.test(raw.key)) return null;
    if (!scope(raw.scope) || !text(raw.title, 120) || !tags(raw.appliesTo) || !count(raw.latestVersion) || !oneOf(raw.latestStatus, STATUSES)) return null;
    if (!(raw.activeVersion === null || count(raw.activeVersion)) || typeof raw.pendingReview !== 'boolean') return null;
    if (raw.pendingReview !== (raw.latestStatus === 'proposed')) return null;
    items.push({
      lessonId: raw.lessonId, key: raw.key, scope: raw.scope, title: raw.title, appliesTo: raw.appliesTo,
      activeVersion: raw.activeVersion, latestVersion: raw.latestVersion, latestStatus: raw.latestStatus, pendingReview: raw.pendingReview,
    });
  }
  return items;
}

function readVersion(raw: unknown): LessonVersion | null {
  if (!isRecord(raw) || !count(raw.version) || raw.version < 1 || !oneOf(raw.status, STATUSES) || !text(raw.title, 120)) return null;
  if (!text(raw.problem, 2000) || !text(raw.instruction, 1000) || !tags(raw.appliesTo) || !keys(raw.contradicts) || !oneOf(raw.confidence, CONFIDENCES)) return null;
  if (!Array.isArray(raw.exceptions) || !raw.exceptions.every((item) => text(item, 300))) return null;
  if (!Array.isArray(raw.evidence) || !raw.evidence.every((item) => isRecord(item) && text(item.kind, 32) && typeof item.id === 'string' && UUID.test(item.id))) return null;
  if (typeof raw.authorUserId !== 'string' || !UUID.test(raw.authorUserId) || !(raw.reviewedByUserId === null || (typeof raw.reviewedByUserId === 'string' && UUID.test(raw.reviewedByUserId)))) return null;
  // Reviewed states carry a reviewer different from the author; proposals carry none.
  if ((raw.status === 'proposed') !== (raw.reviewedByUserId === null) || raw.reviewedByUserId === raw.authorUserId) return null;
  if (!text(raw.createdAt, 64) || !text(raw.statusChangedAt, 64) || !count(raw.uses)) return null;
  const feedback = raw.feedback ?? {};
  if (!isRecord(feedback) || !Object.entries(feedback).every(([kind, value]) => (FEEDBACK_KINDS as readonly string[]).includes(kind) && count(value))) return null;
  return {
    version: raw.version, status: raw.status, title: raw.title, problem: raw.problem, instruction: raw.instruction, appliesTo: raw.appliesTo,
    exceptions: raw.exceptions as string[], evidence: raw.evidence as { kind: string; id: string }[], contradicts: raw.contradicts,
    confidence: raw.confidence, authorUserId: raw.authorUserId, reviewedByUserId: raw.reviewedByUserId, createdAt: raw.createdAt,
    statusChangedAt: raw.statusChangedAt, uses: raw.uses, feedback: feedback as Record<string, number>,
  };
}

type LessonIdentity = Pick<LessonDetail, 'lessonId' | 'key' | 'scope' | 'projectId'>;

function readLessonIdentity(value: unknown, lessonId: string): LessonIdentity | null {
  if (!isRecord(value) || value.lessonId !== lessonId || typeof value.key !== 'string' || !KEY.test(value.key) || !scope(value.scope)) return null;
  if (!(value.projectId === null || (typeof value.projectId === 'string' && UUID.test(value.projectId))) || (value.scope === 'organisation') !== (value.projectId === null)) return null;
  return { lessonId, key: value.key, scope: value.scope, projectId: value.projectId };
}

export function readLesson(value: unknown, lessonId: string): LessonDetail | null {
  const identity = readLessonIdentity(value, lessonId);
  if (!identity || !isRecord(value) || !Array.isArray(value.versions) || value.versions.length === 0) return null;
  const versions = value.versions.map(readVersion);
  if (versions.some((item) => item === null)) return null;
  const checked = versions as LessonVersion[];
  if (checked.some((version, index) => index > 0 && version.version <= checked[index - 1].version) || checked.filter(version => version.status === 'proposed').length > 1) return null;
  const active = checked.filter((item) => item.status === 'active');
  if (active.length > 1 || (value.activeVersion ?? null) !== (active[0]?.version ?? null)) return null;
  return { ...identity, activeVersion: active[0]?.version ?? null, versions: checked };
}

export function readLessonVersionDetail(value: unknown, lessonId: string, requestedVersion: number): (LessonIdentity & { version: LessonVersion }) | null {
  if (!isRecord(value) || value.schemaVersion !== 'lesson-version-detail-v1') return null;
  const identity = readLessonIdentity(value, lessonId);
  const version = readVersion(value.version);
  return identity && version?.version === requestedVersion ? { ...identity, version } : null;
}

export function readLessonVersionSelection(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('version');
  if (values.length === 0) return { version: null, invalid: false };
  const version = Number(values[0]);
  if (values.length !== 1 || !Number.isSafeInteger(version) || version < 1 || version > MAX_LESSON_VERSION || String(version) !== values[0]) {
    return { version: null, invalid: true };
  }
  return { version, invalid: false };
}

export function lessonVersionPage(lessonId: string, version: number): string | null {
  if (lessonId.length !== 36 || !UUID.test(lessonId) || !count(version) || version < 1 || version > MAX_LESSON_VERSION) return null;
  return `/lessons/${lessonId}?${new URLSearchParams({ version: String(version) })}`;
}

const VERSION_TASK_PAGE_SIZE = 25;
const ATTRIBUTED_PURPOSES = ['task_preparation', 'agent_request'] as const;

interface LessonVersionTask {
  taskId: string;
  findingId: string;
  createdAt: string;
  purposes: (typeof ATTRIBUTED_PURPOSES)[number][];
}

export function readLessonVersionTaskPage(value: unknown, lessonId: string, version: number, before: string | null) {
  if (!isRecord(value) || value.schemaVersion !== 'lesson-version-tasks-v1' || value.lessonId !== lessonId ||
      value.version !== version || value.before !== before || !Array.isArray(value.items) || value.items.length > VERSION_TASK_PAGE_SIZE) return null;
  const items: LessonVersionTask[] = [];
  const seen = new Set<string>();
  for (const raw of value.items) {
    if (!isRecord(raw) || typeof raw.taskId !== 'string' || raw.taskId.length !== 36 || !UUID.test(raw.taskId) ||
        typeof raw.findingId !== 'string' || raw.findingId.length !== 36 || !UUID.test(raw.findingId) ||
        raw.taskId === before || seen.has(raw.taskId) || typeof raw.createdAt !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(raw.createdAt) || !Number.isFinite(Date.parse(raw.createdAt)) ||
        !Array.isArray(raw.purposes) || raw.purposes.length === 0 || raw.purposes.length > ATTRIBUTED_PURPOSES.length ||
        !raw.purposes.every(purpose => oneOf(purpose, ATTRIBUTED_PURPOSES)) || new Set(raw.purposes).size !== raw.purposes.length) return null;
    const previous = items.at(-1);
    if (previous && (raw.createdAt > previous.createdAt || (raw.createdAt === previous.createdAt && raw.taskId >= previous.taskId))) return null;
    items.push({ taskId: raw.taskId, findingId: raw.findingId, createdAt: raw.createdAt, purposes: raw.purposes });
    seen.add(raw.taskId);
  }
  const nextBefore = value.nextBefore;
  if (nextBefore !== null && (typeof nextBefore !== 'string' || items.length !== VERSION_TASK_PAGE_SIZE || nextBefore !== items.at(-1)?.taskId)) return null;
  return { items, nextBefore };
}

export function readRetrieval(value: unknown): { lessons: RetrievedLesson[]; truncated: boolean; semantic: SemanticStatus } | null {
  if (!isRecord(value) || value.schemaVersion !== 'lesson-context-v1' || value.category !== 'recommended_lesson' || typeof value.truncated !== 'boolean') return null;
  if (!Array.isArray(value.lessons)) return null;
  const semantic = isRecord(value.semantic) ? value.semantic.status : 'not_requested';
  if (semantic !== 'used' && semantic !== 'unavailable' && semantic !== 'not_requested') return null;
  const lessons: RetrievedLesson[] = [];
  for (const raw of value.lessons) {
    if (!isRecord(raw) || typeof raw.key !== 'string' || !KEY.test(raw.key) || !count(raw.version) || !text(raw.title, 120) || !scope(raw.scope)) return null;
    // Every lesson says why it was returned: tags it matched, its meaning, or both.
    const matchedBy = raw.matchedBy ?? ['tags'];
    const similarity = raw.similarity ?? null;
    if (!Array.isArray(matchedBy) || matchedBy.length === 0 || !matchedBy.every((item) => item === 'tags' || item === 'meaning')) return null;
    if (!(similarity === null || (typeof similarity === 'number' && similarity >= -1 && similarity <= 1))) return null;
    if (!tags(raw.matchedTags) || (raw.matchedTags.length > 0) !== matchedBy.includes('tags')) return null;
    if (matchedBy.includes('meaning') && (similarity === null || semantic !== 'used')) return null;
    if (!text(raw.instruction, 1000) || !count(raw.evidenceCount) || raw.evidenceCount < 1) return null;
    if (!oneOf(raw.confidence, CONFIDENCES) || !keys(raw.conflictsWith) || !Array.isArray(raw.exceptions)) return null;
    lessons.push({
      key: raw.key, version: raw.version, title: raw.title, scope: raw.scope, matchedTags: raw.matchedTags,
      matchedBy: matchedBy as RetrievedLesson['matchedBy'], similarity: similarity as number | null, instruction: raw.instruction,
      exceptions: raw.exceptions as string[], evidenceCount: raw.evidenceCount, confidence: raw.confidence, conflictsWith: raw.conflictsWith,
    });
  }
  return { lessons, truncated: value.truncated, semantic };
}

export function readCandidates(value: unknown): LessonCandidate[] | null {
  if (!isRecord(value) || !Array.isArray(value.items)) return null;
  const items: LessonCandidate[] = [];
  for (const raw of value.items) {
    if (!isRecord(raw) || typeof raw.candidateId !== 'string' || !UUID.test(raw.candidateId) || !text(raw.patternKey, 160) || raw.status !== 'open') return null;
    if (!oneOf(raw.confidence, CONFIDENCES) || !Array.isArray(raw.flags) || !raw.flags.every((flag) => text(flag, 40))) return null;
    // Flagged candidates are never offered above low confidence.
    if (raw.flags.length > 0 && raw.confidence !== 'low') return null;
    const signals = raw.signals;
    const suggestion = raw.suggestion;
    if (!isRecord(signals) || !['findings', 'repositories', 'verifiedFixes', 'agentVerifiedFixes', 'regressedAfterFix', 'falsePositiveExceptions'].every((key) => count(signals[key]))) return null;
    if ((signals.verifiedFixes as number) + (signals.agentVerifiedFixes as number) < 1) return null;
    if (!isRecord(suggestion) || !text(suggestion.title, 120) || !text(suggestion.problem, 2000) || !text(suggestion.instruction, 1000) || !tags(suggestion.suggestedTags)) return null;
    if (!Array.isArray(raw.evidence) || raw.evidence.length === 0) return null;
    items.push({
      candidateId: raw.candidateId, patternKey: raw.patternKey, confidence: raw.confidence, flags: raw.flags as string[],
      signals: signals as LessonCandidate['signals'],
      suggestion: { title: suggestion.title, problem: suggestion.problem, instruction: suggestion.instruction, suggestedTags: suggestion.suggestedTags },
      evidenceCount: raw.evidence.length,
    });
  }
  return items;
}

export const OUTCOME_CAVEATS = [
  'not_causal', 'selection_not_randomised', 'small_sample', 'attribution_incomplete',
  'lesson_version_changed', 'short_window', 'recurrence_not_measurable',
] as const;
export const CAVEAT_TEXT: Readonly<Record<(typeof OUTCOME_CAVEATS)[number], string>> = {
  not_causal: 'These figures describe what happened alongside the lesson; they do not show that it caused anything.',
  selection_not_randomised: 'Tasks were not randomly assigned, so tasks with and without the lesson are not comparable.',
  small_sample: 'Fewer than 10 observations: read the counts, not a trend.',
  attribution_incomplete: 'Some uses are not tied to a task, or tasks have no started attribution or verified outcome yet.',
  lesson_version_changed: 'More than one version of the lesson was served.',
  short_window: 'The lesson has been active for less than 30 days.',
  recurrence_not_measurable: 'Recurrence cannot be measured: the lesson has no rule pattern or was never active.',
};
const RESULTS = ['fixed', 'not_fixed', 'inconclusive'] as const;
const PURPOSES = ['task_preparation', 'agent_request'] as const;

export interface OutcomeAttribution { provider: string; model: string; harness: string; harnessVersion: string | null }
export interface OutcomeGroup { provider: string; model: string; harness: string; tasks: number; fixed: number; notFixed: number; inconclusive: number; noOutcome: number; smallSample: boolean }
export interface VersionOutcomes {
  version: number; status: LessonStatus; activatedAt: string | null;
  uses: { total: number; taskPreparation: number; agentRequest: number; unattributedUser: number; unattributedService: number };
  tasks: { total: number; notStarted: number; fixed: number; notFixed: number; inconclusive: number; noOutcome: number; patternReintroduced: number; smallSample: boolean };
  byAttribution: OutcomeGroup[]; groupsTruncated: boolean;
}
export interface OutcomeTask {
  taskId: string; findingId: string; version: number; purpose: (typeof PURPOSES)[number]; createdAt: string;
  result: (typeof RESULTS)[number] | null; patternReintroduced: boolean | null; attribution: OutcomeAttribution | null;
}
export type Recurrence =
  | { status: 'not_measurable'; reason: 'no_pattern' | 'never_active' }
  | { status: 'measured'; activatedAt: string; windowDays: number; windowStart: string; windowEnd: string; smallSample: boolean;
      before: { newFindings: number; regressions: number }; after: { newFindings: number; regressions: number } };
export interface LessonOutcomes {
  notice: string; patterns: { patternKey: string; source: 'candidate' | 'evidence' }[]; versions: VersionOutcomes[];
  recurrence: Recurrence; tasks: OutcomeTask[]; tasksTruncated: boolean; caveats: (typeof OUTCOME_CAVEATS)[number][];
}

function counts<K extends string>(value: unknown, names: readonly K[]): value is Record<K, number> {
  return isRecord(value) && names.every((name) => count(value[name]));
}

function label(value: unknown): value is string {
  return text(value, 128);
}

function readWindow(value: unknown): value is { newFindings: number; regressions: number } {
  return counts(value, ['newFindings', 'regressions'] as const);
}

function readRecurrence(value: unknown): Recurrence | null {
  if (!isRecord(value)) return null;
  if (value.status === 'not_measurable') {
    return value.reason === 'no_pattern' || value.reason === 'never_active' ? { status: 'not_measurable', reason: value.reason } : null;
  }
  if (value.status !== 'measured' || !text(value.activatedAt, 64) || !count(value.windowDays) || value.windowDays > 90 || typeof value.smallSample !== 'boolean') return null;
  if (!readWindow(value.before) || !readWindow(value.after) || !text(value.windowStart, 64) || !text(value.windowEnd, 64)) return null;
  return {
    status: 'measured', activatedAt: value.activatedAt, windowDays: value.windowDays, windowStart: value.windowStart, windowEnd: value.windowEnd,
    smallSample: value.smallSample, before: value.before, after: value.after,
  };
}

function readGroup(raw: unknown): OutcomeGroup | null {
  if (!isRecord(raw)) return null;
  const { provider, model, harness, smallSample } = raw;
  if (!label(provider) || !label(model) || !label(harness) || typeof smallSample !== 'boolean') return null;
  if (!counts(raw, ['tasks', 'fixed', 'notFixed', 'inconclusive', 'noOutcome'] as const)) return null;
  if (raw.fixed + raw.notFixed + raw.inconclusive + raw.noOutcome !== raw.tasks || smallSample !== (raw.tasks < 10)) return null;
  return { provider, model, harness, tasks: raw.tasks, fixed: raw.fixed, notFixed: raw.notFixed, inconclusive: raw.inconclusive, noOutcome: raw.noOutcome, smallSample };
}

function readVersionOutcomes(raw: unknown): VersionOutcomes | null {
  if (!isRecord(raw) || !count(raw.version) || raw.version < 1 || !oneOf(raw.status, STATUSES) || !(raw.activatedAt === null || text(raw.activatedAt, 64))) return null;
  const uses = raw.uses;
  const tasks = raw.tasks;
  if (!counts(uses, ['total', 'taskPreparation', 'agentRequest', 'unattributedUser', 'unattributedService'] as const)) return null;
  if (uses.taskPreparation + uses.agentRequest + uses.unattributedUser + uses.unattributedService !== uses.total) return null;
  if (!counts(tasks, ['total', 'notStarted', 'fixed', 'notFixed', 'inconclusive', 'noOutcome', 'patternReintroduced'] as const)) return null;
  const smallSample = (tasks as Record<string, unknown>).smallSample;
  if (typeof smallSample !== 'boolean') return null;
  // Each served task has exactly one latest outcome state; reintroductions only come from verified heads.
  if (tasks.fixed + tasks.notFixed + tasks.inconclusive + tasks.noOutcome !== tasks.total || tasks.patternReintroduced > tasks.fixed + tasks.notFixed) return null;
  if (!Array.isArray(raw.byAttribution) || raw.byAttribution.length > 20 || typeof raw.groupsTruncated !== 'boolean') return null;
  const groups = raw.byAttribution.map(readGroup);
  if (groups.some((group) => group === null)) return null;
  return {
    version: raw.version, status: raw.status, activatedAt: raw.activatedAt as string | null,
    uses: { total: uses.total, taskPreparation: uses.taskPreparation, agentRequest: uses.agentRequest, unattributedUser: uses.unattributedUser, unattributedService: uses.unattributedService },
    tasks: {
      total: tasks.total, notStarted: tasks.notStarted, fixed: tasks.fixed, notFixed: tasks.notFixed, inconclusive: tasks.inconclusive,
      noOutcome: tasks.noOutcome, patternReintroduced: tasks.patternReintroduced, smallSample,
    },
    byAttribution: groups as OutcomeGroup[], groupsTruncated: raw.groupsTruncated,
  };
}

function readOutcomeTask(raw: unknown): OutcomeTask | null {
  if (!isRecord(raw) || typeof raw.taskId !== 'string' || !UUID.test(raw.taskId) || typeof raw.findingId !== 'string' || !UUID.test(raw.findingId)) return null;
  if (!count(raw.version) || !oneOf(raw.purpose, PURPOSES) || !text(raw.createdAt, 64) || !(raw.result === null || oneOf(raw.result, RESULTS))) return null;
  if (!(raw.patternReintroduced === null || typeof raw.patternReintroduced === 'boolean')) return null;
  // Without a verified head there is nothing to say about reintroduction.
  if (raw.patternReintroduced !== null && (raw.result === null || raw.result === 'inconclusive')) return null;
  let attribution: OutcomeAttribution | null = null;
  if (raw.attribution !== null) {
    const value = raw.attribution;
    if (!isRecord(value) || !label(value.provider) || !label(value.model) || !label(value.harness) || !(value.harnessVersion === null || label(value.harnessVersion))) return null;
    attribution = { provider: value.provider, model: value.model, harness: value.harness, harnessVersion: value.harnessVersion as string | null };
  }
  return {
    taskId: raw.taskId, findingId: raw.findingId, version: raw.version, purpose: raw.purpose, createdAt: raw.createdAt,
    result: raw.result as OutcomeTask['result'], patternReintroduced: raw.patternReintroduced as boolean | null, attribution,
  };
}

export function readOutcomes(value: unknown, lessonId: string): LessonOutcomes | null {
  if (!isRecord(value) || value.schemaVersion !== 'lesson-outcomes-v1' || value.lessonId !== lessonId || value.interpretation !== 'descriptive') return null;
  // Production figures never claim prevention, and they always say they are not causal.
  if (value.prevented !== null || !text(value.notice, 600) || !Array.isArray(value.caveats)) return null;
  if (!value.caveats.every((item) => oneOf(item, OUTCOME_CAVEATS)) || !value.caveats.includes('not_causal') || !value.caveats.includes('selection_not_randomised')) return null;
  if (!Array.isArray(value.patterns) || !value.patterns.every((item) => isRecord(item) && text(item.patternKey, 160) && (item.source === 'candidate' || item.source === 'evidence'))) return null;
  const recurrence = readRecurrence(value.recurrence);
  if (!recurrence) return null;
  // Measured recurrence needs a pattern; a missing pattern is always reported as such.
  if (recurrence.status === 'measured' && value.patterns.length === 0) return null;
  if (recurrence.status === 'not_measurable' && (recurrence.reason === 'no_pattern') !== (value.patterns.length === 0)) return null;
  if (!Array.isArray(value.versions) || !Array.isArray(value.tasks) || value.tasks.length > 50 || typeof value.tasksTruncated !== 'boolean') return null;
  const versions = value.versions.map(readVersionOutcomes);
  const tasks = value.tasks.map(readOutcomeTask);
  if (versions.some((item) => item === null) || tasks.some((item) => item === null)) return null;
  return {
    notice: value.notice, patterns: value.patterns as LessonOutcomes['patterns'], versions: versions as VersionOutcomes[], recurrence,
    tasks: tasks as OutcomeTask[], tasksTruncated: value.tasksTruncated, caveats: value.caveats as LessonOutcomes['caveats'],
  };
}

const SCENE_NODE_KINDS = ['finding', 'lesson', 'agent_run'] as const;
const SCENE_EDGE_KINDS = ['derived_from', 'supersedes', 'supplied_to', 'remediates'] as const;
const SCENE_CLUSTERS = ['cluster:history', 'cluster:knowledge', 'cluster:uses'] as const;
const SCENE_STATES = ['normal', 'active', 'verifying', 'verified', 'warning', 'resolved', 'historical'] as const;

export interface ConvergenceNode {
  id: string; kind: (typeof SCENE_NODE_KINDS)[number]; label: string; clusterId: (typeof SCENE_CLUSTERS)[number];
  semanticState: (typeof SCENE_STATES)[number]; detailHref: string | null; flags: string[];
}
export interface ConvergenceEdge { source: string; target: string; kind: (typeof SCENE_EDGE_KINDS)[number] }
export interface ConvergenceScene { nodes: ConvergenceNode[]; edges: ConvergenceEdge[]; partial: boolean }

// Only in-app detail pages; a scene can never point the browser elsewhere.
const HREF = /^\/(?:findings|lessons)\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function readConvergence(value: unknown, lessonId: string): ConvergenceScene | null {
  if (!isRecord(value) || value.schemaVersion !== '1' || value.sceneType !== 'learning_convergence' || value.sceneId !== `learning_convergence:${lessonId}`) return null;
  if (!Array.isArray(value.nodes) || value.nodes.length > 200 || !Array.isArray(value.edges) || value.edges.length > 1000 || !isRecord(value.summary)) return null;
  const nodes: ConvergenceNode[] = [];
  for (const raw of value.nodes) {
    if (!isRecord(raw) || !text(raw.id, 200) || !oneOf(raw.kind, SCENE_NODE_KINDS) || !text(raw.label, 160) || !oneOf(raw.clusterId, SCENE_CLUSTERS)) return null;
    if (!oneOf(raw.semanticState, SCENE_STATES) || !(raw.detailHref === null || (typeof raw.detailHref === 'string' && HREF.test(raw.detailHref)))) return null;
    if (!Array.isArray(raw.flags) || raw.flags.length > 10 || !raw.flags.every((flag) => text(flag, 40))) return null;
    nodes.push({ id: raw.id, kind: raw.kind, label: raw.label, clusterId: raw.clusterId, semanticState: raw.semanticState, detailHref: raw.detailHref as string | null, flags: raw.flags as string[] });
  }
  const ids = new Set(nodes.map((node) => node.id));
  if (ids.size !== nodes.length) return null;
  const edges: ConvergenceEdge[] = [];
  for (const raw of value.edges) {
    if (!isRecord(raw) || typeof raw.source !== 'string' || typeof raw.target !== 'string' || !oneOf(raw.kind, SCENE_EDGE_KINDS)) return null;
    // A relationship to an entity that is not in the scene is not a verified relationship.
    if (!ids.has(raw.source) || !ids.has(raw.target)) return null;
    edges.push({ source: raw.source, target: raw.target, kind: raw.kind });
  }
  if (typeof value.summary.partial !== 'boolean' || value.summary.loadedNodeCount !== nodes.length || value.summary.loadedEdgeCount !== edges.length) return null;
  return { nodes, edges, partial: value.summary.partial };
}

export function promoteBody(key: string, appliesTo: string[]): Record<string, unknown> {
  return { schemaVersion: 'lesson-candidate-promote-v1', key, appliesTo };
}

export function dismissBody(reason: (typeof DISMISS_REASONS)[number]): Record<string, unknown> {
  return { schemaVersion: 'lesson-candidate-dismiss-v1', reason };
}

export function generateBody(): Record<string, unknown> {
  return { schemaVersion: 'lesson-candidate-generate-v1' };
}

export function parseTags(input: string): string[] | null {
  const values = [...new Set(input.split(/[,\s]+/).map((tag) => tag.trim().toLowerCase()).filter(Boolean))].sort();
  return values.length > 0 && values.length <= 20 && values.every((tag) => TAG.test(tag)) ? values : null;
}

export function validKey(value: string): boolean {
  return KEY.test(value) && value.length <= 64;
}

export function searchBody(tagList: string[], query: string | null = null, projectId: string | null = null): Record<string, unknown> {
  const text = query?.replace(/\s+/g, ' ').trim().slice(0, 500) || null;
  return { ...(text ? { schemaVersion: 'lesson-search-v1', tags: tagList, query: text, limit: 10 } : { schemaVersion: 'lesson-search-v1', tags: tagList, limit: 10 }), ...(projectId === null ? {} : { projectId }) };
}

export interface LessonDraft {
  title: string;
  problem: string;
  instruction: string;
  appliesTo: string[];
  findingId: string | null;
  confidence: Confidence;
}

function contentBody(draft: LessonDraft): Record<string, unknown> {
  return {
    title: draft.title.trim(), problem: draft.problem.trim(), instruction: draft.instruction.trim(), appliesTo: draft.appliesTo,
    evidence: draft.findingId ? [{ kind: 'finding', id: draft.findingId }] : [], confidence: draft.confidence,
  };
}

export function createBody(key: string, draft: LessonDraft, projectId: string | null = null): Record<string, unknown> {
  return { schemaVersion: 'lesson-create-v1', key, content: contentBody(draft), ...(projectId === null ? {} : { projectId }) };
}

export function reviewBody(version: number, approve: boolean): Record<string, unknown> {
  return { schemaVersion: 'lesson-review-v1', version, decision: approve ? 'approve' : 'reject' };
}

export function deprecateBody(reason: (typeof DEPRECATION_REASONS)[number]): Record<string, unknown> {
  return { schemaVersion: 'lesson-deprecate-v1', reason };
}

export function canCurate(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && (role === 'security_analyst' || role === 'administrator');
}

export function isUuid(value: string): boolean {
  return UUID.test(value);
}
