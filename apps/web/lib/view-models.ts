import type { FindingEventDTO, FindingResolutionProof } from "./types";

export const FINDING_STATES = ["active", "resolved", "historical"] as const;
export const FINDING_SEVERITIES = ["unknown", "low", "medium", "high", "critical"] as const;
export const FINDING_TYPES = ["vulnerability", "misconfiguration", "secret", "license"] as const;
export const FINDING_CHANGES = ["new", "regressed"] as const;
export const RISK_BANDS = ["low", "moderate", "high", "severe", "immediate", "not_evaluated"] as const;
export const WORK_STATUSES = ["untriaged", "triaged", "fix_planned", "remediating", "verifying", "closed"] as const;
export const EXCEPTION_FILTERS = ["effective", "none"] as const;
export const YES_NO_FILTERS = ["true", "false"] as const;
export const FINDING_SORTS = ["firstSeenAt", "lastSeenAt", "severity"] as const;
export const SORT_ORDERS = ["asc", "desc"] as const;
export const FINDING_SEARCH_MAX_LENGTH = 128;
export const MIN_AGE_DAYS_MAX = 3650;
const CONTROL_CHARACTER = /[\p{Cc}\p{Cf}\p{Cs}]/u;
const UUID_VALUE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TRANSITION_VALUE = /^(\d{4}-\d{2}-\d{2})\/(new|resolved|regressed)\/(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z)(?![\s\S])/;

export function readFindingResolutionProof(event: FindingEventDTO, findingId: string): FindingResolutionProof | null {
  const proof = event.resolutionProof;
  if (event.kind !== "resolved" || event.findingId !== findingId || !event.scanId || !event.assessmentId || !proof ||
      ![proof.scanId, proof.evidenceId, proof.assessmentId].every(value => typeof value === "string" && value.length === 36 && UUID_VALUE.test(value)) ||
      proof.scanId === event.scanId || proof.assessmentId === event.assessmentId || typeof proof.reportDigest !== "string" ||
      proof.reportDigest.length !== 71 || !/^sha256:[0-9a-f]{64}$/.test(proof.reportDigest)) return null;
  return proof;
}

export type FindingStateFilter = (typeof FINDING_STATES)[number];
export type FindingSeverityFilter = (typeof FINDING_SEVERITIES)[number];
export type FindingTypeFilter = (typeof FINDING_TYPES)[number];
export type FindingChangeFilter = (typeof FINDING_CHANGES)[number];
export type FindingRiskBandFilter = (typeof RISK_BANDS)[number];
export type YesNoFilter = (typeof YES_NO_FILTERS)[number];
export type FindingSort = (typeof FINDING_SORTS)[number];
export type SortOrder = (typeof SORT_ORDERS)[number];

export type FindingFilterValues = {
  state: FindingStateFilter | "";
  severity: FindingSeverityFilter | "";
  type: FindingTypeFilter | "";
  projectId: string;
  repositoryId: string;
  scanId: string;
  change: FindingChangeFilter | "";
  transition?: string;
  riskBand: FindingRiskBandFilter | "";
  workStatus: (typeof WORK_STATUSES)[number] | "";
  /** "me" stays in URLs and saved views; it becomes the viewer's id only in API paths. */
  assignee: "me" | "unassigned" | string;
  overdue: "true" | "";
  exception: (typeof EXCEPTION_FILTERS)[number] | "";
  /** Text in the rule or CVE id, component or title; trimmed, at most 128 characters. */
  q: string;
  fixAvailable: YesNoFilter | "";
  /** In the retained CISA Known Exploited Vulnerabilities records. */
  kev: YesNoFilter | "";
  /** First seen at least this many whole days ago, 1-3650. */
  minAgeDays: string;
};

export type FindingSearchState = FindingFilterValues & {
  /** "" is the default order: first seen, newest first. */
  sort: FindingSort | "";
  order: SortOrder | "";
  cursor: string | null;
  limit: number;
};

export const DEFAULT_PAGE_LIMIT = 50;
export const MAX_PAGE_LIMIT = 250;

const FILTER_KEYS = [
  "state",
  "severity",
  "type",
  "projectId",
  "repositoryId",
  "scanId",
  "change",
  "riskBand",
  "workStatus",
  "assignee",
  "overdue",
  "exception",
  "q",
  "fixAvailable",
  "kev",
  "minAgeDays",
] as const;

type FilterKey = (typeof FILTER_KEYS)[number];
type SearchInput = string | URLSearchParams;

function paramsFrom(input: SearchInput): URLSearchParams {
  if (input instanceof URLSearchParams) return new URLSearchParams(input);
  return new URLSearchParams(input.startsWith("?") ? input.slice(1) : input);
}

function enumValue<T extends readonly string[]>(
  value: string | null,
  values: T,
): T[number] | "" {
  return value && values.includes(value) ? (value as T[number]) : "";
}

function boundedLimit(value: string | null): number {
  if (!value || !/^\d+$/.test(value)) return DEFAULT_PAGE_LIMIT;
  return Math.max(1, Math.min(MAX_PAGE_LIMIT, Number(value)));
}

/** Trimmed search text; anything the API would refuse reads as no search. */
export function searchTextValue(value: string | null | undefined): string {
  const text = (value ?? "").trim();
  return text.length <= FINDING_SEARCH_MAX_LENGTH && !CONTROL_CHARACTER.test(text) ? text : "";
}

export function minAgeDaysValue(value: string | null | undefined): string {
  return value && /^[1-9]\d{0,3}$/.test(value) && Number(value) <= MIN_AGE_DAYS_MAX ? value : "";
}

/** Defaults are stored as "" so the default order keeps its original URLs and cursors. */
function sortValue(sort: string | null, order: string | null): { sort: FindingSort | ""; order: SortOrder | "" } {
  const key = enumValue(sort, FINDING_SORTS);
  const direction = enumValue(order, SORT_ORDERS);
  return {
    sort: key === "firstSeenAt" ? "" : key,
    order: direction === "desc" ? "" : direction,
  };
}

function assigneeValue(value: string | null): string {
  return value === "me" || value === "unassigned" || (value !== null && UUID_VALUE.test(value)) ? value : "";
}

export function findingTransitionDetails(value: string | undefined) {
  const match = value && TRANSITION_VALUE.exec(value);
  return match ? { day: match[1], kind: match[2], assessedAt: match[3] } : null;
}

/** Parse the supported Explorer query state without accepting arbitrary enum values. */
export function readFindingSearch(input: SearchInput): FindingSearchState {
  const params = paramsFrom(input);
  const cursor = params.get("cursor");
  const transitions = params.getAll("transition");
  return {
    state: enumValue(params.get("state"), FINDING_STATES),
    severity: enumValue(params.get("severity"), FINDING_SEVERITIES),
    type: enumValue(params.get("type"), FINDING_TYPES),
    projectId: params.get("projectId") ?? "",
    repositoryId: params.get("repositoryId") ?? "",
    scanId: params.get("scanId") ?? "",
    change: enumValue(params.get("change"), FINDING_CHANGES),
    ...(transitions.length ? {
      transition: transitions.length === 1 && findingTransitionDetails(transitions[0]) ? transitions[0] : "",
    } : {}),
    riskBand: enumValue(params.get("riskBand"), RISK_BANDS),
    workStatus: enumValue(params.get("workStatus"), WORK_STATUSES),
    assignee: assigneeValue(params.get("assignee")),
    overdue: params.get("overdue") === "true" ? "true" : "",
    exception: enumValue(params.get("exception"), EXCEPTION_FILTERS),
    q: searchTextValue(params.get("q")),
    fixAvailable: enumValue(params.get("fixAvailable"), YES_NO_FILTERS),
    kev: enumValue(params.get("kev"), YES_NO_FILTERS),
    minAgeDays: minAgeDaysValue(params.get("minAgeDays")),
    ...sortValue(params.get("sort"), params.get("order")),
    cursor: cursor || null,
    limit: boundedLimit(params.get("limit")),
  };
}

/** Serialize supported filters and pagination state. An invalid transition must fail closed. */
export function findingSearchParams(
  search: FindingSearchState,
  options: { includeCursor?: boolean } = {},
): URLSearchParams {
  const params = new URLSearchParams();
  for (const key of FILTER_KEYS) {
    const value = search[key];
    if (value) params.set(key, value);
  }
  if (search.transition !== undefined) params.set("transition", search.transition);
  const order = sortValue(search.sort, search.order);
  if (order.sort) params.set("sort", order.sort);
  if (order.order) params.set("order", order.order);
  params.set("limit", String(boundedLimit(String(search.limit))));
  if (options.includeCursor !== false && search.cursor) {
    params.set("cursor", search.cursor);
  }
  return params;
}

const FINDING_QUEUE_RETURN = "queue";
const MAX_QUEUE_CONTEXT_LENGTH = 5600;

export function findingQueueContext(search: FindingSearchState): string | null {
  const params = findingSearchParams(search);
  if (search.limit === DEFAULT_PAGE_LIMIT) params.delete("limit");
  const context = params.toString();
  return context && context.length <= MAX_QUEUE_CONTEXT_LENGTH ? context : null;
}

export function findingQueueDetailPath(findingId: string, context: string | null): string {
  const path = `/findings/${encodeURIComponent(findingId)}`;
  return context ? appendQuery(path, new URLSearchParams({ [FINDING_QUEUE_RETURN]: context })) : path;
}

export function findingQueueReturnPath(params: Pick<URLSearchParams, "getAll">): string | null {
  const values = params.getAll(FINDING_QUEUE_RETURN);
  const value = values[0];
  if (values.length !== 1 || !value || value.length > MAX_QUEUE_CONTEXT_LENGTH) return null;
  const supplied = new URLSearchParams(value);
  const search = readFindingSearch(supplied);
  const assignee = search.assignee === "me" || search.assignee === "unassigned" ? "" : search.assignee;
  if (search.transition === "" || [search.projectId, search.repositoryId, search.scanId, assignee].some(id =>
    id !== "" && (id.length !== 36 || !UUID_VALUE.test(id)))) return null;
  if (search.cursor && (search.cursor.length > 4096 || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}(?![\s\S])/.test(search.cursor))) return null;
  const context = findingQueueContext(search);
  if (context === null || context !== value) return null;
  return `/findings?${context}`;
}

/**
 * Resolve "assigned to me" for the API. Without a known viewer the path is
 * null rather than silently dropping the filter and widening the results.
 */
export function resolveViewer(params: URLSearchParams, actorId: string | null | undefined): URLSearchParams | null {
  if (params.get("assignee") !== "me") return params;
  if (!actorId || !UUID_VALUE.test(actorId)) return null;
  params.set("assignee", actorId);
  return params;
}

export function findingApiPath(search: FindingSearchState, actorId?: string | null): string | null {
  const params = resolveViewer(findingSearchParams(search), actorId);
  return params ? `/api/v1/findings?${params.toString()}` : null;
}

/** Update a filter while clearing the filter-bound cursor. */
export function updateFindingFilter(
  input: SearchInput,
  key: FilterKey,
  value: string,
): string {
  const current = readFindingSearch(input);
  const next: FindingSearchState = { ...current, [key]: value, cursor: null };
  return findingSearchParams(next, { includeCursor: false }).toString();
}

export function applyFindingFilters(
  input: SearchInput,
  values: Partial<FindingFilterValues>,
): string {
  const current = readFindingSearch(input);
  const next = { ...current, ...values, cursor: null };
  return findingSearchParams(next, { includeCursor: false }).toString();
}

export function updateFindingLimit(input: SearchInput, limit: number): string {
  const current = readFindingSearch(input);
  return findingSearchParams({ ...current, limit, cursor: null }, { includeCursor: false }).toString();
}

export function updateFindingCursor(
  input: SearchInput,
  cursor: string | null,
): string {
  const current = readFindingSearch(input);
  return findingSearchParams({ ...current, cursor }).toString();
}

/** Sorting is not a filter: clearing filters keeps the order and page size. */
export function clearFindingFilters(input: SearchInput): string {
  const current = readFindingSearch(input);
  return findingSearchParams({
    state: "",
    severity: "",
    type: "",
    projectId: "",
    repositoryId: "",
    scanId: "",
    change: "",
    riskBand: "",
    workStatus: "",
    assignee: "",
    overdue: "",
    exception: "",
    q: "",
    fixAvailable: "",
    kev: "",
    minAgeDays: "",
    sort: current.sort,
    order: current.order,
    cursor: null,
    limit: current.limit,
  }).toString();
}

export const FINDING_SORT_OPTIONS = [
  { value: "firstSeenAt:desc", label: "First seen, newest first" },
  { value: "firstSeenAt:asc", label: "First seen, oldest first" },
  { value: "lastSeenAt:desc", label: "Last seen, most recent first" },
  { value: "lastSeenAt:asc", label: "Last seen, least recent first" },
  { value: "severity:desc", label: "Scanner severity, highest first" },
  { value: "severity:asc", label: "Scanner severity, lowest first" },
] as const;

/** The sort control's value for a search, e.g. "firstSeenAt:desc". */
export function findingSortOption(search: Pick<FindingSearchState, "sort" | "order">): string {
  return `${search.sort || "firstSeenAt"}:${search.order || "desc"}`;
}

export function findingSortLabel(search: Pick<FindingSearchState, "sort" | "order">): string {
  const value = findingSortOption(search);
  return FINDING_SORT_OPTIONS.find(option => option.value === value)?.label ?? FINDING_SORT_OPTIONS[0].label;
}

/** Change the order; a cursor belongs to one order, so paging restarts. Unknown values keep the URL. */
export function updateFindingSort(input: SearchInput, option: string): string {
  const current = readFindingSearch(input);
  const [sort = "", order = "", ...rest] = option.split(":");
  const known = rest.length === 0 && FINDING_SORT_OPTIONS.some(item => item.value === option);
  const next = known ? sortValue(sort, order) : { sort: current.sort, order: current.order };
  return findingSearchParams({ ...current, ...next, cursor: null }, { includeCursor: false }).toString();
}

/** How many Findings match the filters, or null when the API could not count them. */
export function findingPageRange(total: number | null | undefined, shown: number): string | null {
  if (typeof total !== "number" || !Number.isSafeInteger(total) || total < 0) return null;
  return `${total} ${total === 1 ? "finding matches" : "findings match"}${shown > 0 ? ` · ${shown} on this page` : ""}`;
}

export function pageParams(limit: number, cursor: string | null): URLSearchParams {
  const params = new URLSearchParams({
    limit: String(boundedLimit(String(limit))),
  });
  if (cursor) params.set("cursor", cursor);
  return params;
}

export function appendQuery(path: string, params: URLSearchParams): string {
  const query = params.toString();
  return query ? `${path}?${query}` : path;
}

/** Only allow direct links to ordinary web pages; consumers should still render text safely. */
export function safeExternalHref(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

/** Shared UTC display for instants; see lib/time.ts. */
export { formatTimestamp } from "./time.ts";

export function humanize(value: string | null | undefined): string {
  if (!value) return "Unknown";
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function countLabel(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}
