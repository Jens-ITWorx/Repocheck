/** Bounded Software Graph reads (S03). "Declared in an SBOM" is never "reachable". */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
export const MAX_PATH_DEPTH = 32;

export interface GraphComponent {
  componentId: string;
  purl: string | null;
  ecosystem: string;
  group: string | null;
  name: string;
  version: string | null;
}

export interface ImpactSubject {
  sbomId: string;
  subjectKind: 'artifact' | 'repository_revision';
  subjectIdentity: string;
  repositoryName: string | null;
  projectId: string | null;
  projectName: string | null;
  bomRef: string;
  isRoot: boolean;
  direct: boolean | null;
  registeredAt: string;
  buildProvenance: ImpactBuildProvenance | null;
}

export interface ImpactBuildProvenance {
  state: 'not_authorized' | 'unknown' | 'retained';
  evidence: 'provenance_claims';
  signatureTrust: 'not_assessed';
  execution: 'not_assessed';
  items: {
    provenanceId: string;
    evidenceId: string;
    artifactDigest: string;
    statementDigest: string;
    subjectBinding: 'statement_subject' | 'uploader_declared';
    registeredAt: string;
    buildStartedAt: string | null;
    buildFinishedAt: string | null;
  }[];
  truncated: boolean;
}

export interface ComponentImpact {
  component: GraphComponent;
  subjects: ImpactSubject[];
  projects: { projectId: string; projectName: string; subjects: number }[];
  unscopedSubjects: number;
  truncated: boolean;
}

export interface SharedComponent extends GraphComponent {
  subjects: number;
}

export interface PathStep {
  bomRef: string;
  name: string;
  version: string | null;
}

export interface DependencyPaths {
  target: PathStep;
  startsFrom: 'root' | 'entry_points';
  paths: PathStep[][];
  truncated: boolean;
  truncationReason: 'limit' | 'depth' | 'budget' | null;
}

export const TRUNCATION_TEXT: Readonly<Record<'limit' | 'depth' | 'budget', string>> = {
  limit: 'More paths exist than are shown.',
  depth: `Some paths are longer than the ${MAX_PATH_DEPTH}-step search depth.`,
  budget: 'The graph is too dense to search completely; the paths shown are the shortest found.',
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown, max = 1024): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function nullableText(value: unknown, max = 1024): value is string | null {
  return value === null || text(value, max);
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function instant(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) || value.startsWith('0000')) return false;
  return Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`;
}

function readBuildProvenance(value: unknown, kind: unknown, identity: unknown): ImpactBuildProvenance | null {
  if (!isRecord(value) || Object.keys(value).sort().join(',') !== 'evidence,execution,items,signatureTrust,state,truncated') return null;
  if (!['not_authorized', 'unknown', 'retained'].includes(value.state as string) || value.evidence !== 'provenance_claims' || value.signatureTrust !== 'not_assessed' || value.execution !== 'not_assessed' || typeof value.truncated !== 'boolean') return null;
  if (!Array.isArray(value.items) || value.items.length > 20 || (value.state === 'retained') !== (value.items.length > 0) || (value.state === 'not_authorized' && value.truncated)) return null;
  const items: ImpactBuildProvenance['items'] = [];
  const seen = new Set<string>();
  for (const raw of value.items) {
    if (!isRecord(raw) || Object.keys(raw).sort().join(',') !== 'artifactDigest,buildFinishedAt,buildStartedAt,evidenceId,provenanceId,registeredAt,statementDigest,subjectBinding') return null;
    if (typeof raw.provenanceId !== 'string' || !UUID.test(raw.provenanceId) || seen.has(raw.provenanceId) || typeof raw.evidenceId !== 'string' || !UUID.test(raw.evidenceId)) return null;
    if (kind !== 'artifact' || typeof raw.artifactDigest !== 'string' || !DIGEST.test(raw.artifactDigest) || raw.artifactDigest !== identity || typeof raw.statementDigest !== 'string' || !DIGEST.test(raw.statementDigest)) return null;
    if (raw.subjectBinding !== 'statement_subject' && raw.subjectBinding !== 'uploader_declared') return null;
    if (!instant(raw.registeredAt) || !(raw.buildStartedAt === null || instant(raw.buildStartedAt)) || !(raw.buildFinishedAt === null || instant(raw.buildFinishedAt))) return null;
    seen.add(raw.provenanceId);
    items.push({ provenanceId: raw.provenanceId, evidenceId: raw.evidenceId, artifactDigest: raw.artifactDigest, statementDigest: raw.statementDigest, subjectBinding: raw.subjectBinding, registeredAt: raw.registeredAt, buildStartedAt: raw.buildStartedAt, buildFinishedAt: raw.buildFinishedAt });
  }
  return { state: value.state as ImpactBuildProvenance['state'], evidence: 'provenance_claims', signatureTrust: 'not_assessed', execution: 'not_assessed', items, truncated: value.truncated };
}

/** Every graph answer must carry the declared/not-assessed labels. */
function labelled(value: Record<string, unknown>): boolean {
  return value.evidence === 'declared_in_sbom' && value.reachability === 'not_assessed';
}

function readComponent(value: unknown): GraphComponent | null {
  if (!isRecord(value) || typeof value.componentId !== 'string' || !UUID.test(value.componentId)) return null;
  if (!nullableText(value.purl) || !text(value.ecosystem, 64) || !nullableText(value.group, 256) || !text(value.name, 256) || !nullableText(value.version, 256)) return null;
  return { componentId: value.componentId, purl: value.purl, ecosystem: value.ecosystem, group: value.group, name: value.name, version: value.version };
}

export function readImpact(value: unknown, componentId: string): ComponentImpact | null {
  if (!isRecord(value) || !labelled(value) || typeof value.truncated !== 'boolean' || !count(value.unscopedSubjects)) return null;
  const component = readComponent(value.component);
  if (!component || component.componentId !== componentId || !Array.isArray(value.subjects) || !Array.isArray(value.projects)) return null;
  const subjects: ImpactSubject[] = [];
  let claimCount = 0;
  for (const raw of value.subjects) {
    if (!isRecord(raw) || typeof raw.sbomId !== 'string' || !UUID.test(raw.sbomId)) return null;
    if (raw.subjectKind !== 'artifact' && raw.subjectKind !== 'repository_revision') return null;
    if (!text(raw.subjectIdentity, 256) || !nullableText(raw.repositoryName) || !nullableText(raw.projectName, 200) || !text(raw.bomRef, 512)) return null;
    if (raw.projectId !== null && !(typeof raw.projectId === 'string' && UUID.test(raw.projectId))) return null;
    if (typeof raw.isRoot !== 'boolean' || !(raw.direct === null || typeof raw.direct === 'boolean') || !text(raw.registeredAt, 64)) return null;
    // Retained provenance claims never become verified build/deployment facts.
    if (raw.builds !== null || raw.deployments !== null) return null;
    const buildProvenance = raw.buildProvenance === undefined ? null : readBuildProvenance(raw.buildProvenance, raw.subjectKind, raw.subjectIdentity);
    if (raw.buildProvenance !== undefined && buildProvenance === null) return null;
    claimCount += buildProvenance?.items.length ?? 0;
    if (claimCount > 500) return null;
    subjects.push({
      sbomId: raw.sbomId, subjectKind: raw.subjectKind, subjectIdentity: raw.subjectIdentity as string,
      repositoryName: raw.repositoryName, projectId: raw.projectId as string | null, projectName: raw.projectName,
      bomRef: raw.bomRef as string, isRoot: raw.isRoot, direct: raw.direct, registeredAt: raw.registeredAt as string, buildProvenance,
    });
  }
  const projects: ComponentImpact['projects'] = [];
  for (const raw of value.projects) {
    if (!isRecord(raw) || typeof raw.projectId !== 'string' || !UUID.test(raw.projectId) || !text(raw.projectName, 200) || !count(raw.subjects)) return null;
    projects.push({ projectId: raw.projectId, projectName: raw.projectName as string, subjects: raw.subjects });
  }
  return { component, subjects, projects, unscopedSubjects: value.unscopedSubjects as number, truncated: value.truncated };
}

export function readShared(value: unknown): { items: SharedComponent[]; nextOffset: number | null } | null {
  if (!isRecord(value) || !labelled(value) || !Array.isArray(value.items)) return null;
  if (value.nextOffset !== null && !count(value.nextOffset)) return null;
  const items: SharedComponent[] = [];
  for (const raw of value.items) {
    const component = readComponent(raw);
    if (!component || !isRecord(raw) || !count(raw.subjects) || raw.subjects < 1) return null;
    items.push({ ...component, subjects: raw.subjects });
  }
  return { items, nextOffset: value.nextOffset as number | null };
}

function readStep(value: unknown): PathStep | null {
  if (!isRecord(value) || !text(value.bomRef, 512) || !text(value.name, 256) || !nullableText(value.version, 256)) return null;
  return { bomRef: value.bomRef, name: value.name, version: value.version };
}

export function readPaths(value: unknown, sbomId: string, bomRef: string): DependencyPaths | null {
  if (!isRecord(value) || !labelled(value) || value.sbomId !== sbomId || typeof value.truncated !== 'boolean') return null;
  const target = readStep(value.target);
  if (!target || target.bomRef !== bomRef || (value.startsFrom !== 'root' && value.startsFrom !== 'entry_points')) return null;
  const reason = value.truncationReason;
  if (!(reason === null || reason === 'limit' || reason === 'depth' || reason === 'budget') || (reason !== null) !== value.truncated) return null;
  if (!Array.isArray(value.paths)) return null;
  const paths: PathStep[][] = [];
  for (const raw of value.paths) {
    if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_PATH_DEPTH + 1) return null;
    const steps = raw.map(readStep);
    if (steps.some((step) => step === null)) return null;
    const path = steps as PathStep[];
    // Every path ends at the target and never repeats a component.
    if (path.at(-1)?.bomRef !== bomRef || new Set(path.map((step) => step.bomRef)).size !== path.length) return null;
    paths.push(path);
  }
  return { target, startsFrom: value.startsFrom, paths, truncated: value.truncated, truncationReason: reason };
}

export function impactPath(componentId: string, projectId: string | null, sbomId: string | null = null): string {
  const query = new URLSearchParams();
  if (projectId) query.set('projectId', projectId);
  if (sbomId) query.set('sbomId', sbomId);
  return `/api/v1/components/${componentId}/impact${query.size ? `?${query}` : ''}`;
}

export function sharedPath(query: string, offset: number): string {
  const params = new URLSearchParams({ offset: String(offset), limit: '25' });
  if (query.trim().length >= 2) params.set('q', query.trim());
  return `/api/v1/components/search?${params.toString()}`;
}

export function pathsPath(sbomId: string, bomRef: string): string {
  return `/api/v1/sboms/${sbomId}/paths?${new URLSearchParams({ to: bomRef, maxDepth: '16', limit: '10' }).toString()}`;
}

export function componentLabel(component: { group?: string | null; name: string; version: string | null }): string {
  return `${component.group ? `${component.group}/` : ''}${component.name}${component.version ? ` ${component.version}` : ''}`;
}
