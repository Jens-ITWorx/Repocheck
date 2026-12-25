export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

/** The Findings list adds a backward cursor and the filtered total (null when uncountable). */
export interface FindingPage<T> extends Page<T> {
  previousCursor?: string | null;
  total?: number | null;
}

/** The identity endpoint intentionally returns snake_case fields. */
export interface ActorDTO {
  actor_type: string;
  actor_id: string;
  organisation_id: string;
  role: string | null;
  scopes: string[];
}

export interface OrganisationDTO {
  id: string;
  slug: string;
  name: string;
  mode: string;
}

export interface ProjectDTO {
  projectId: string;
  organisationId: string;
  slug: string;
  name: string;
  createdAt: string;
}

export interface RepositoryDTO {
  repositoryId: string;
  organisationId: string;
  projectId: string;
  displayUri: string | null;
  createdAt: string;
}

export type ScanState = 'accepted' | 'processing' | 'completed' | 'failed';

/** A row returned by the browse API's /scans endpoint. */
export interface ScanDTO {
  scanId: string;
  organisationId: string;
  projectId: string | null;
  repositoryId: string | null;
  state: ScanState;
  stage: string | null;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  sourceKind: string;
  scannerVersion: string;
  reportDigest: string;
  evidenceId: string;
}

export type FindingType =
  | 'vulnerability'
  | 'misconfiguration'
  | 'secret'
  | 'license';
export type FindingState = 'active' | 'resolved' | 'historical';
export type ScannerSeverity = 'unknown' | 'low' | 'medium' | 'high' | 'critical';
export type RiskBand =
  | 'low'
  | 'moderate'
  | 'high'
  | 'severe'
  | 'immediate'
  | 'not_evaluated';

export interface LatestTransitionDTO {
  kind: 'new' | 'changed' | 'resolved' | 'regressed';
  sequence: number;
  createdAt: string;
}

export interface CurrentRiskDTO {
  status: 'evaluated' | 'not_evaluated';
  evaluationId: string | null;
  modelVersion: string | null;
  score: number | null;
  band: Exclude<RiskBand, 'not_evaluated'> | null;
}

/** A canonical current finding row from the browse API. */
export interface FindingDTO {
  findingId: string;
  organisationId: string;
  projectId: string | null;
  repositoryId: string | null;
  type: FindingType;
  state: FindingState;
  operationalState: string;
  ruleId: string;
  componentIdentity: string | null;
  installedVersion: string | null;
  secretCategory: string | null;
  location: Record<string, unknown>;
  title: string;
  scannerSeverity: ScannerSeverity;
  fixedVersions: string[];
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedAt: string | null;
  latestTransition: LatestTransitionDTO | null;
  currentRisk: CurrentRiskDTO;
  work: FindingWorkSummaryDTO;
  exception: FindingExceptionSummaryDTO | null;
}

export type FindingWorkStatus = 'untriaged' | 'triaged' | 'fix_planned' | 'remediating' | 'verifying' | 'closed';

/** Operational work on a Finding (T01); version is what bulk changes must send back. */
export interface FindingWorkSummaryDTO {
  status: FindingWorkStatus;
  assigneeUserId: string | null;
  dueOn: string | null;
  version: number;
  overdue: boolean;
}

/** The exception in effect at read time (T02), if any. */
export interface FindingExceptionSummaryDTO {
  kind: 'accepted_risk' | 'not_affected' | 'false_positive' | 'suppression';
  expiresAt: string;
}

export interface FindingExportFiltersDTO {
  state: string | null;
  severity: string | null;
  findingType: string | null;
  projectId: string | null;
  repositoryId: string | null;
  scanId: string | null;
  change: string | null;
  transition?: string;
  riskBand: string | null;
  workStatus: string | null;
  assignee: string | null;
  overdue: boolean;
  exception: string | null;
  q?: string;
  fixAvailable?: boolean;
  kev?: boolean;
  minAgeDays?: number;
}

export interface FindingExportDTO {
  schemaVersion: 'findings-export-v1';
  organisationId: string;
  exportedAt: string;
  filters: FindingExportFiltersDTO;
  order: 'firstSeenAt desc, findingId desc';
  rowLimit: number;
  rowCount: number;
  truncated: boolean;
  truncationReason: 'rows' | 'bytes' | null;
  items: FindingDTO[];
}

export interface FindingDetailDTO extends FindingDTO {
  description: string | null;
  references: string[];
  lineage: {
    kind: string;
    subjectType: string | null;
    subjectIdentity: string | null;
  };
  links: {
    risk: string;
    events: string;
    evidence: string;
    scans: string;
  };
}

export interface FindingEventDTO {
  eventId: string;
  findingId: string;
  kind:
    | 'new'
    | 'changed'
    | 'resolved'
    | 'regressed'
    | 'unchanged'
    | 'historical';
  sequence: number;
  createdAt: string;
  assessmentId: string | null;
  scanId: string | null;
  resolutionProof?: FindingResolutionProof | null;
}

export interface FindingResolutionProof {
  scanId: string;
  assessmentId: string;
  evidenceId: string;
  reportDigest: string;
}

export interface FindingEvidenceDTO {
  evidenceId: string;
  scanId: string;
  observationId: string;
  createdAt: string;
  metadataUrl: string | null;
  scanUrl: string | null;
}

export interface FindingCountsDTO {
  total: number;
  byState: Record<string, number>;
  byType: Record<string, number>;
  bySeverity: Record<string, number>;
  byRiskBand: Record<string, number>;
}

export interface ProjectSummaryDTO {
  projectId: string;
  organisationId: string;
  counts: FindingCountsDTO;
  newFindings: number;
  regressedFindings: number;
  latestScan: ScanDTO | null;
  topActionableFindings: FindingDTO[];
  overdue: { status: 'unavailable'; count: null };
  releaseGate: { status: 'not_configured' };
}

/** Structured records are intentionally open because the risk API owns their schema. */
export interface RiskDTO {
  evaluationId: string;
  organisationId: string;
  findingId: string;
  modelVersion: string;
  modelDefinitionDigest: string;
  inputDigest: string;
  evaluationDigest: string;
  score: number;
  band: Exclude<RiskBand, 'not_evaluated'>;
  inputSnapshot: Record<string, unknown>;
  /** Retained provenance must be validated against inputSnapshot before display. */
  contextSources?: Record<string, unknown> | null;
  contributions: Record<string, unknown>[];
  evaluatedAt: string;
  isCurrent: boolean;
}

export type SlaStatus = 'on_track' | 'due' | 'overdue' | 'not_configured' | 'not_evaluated' | 'unscoped' | 'inactive';
export type SlaCriticality = 'low' | 'normal' | 'high' | 'critical';

export interface SlaPolicyReferenceDTO {
  versionId: string;
  version: string;
  contentDigest: string;
  criticality: SlaCriticality;
}

/** All SLA decisions, age and deadlines are server projections. */
export interface FindingSlaDTO {
  schemaVersion: 'finding-sla-v1';
  findingId: string;
  projectId: string | null;
  assessedAt: string;
  firstSeenAt: string;
  ageSeconds: number;
  operationalState: string;
  risk: {
    status: 'evaluated' | 'not_evaluated';
    evaluationId: string | null;
    band: Exclude<RiskBand, 'not_evaluated'> | null;
    score: number | null;
  };
  policy: SlaPolicyReferenceDTO | null;
  deadlineAt: string | null;
  status: SlaStatus;
}

export interface ActionQueueDTO {
  schemaVersion: 'action-queue-v1';
  assessedAt: string;
  items: FindingSlaDTO[];
  nextCursor: string | null;
}

export interface ProjectSlaPolicyDTO {
  schemaVersion: 'project-sla-policy-v1';
  projectId: string;
  status: 'active' | 'not_configured';
  policy: (SlaPolicyReferenceDTO & {
    bandDays: Record<Exclude<RiskBand, 'not_evaluated'>, number>;
  }) | null;
  activatedAt: string | null;
}

export interface EvidenceMetadataDTO {
  evidenceId: string;
  sha256: string;
  sizeBytes: number;
  contentType: string;
  evidenceClass: string;
  sourceIdentity: string;
  createdAt: string;
  retentionUntil: string | null;
  immutable: boolean;
}

export interface ScanDetailDTO {
  scanId: string;
  evidenceId: string;
  state: ScanState;
  stage: string | null;
  createdAt: string;
  sourceStartedAt: string | null;
  sourceCompletedAt: string | null;
  startedAt: string | null;
  completedAt: string | null;
  source: {
    kind: string;
    scannerVersion: string;
    adapterHint: string | null;
    reportFormat: string;
    reportDigest: string;
  };
  target: { type: string; identity: string };
  scopeFingerprint: string;
  scopeFingerprintVersion: string;
  runtimeObservation?: { collectorId: string; snapshotId: string; configDigest: string; manifestDigest: string };
  runtimeJobId?: string;
  error: {
    stage: string | null;
    code: string | null;
    summary: string | null;
    adapterVersion: string | null;
  };
}

export type PostureWindowDays = 7 | 30 | 90;
export type PostureSlaStatus = Exclude<SlaStatus, 'inactive'>;
export type PostureFreshness = 'current' | 'stale' | 'unknown';

export interface PostureChangesDTO {
  new: number;
  resolved: number;
  regressed: number;
}

export interface PostureTotalsDTO {
  projects: number;
  activeFindings: number | null;
  unassignedActiveFindings: number | null;
  byRiskBand: Record<RiskBand, number> | null;
  slaStatus: Record<PostureSlaStatus, number> | null;
  changes: PostureChangesDTO;
}

export interface PostureProjectDTO {
  projectId: string;
  slug: string;
  name: string;
  activeFindings: number | null;
  byRiskBand: Record<RiskBand, number> | null;
  slaStatus: Record<PostureSlaStatus, number> | null;
  changes: PostureChangesDTO;
  latestCompletedScanAt: string | null;
  freshness: PostureFreshness;
}

export interface PostureTrendPointDTO extends PostureChangesDTO {
  date: string;
}

export interface SecurityPostureDTO {
  schemaVersion: 'security-posture-v1';
  organisationId: string;
  projectId: string | null;
  assessedAt: string;
  windowDays: PostureWindowDays;
  windowStart: string;
  staleAfterDays: number;
  status: 'complete' | 'too_large';
  totals: PostureTotalsDTO;
  projects: PostureProjectDTO[];
  projectsTruncated: boolean;
  trend: PostureTrendPointDTO[];
}
