/** Policy versions, activation and explained decisions (G01). Responses are read strictly. */
import { evidenceDigest, evidenceHash } from './artifact-evidence.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const EVALUATION_PAGE_SIZE = 25;
const MAX_EVALUATION_OFFSET = 100_000;

export type Decision = 'pass' | 'warn' | 'block';
export type Effect = 'off' | 'warn' | 'block';
export type Outcome = 'off' | 'pass' | 'warn' | 'block';

export const RULE_KEYS = [
  'newSecrets', 'newKnownExploited', 'newCritical', 'newHigh', 'newImmediateRisk', 'unknownIntelligence', 'expiredException', 'evidence',
] as const;
export type RuleKey = (typeof RULE_KEYS)[number];

export const RULE_LABELS: Readonly<Record<RuleKey, string>> = {
  newSecrets: 'New secrets',
  newKnownExploited: 'New known-exploited vulnerabilities',
  newCritical: 'New critical findings',
  newHigh: 'New high findings',
  newImmediateRisk: 'New immediate-risk findings',
  unknownIntelligence: 'New vulnerabilities without exploit intelligence',
  expiredException: 'Expired exceptions',
  evidence: 'Scan evidence',
};

export const REASON_LABELS: Readonly<Record<string, string>> = {
  new_secret: 'Secret introduced',
  known_exploited: 'Listed as known exploited',
  critical_severity: 'Critical scanner severity',
  high_severity: 'High scanner severity',
  immediate_risk: 'Risk band immediate',
  kev_unknown: 'Known-exploited status unknown',
  risk_not_evaluated: 'No risk evaluation yet',
  exception_expired: 'Its exception has expired',
  target_scan_not_completed: 'The target scan did not complete',
  baseline_scan_not_completed: 'The baseline scan did not complete',
  comparison_not_authoritative: 'The comparison cannot prove what is new (coverage, order or scope)',
  target_evidence_stale: 'The target scan is older than the policy allows',
  input_truncated: 'More than 1,000 introduced findings; not all could be judged',
};

export const DECISION_TEXT: Readonly<Record<Decision, string>> = {
  pass: 'Pass',
  warn: 'Warn',
  block: 'Block',
};

export interface PolicyRef {
  policyVersionId: string;
  version: string;
  title: string;
  origin: 'builtin' | 'registered';
  definitionDigest: string;
}

export interface RuleDefinition {
  key: RuleKey;
  effect: Effect;
  waivable: boolean;
}

export interface PolicyVersion extends PolicyRef {
  rules: RuleDefinition[];
  maxEvidenceAgeHours: number;
  createdAt: string;
}

export interface Policies {
  active: PolicyVersion & { activationSequence: number; activatedAt: string | null };
  versions: PolicyVersion[];
}

export interface Activation {
  activationId: string;
  sequence: number;
  version: string;
  previousVersion: string | null;
  actorId: string;
  activatedAt: string;
}

export interface Violation {
  findingId: string | null;
  reason: string;
  waivedByExceptionId: string | null;
}

export interface RuleResult {
  key: RuleKey;
  effect: Effect;
  waivable: boolean;
  preExceptionOutcome: Outcome;
  outcome: Outcome;
  violationCount: number;
  waivedCount: number;
  violations: Violation[];
  violationsTruncated: boolean;
}

export interface IntroducedFinding {
  findingId: string;
  type: string;
  classification: 'new' | 'regressed';
  severity: string;
  riskBand: string | null;
  riskEvaluationId: string | null;
  knownExploited: boolean | null;
  exceptionId: string | null;
}

export interface EvaluationSummary {
  evaluationId: string;
  policy: PolicyRef;
  activationSequence: number;
  targetScanId: string;
  baselineScanId: string;
  repositoryId: string | null;
  decision: Decision;
  preExceptionDecision: Decision;
  evaluatedAt: string;
  actorType: 'user' | 'service';
  inputDigest: string;
  evaluationDigest: string;
}

export interface Evaluation extends EvaluationSummary {
  asOf: string;
  comparisonStatus: 'authoritative' | 'observed_only' | null;
  introduced: IntroducedFinding[];
  introducedTruncated: boolean;
  rules: RuleResult[];
}

export interface Replay {
  reproducible: boolean;
  decision: Decision;
  replayedDecision: Decision;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}

function text(value: unknown, max = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value);
}

const DECISIONS = ['pass', 'warn', 'block'] as const;
const EFFECTS = ['off', 'warn', 'block'] as const;
const OUTCOMES = ['off', 'pass', 'warn', 'block'] as const;

function readRef(value: unknown): PolicyRef | null {
  if (!isRecord(value) || !uuid(value.policyVersionId) || !text(value.version, 64) || !text(value.title, 120)) return null;
  if (!oneOf(value.origin, ['builtin', 'registered'] as const) || typeof value.definitionDigest !== 'string' || !DIGEST.test(value.definitionDigest)) return null;
  return { policyVersionId: value.policyVersionId, version: value.version, title: value.title, origin: value.origin, definitionDigest: value.definitionDigest };
}

function readVersion(value: unknown): PolicyVersion | null {
  const ref = readRef(value);
  if (!ref || !isRecord(value) || value.kind !== 'pull_request' || !text(value.createdAt, 64)) return null;
  const definition = value.definition;
  if (!isRecord(definition) || definition.version !== ref.version || !isRecord(definition.rules)) return null;
  const rules: RuleDefinition[] = [];
  let maxEvidenceAgeHours = 0;
  for (const key of RULE_KEYS) {
    const rule = definition.rules[key];
    if (!isRecord(rule)) return null;
    if (key === 'evidence') {
      if (!oneOf(rule.effect, ['warn', 'block'] as const) || !count(rule.maxAgeHours) || rule.maxAgeHours < 1) return null;
      maxEvidenceAgeHours = rule.maxAgeHours;
      rules.push({ key, effect: rule.effect, waivable: false });
    } else {
      if (!oneOf(rule.effect, EFFECTS) || typeof rule.waivable !== 'boolean') return null;
      rules.push({ key, effect: rule.effect, waivable: rule.waivable });
    }
  }
  return { ...ref, rules, maxEvidenceAgeHours, createdAt: value.createdAt };
}

export function readPolicies(value: unknown): Policies | null {
  if (!isRecord(value) || value.kind !== 'pull_request' || !isRecord(value.active) || !Array.isArray(value.versions)) return null;
  const active = readVersion(value.active);
  if (!active || !count(value.active.activationSequence)) return null;
  const activatedAt = value.active.activatedAt;
  if (!(activatedAt === null || text(activatedAt, 64)) || (activatedAt === null) !== (value.active.activationSequence === 0)) return null;
  const versions = value.versions.map(readVersion);
  if (versions.some((item) => item === null)) return null;
  return { active: { ...active, activationSequence: value.active.activationSequence, activatedAt }, versions: versions as PolicyVersion[] };
}

export function readActivations(value: unknown): Activation[] | null {
  if (!isRecord(value) || !Array.isArray(value.items)) return null;
  const items: Activation[] = [];
  for (const raw of value.items) {
    if (!isRecord(raw) || !uuid(raw.activationId) || !count(raw.sequence) || raw.sequence < 1 || !text(raw.version, 64)) return null;
    if (!(raw.previousVersion === null || text(raw.previousVersion, 64)) || !uuid(raw.actorId) || !text(raw.activatedAt, 64)) return null;
    items.push({ activationId: raw.activationId, sequence: raw.sequence, version: raw.version, previousVersion: raw.previousVersion, actorId: raw.actorId, activatedAt: raw.activatedAt });
  }
  return items;
}

function readSummary(value: unknown): EvaluationSummary | null {
  if (!isRecord(value) || !uuid(value.evaluationId) || value.kind !== 'pull_request') return null;
  const policy = readRef(value.policy);
  if (!policy || !count(value.activationSequence) || !uuid(value.targetScanId) || !uuid(value.baselineScanId)) return null;
  if (!(value.repositoryId === null || uuid(value.repositoryId)) || !oneOf(value.decision, DECISIONS) || !oneOf(value.preExceptionDecision, DECISIONS)) return null;
  if (!text(value.evaluatedAt, 64) || !isRecord(value.evaluatedBy) || !oneOf(value.evaluatedBy.actorType, ['user', 'service'] as const)) return null;
  if (typeof value.inputDigest !== 'string' || !DIGEST.test(value.inputDigest) || typeof value.evaluationDigest !== 'string' || !DIGEST.test(value.evaluationDigest)) return null;
  return {
    evaluationId: value.evaluationId, policy, activationSequence: value.activationSequence, targetScanId: value.targetScanId,
    baselineScanId: value.baselineScanId, repositoryId: value.repositoryId, decision: value.decision, preExceptionDecision: value.preExceptionDecision,
    evaluatedAt: value.evaluatedAt, actorType: value.evaluatedBy.actorType, inputDigest: value.inputDigest, evaluationDigest: value.evaluationDigest,
  };
}

function strongest(outcomes: Outcome[]): Decision {
  if (outcomes.includes('block')) return 'block';
  return outcomes.includes('warn') ? 'warn' : 'pass';
}

function readRule(value: unknown, key: RuleKey): RuleResult | null {
  if (!isRecord(value) || value.rule !== key || !oneOf(value.effect, EFFECTS) || typeof value.waivable !== 'boolean') return null;
  if (!oneOf(value.preExceptionOutcome, OUTCOMES) || !oneOf(value.outcome, OUTCOMES) || !count(value.violationCount) || !count(value.waivedCount)) return null;
  if (!Array.isArray(value.violations) || typeof value.violationsTruncated !== 'boolean' || value.violations.length > value.violationCount) return null;
  const violations: Violation[] = [];
  for (const raw of value.violations) {
    if (!isRecord(raw) || !(raw.findingId === null || uuid(raw.findingId)) || !text(raw.reason, 64)) return null;
    if (!(raw.waivedByExceptionId === null || uuid(raw.waivedByExceptionId))) return null;
    // Scan evidence is never waived; only Finding rules carry a Finding.
    if ((key === 'evidence') !== (raw.findingId === null) || (raw.waivedByExceptionId !== null && !value.waivable)) return null;
    violations.push({ findingId: raw.findingId, reason: raw.reason, waivedByExceptionId: raw.waivedByExceptionId });
  }
  // A waiver can only lower an outcome, never raise it.
  if (value.effect === 'off' ? value.outcome !== 'off' || value.preExceptionOutcome !== 'off' : value.preExceptionOutcome !== (value.violationCount > 0 ? value.effect : 'pass')) return null;
  if (value.effect !== 'off' && value.outcome !== (value.violationCount > value.waivedCount ? value.effect : 'pass')) return null;
  if (value.waivedCount > value.violationCount) return null;
  return {
    key, effect: value.effect, waivable: value.waivable, preExceptionOutcome: value.preExceptionOutcome, outcome: value.outcome,
    violationCount: value.violationCount, waivedCount: value.waivedCount, violations, violationsTruncated: value.violationsTruncated,
  };
}

export function readEvaluation(value: unknown, evaluationId: string): Evaluation | null {
  const summary = readSummary(value);
  if (!summary || summary.evaluationId !== evaluationId || !isRecord(value)) return null;
  const input = value.input;
  const result = value.result;
  if (!isRecord(input) || input.targetScanId !== summary.targetScanId || input.baselineScanId !== summary.baselineScanId || !text(input.asOf, 64)) return null;
  if (!Array.isArray(input.introduced) || typeof input.introducedTruncated !== 'boolean') return null;
  const comparison = input.comparison;
  if (!(comparison === null || (isRecord(comparison) && oneOf(comparison.status, ['authoritative', 'observed_only'] as const)))) return null;
  const introduced: IntroducedFinding[] = [];
  const findingIds = new Set<string>();
  for (const raw of input.introduced) {
    if (!isRecord(raw) || !uuid(raw.findingId) || !text(raw.type, 32) || !oneOf(raw.classification, ['new', 'regressed'] as const) || !text(raw.severity, 16)) return null;
    if (!(raw.riskBand === null || text(raw.riskBand, 16)) || !(raw.knownExploited === null || typeof raw.knownExploited === 'boolean')) return null;
    if (!(raw.riskEvaluationId === null || uuid(raw.riskEvaluationId)) || findingIds.has(raw.findingId)) return null;
    const exception = raw.exception;
    if (!(exception === null || (isRecord(exception) && uuid(exception.exceptionId)))) return null;
    findingIds.add(raw.findingId);
    introduced.push({
      findingId: raw.findingId, type: raw.type, classification: raw.classification, severity: raw.severity,
      riskBand: raw.riskBand, riskEvaluationId: raw.riskEvaluationId, knownExploited: raw.knownExploited,
      exceptionId: exception === null ? null : exception.exceptionId as string,
    });
  }
  if (!isRecord(result) || !Array.isArray(result.rules) || result.rules.length !== RULE_KEYS.length) return null;
  const rules = RULE_KEYS.map((key, index) => readRule((result.rules as unknown[])[index], key));
  if (rules.some((rule) => rule === null)) return null;
  const checked = rules as RuleResult[];
  // The decisions must follow from the rule outcomes shown.
  if (result.decision !== summary.decision || result.preExceptionDecision !== summary.preExceptionDecision) return null;
  if (strongest(checked.map((rule) => rule.outcome)) !== summary.decision || strongest(checked.map((rule) => rule.preExceptionOutcome)) !== summary.preExceptionDecision) return null;
  return {
    ...summary, asOf: input.asOf, comparisonStatus: comparison === null ? null : comparison.status as Evaluation['comparisonStatus'],
    introduced, introducedTruncated: input.introducedTruncated, rules: checked,
  };
}

export function readPolicyEvaluationSelector(value: string | string[] | undefined): string | undefined | null {
  if (value === undefined) return undefined;
  return evidenceDigest(value) ? value : null;
}

export function policyEvaluationPage({ evaluationId, evaluationDigest }: Pick<EvaluationSummary, 'evaluationId' | 'evaluationDigest'>): string {
  return `/policy-evaluations/${encodeURIComponent(evaluationId)}?${new URLSearchParams({ evaluationDigest })}`;
}

export async function readVerifiedEvaluation(value: unknown, evaluationId?: string, expectedDigest?: string): Promise<Evaluation | null> {
  if (!isRecord(value) || !uuid(value.evaluationId) || !isRecord(value.definition)) return null;
  const evaluation = readEvaluation(value, evaluationId ?? value.evaluationId);
  if (!evaluation || (expectedDigest !== undefined && evaluation.evaluationDigest !== expectedDigest)
    || value.definition.version !== evaluation.policy.version || value.definition.title !== evaluation.policy.title) return null;
  try {
    const [definitionDigest, inputDigest, evaluationDigest] = await Promise.all([
      evidenceHash(value.definition),
      evidenceHash(value.input),
      evidenceHash({ definitionDigest: evaluation.policy.definitionDigest.slice(7), inputDigest: evaluation.inputDigest.slice(7), result: value.result }),
    ]);
    return definitionDigest === evaluation.policy.definitionDigest && inputDigest === evaluation.inputDigest
      && evaluationDigest === evaluation.evaluationDigest ? evaluation : null;
  } catch { return null; }
}

export function readEvaluationList(value: unknown, pair?: {
  targetScanId: string;
  baselineScanId: string;
  offset: number;
}): { items: EvaluationSummary[]; nextOffset: number | null } | null {
  if (!isRecord(value) || !Array.isArray(value.items) || !(value.nextOffset === null || count(value.nextOffset))) return null;
  if (pair && (
    value.offset !== pair.offset || value.items.length > EVALUATION_PAGE_SIZE ||
    (value.nextOffset !== null && (value.items.length !== EVALUATION_PAGE_SIZE || value.nextOffset !== pair.offset + EVALUATION_PAGE_SIZE))
  )) return null;
  const items = value.items.map(readSummary);
  if (items.some(item => !item || (pair && (item.targetScanId !== pair.targetScanId || item.baselineScanId !== pair.baselineScanId)))) return null;
  const nextOffset = pair && value.nextOffset !== null && value.nextOffset > MAX_EVALUATION_OFFSET ? null : value.nextOffset;
  return { items: items as EvaluationSummary[], nextOffset };
}

export function readReplay(value: unknown, evaluationId: string): Replay | null {
  if (!isRecord(value) || value.evaluationId !== evaluationId || typeof value.reproducible !== 'boolean') return null;
  if (!oneOf(value.decision, DECISIONS) || !oneOf(value.replayedDecision, DECISIONS)) return null;
  if (typeof value.storedEvaluationDigest !== 'string' || !DIGEST.test(value.storedEvaluationDigest)) return null;
  if (typeof value.replayedEvaluationDigest !== 'string' || !DIGEST.test(value.replayedEvaluationDigest)) return null;
  if (value.reproducible !== (value.storedEvaluationDigest === value.replayedEvaluationDigest)) return null;
  return { reproducible: value.reproducible, decision: value.decision, replayedDecision: value.replayedDecision };
}

export function evaluationsPath(targetScanId: string | null, offset: number, baselineScanId?: string): string {
  const params = new URLSearchParams({ offset: String(offset), limit: String(EVALUATION_PAGE_SIZE) });
  if (targetScanId && UUID.test(targetScanId)) {
    params.set('targetScanId', targetScanId);
    if (baselineScanId && UUID.test(baselineScanId)) params.set('baselineScanId', baselineScanId);
  }
  return `/api/v1/policy-evaluations?${params.toString()}`;
}

export function evaluateBody(targetScanId: string, baselineScanId: string): Record<string, unknown> {
  return { schemaVersion: 'policy-evaluation-request-v1', targetScanId, baselineScanId };
}

export function activationBody(policyVersionId: string, expectedSequence: number): Record<string, unknown> {
  return { schemaVersion: 'policy-activation-v1', policyVersionId, expectedSequence };
}

export function canEvaluate(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && (role === 'security_analyst' || role === 'administrator');
}

export function canActivate(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && role === 'administrator';
}
