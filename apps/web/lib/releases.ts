/** Release readiness per artifact digest (G03). A preview is never shown as a recorded decision. */
import { readProvenanceSummary, type ProvenanceSummary } from './provenance.ts';
import { EXCEPTION_KINDS, type ExceptionKind } from './finding-exceptions.ts';
import { evidenceHash, evidenceKeys } from './artifact-evidence.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const HASH = /^sha256:[0-9a-f]{64}$/;

export type Decision = 'pass' | 'warn' | 'block';
export const RELEASE_RULES = ['secrets', 'knownExploited', 'immediateRisk', 'expiredException', 'sbom', 'evidence', 'provenance', 'signature'] as const;
export type ReleaseRule = (typeof RELEASE_RULES)[number];

export const RELEASE_RULE_LABELS: Readonly<Record<ReleaseRule, string>> = {
  secrets: 'Secrets in the artifact',
  knownExploited: 'Known-exploited vulnerabilities',
  immediateRisk: 'Immediate-risk findings',
  expiredException: 'Expired exceptions',
  sbom: 'SBOM present',
  evidence: 'Fresh, complete scan evidence',
  provenance: 'Build provenance',
  signature: 'Trusted provenance signature',
};

export const RELEASE_REASON_LABELS: Readonly<Record<string, string>> = {
  secret_present: 'Secret found in the artifact',
  known_exploited: 'Listed as known exploited',
  immediate_risk: 'Risk band immediate',
  exception_expired: 'Its exception has expired',
  sbom_missing: 'No current SBOM for this digest',
  artifact_scan_missing: 'No completed scan of this digest',
  artifact_scan_stale: 'The newest scan is older than the policy allows',
  vulnerability_coverage_incomplete: 'Vulnerability coverage of the scan is incomplete',
  secret_coverage_incomplete: 'Secret coverage of the scan is incomplete',
  input_truncated: 'More than 1,000 findings; not all could be judged',
  provenance_missing: 'No retained build provenance for this digest',
  provenance_subject_unbound: 'The signed statement does not bind this artifact digest',
  provenance_builder_unknown: 'The statement does not identify its builder',
  signature_unverified: 'The selected statement has not been verified',
  verification_in_future: 'The verification is later than this decision',
  signature_profile_unsupported: 'The verification profile is not supported by this policy',
  signature_invalid_or_unknown: 'The signature is invalid or its key is unknown',
  trust_root_missing: 'The signing trust root is no longer available',
  trust_root_mismatch: 'The verification does not match the current trust key or builder',
  key_revoked: 'The signing trust root is revoked',
  key_expired: 'The signing trust root is expired',
  key_not_yet_valid: 'The signing trust root is not yet valid',
  builder_not_allowed: 'This key is not trusted for the statement builder',
  signature_untrusted: 'The retained signature decision is not trusted',
};

export interface ReleaseViolation {
  findingId: string | null;
  reason: string;
  waivedByExceptionId: string | null;
}

export interface ReleaseRuleResult {
  key: ReleaseRule;
  effect: 'off' | 'warn' | 'block';
  assessed: boolean;
  waivable: boolean;
  preExceptionOutcome: 'off' | 'pass' | 'warn' | 'block';
  outcome: 'off' | 'pass' | 'warn' | 'block';
  violationCount: number;
  waivedCount: number;
  violations: ReleaseViolation[];
  violationsTruncated: boolean;
}

export interface ReleaseRecord {
  evaluationId: string;
  version: string;
  decision: Decision;
  preExceptionDecision: Decision;
  evaluatedAt: string;
  scanId: string | null;
  sbomId: string | null;
  evaluationDigest: string;
}

export interface Readiness {
  artifactDigest: string;
  version: string;
  title: string;
  evaluatedAt: string;
  decision: Decision;
  preExceptionDecision: Decision;
  scanId: string | null;
  scanCompletedAt: string | null;
  sbomId: string | null;
  findingCount: number;
  rules: ReleaseRuleResult[];
  recorded: ReleaseRecord | null;
  changedSinceRecorded: boolean;
  expiringSoon: { findingId: string; exceptionId: string; expiresAt: string }[];
  provenance: ProvenanceSummary | null;
  trust: ReleaseTrust | null;
  trustAssessed: boolean;
}

export interface ReleaseTrust {
  provenanceId: string;
  evidenceId: string;
  statementDigest: string;
  evidenceDigest: string;
  subjectBinding: 'statement_subject' | 'uploader_declared';
  builderId: string | null;
  verificationId: string | null;
  verificationResult: 'trusted' | 'untrusted' | 'unverified' | null;
  signatureValid: boolean;
  verifiedAt: string | null;
  verifierVersion: string | null;
  trustRootId: string | null;
  keyId: string | null;
  rootState: 'active' | 'key_revoked' | 'key_expired' | 'key_not_yet_valid' | 'missing' | null;
  rootBuilderAllowed: boolean;
  rootKeyMatches: boolean;
}

function readTrust(value: unknown): ReleaseTrust | null {
  if (!isRecord(value) || !uuid(value.provenanceId) || !uuid(value.evidenceId)) return null;
  if (typeof value.statementDigest !== 'string' || !DIGEST.test(value.statementDigest) || typeof value.evidenceDigest !== 'string' || !DIGEST.test(value.evidenceDigest)) return null;
  if (!oneOf(value.subjectBinding, ['statement_subject', 'uploader_declared'] as const) || !(value.builderId === null || text(value.builderId, 2048))) return null;
  if (!(value.verificationId === null || uuid(value.verificationId)) || !(value.verificationResult === null || oneOf(value.verificationResult, ['trusted', 'untrusted', 'unverified'] as const))) return null;
  if (typeof value.signatureValid !== 'boolean' || typeof value.rootBuilderAllowed !== 'boolean' || typeof value.rootKeyMatches !== 'boolean') return null;
  if (!(value.verifiedAt === null || instant(value.verifiedAt) && instantMicros(value.verifiedAt) !== null) || !(value.verifierVersion === null || text(value.verifierVersion, 64))) return null;
  if (!(value.trustRootId === null || uuid(value.trustRootId)) || !(value.keyId === null || typeof value.keyId === 'string' && DIGEST.test(value.keyId))) return null;
  if (!(value.rootState === null || oneOf(value.rootState, ['active', 'key_revoked', 'key_expired', 'key_not_yet_valid', 'missing'] as const))) return null;
  if ((value.verificationId === null) !== (value.verifiedAt === null) || (value.verificationId === null) !== (value.verifierVersion === null) || (value.verificationId === null) !== (value.verificationResult === null)) return null;
  if (value.verificationId === null && (value.signatureValid || value.trustRootId !== null || value.keyId !== null)) return null;
  if ((value.trustRootId === null) !== (value.keyId === null) || (value.trustRootId === null) !== (value.rootState === null)) return null;
  if (value.trustRootId === null && (value.rootBuilderAllowed || value.rootKeyMatches)) return null;
  if (value.verificationResult === 'trusted' && (!value.signatureValid || value.trustRootId === null)) return null;
  return {
    provenanceId: value.provenanceId, evidenceId: value.evidenceId, statementDigest: value.statementDigest, evidenceDigest: value.evidenceDigest,
    subjectBinding: value.subjectBinding, builderId: value.builderId, verificationId: value.verificationId, verificationResult: value.verificationResult,
    signatureValid: value.signatureValid, verifiedAt: value.verifiedAt, verifierVersion: value.verifierVersion, trustRootId: value.trustRootId,
    keyId: value.keyId, rootState: value.rootState, rootBuilderAllowed: value.rootBuilderAllowed, rootKeyMatches: value.rootKeyMatches,
  };
}

function signatureFailure(trust: ReleaseTrust, asOf: string): string | null {
  if (trust.subjectBinding !== 'statement_subject') return 'provenance_subject_unbound';
  if (trust.verificationId === null) return 'signature_unverified';
  if (trust.verifiedAt === null || instantMicros(trust.verifiedAt)! > instantMicros(asOf)!) return 'verification_in_future';
  if (trust.verifierVersion !== 'dsse-key-v1') return 'signature_profile_unsupported';
  if (!trust.signatureValid) return 'signature_invalid_or_unknown';
  if (trust.rootState !== null && trust.rootState !== 'active') return trust.rootState === 'missing' ? 'trust_root_missing' : trust.rootState;
  if (!trust.rootKeyMatches || trust.trustRootId === null) return 'trust_root_mismatch';
  if (!trust.rootBuilderAllowed) return 'builder_not_allowed';
  return trust.verificationResult === 'trusted' ? null : 'signature_untrusted';
}

function trustInput(input: Record<string, unknown>, rules: ReleaseRuleResult[], asOf: string): { trust: ReleaseTrust | null; trustAssessed: boolean } | null {
  const provenance = rules.find(rule => rule.key === 'provenance')!;
  const signature = rules.find(rule => rule.key === 'signature')!;
  if (input.schemaVersion !== 'release-input-v2') {
    return (input.schemaVersion !== undefined && input.schemaVersion !== 'release-input-v1') || 'trust' in input || provenance.assessed || signature.assessed ? null : { trust: null, trustAssessed: false };
  }
  if (!('trust' in input) || !provenance.assessed || !signature.assessed || instantMicros(asOf) === null) return null;
  const trust = input.trust === null ? null : readTrust(input.trust);
  if (input.trust !== null && trust === null) return null;
  const reasons = trust === null ? ['provenance_missing'] : [
    ...(trust.subjectBinding === 'statement_subject' ? [] : ['provenance_subject_unbound']),
    ...(trust.builderId === null ? ['provenance_builder_unknown'] : []),
  ];
  const signatureReason = trust === null ? 'provenance_missing' : signatureFailure(trust, asOf);
  for (const [rule, expected] of [[provenance, reasons], [signature, signatureReason === null ? [] : [signatureReason]]] as const) {
    if (rule.waivable || rule.waivedCount !== 0 || rule.violationsTruncated || rule.violationCount !== expected.length) return null;
    if (rule.violations.some(v => v.findingId !== null || v.waivedByExceptionId !== null) || [...rule.violations.map(v => v.reason)].sort().join('|') !== [...expected].sort().join('|')) return null;
  }
  return { trust, trustAssessed: true };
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
const OUTCOMES = ['off', 'pass', 'warn', 'block'] as const;

function strongest(outcomes: string[]): Decision {
  if (outcomes.includes('block')) return 'block';
  return outcomes.includes('warn') ? 'warn' : 'pass';
}

function readRule(value: unknown, key: ReleaseRule): ReleaseRuleResult | null {
  if (!isRecord(value) || value.rule !== key || !oneOf(value.effect, ['off', 'warn', 'block'] as const) || typeof value.assessed !== 'boolean') return null;
  if (typeof value.waivable !== 'boolean' || ((key === 'secrets' || key === 'expiredException') && value.waivable)) return null;
  if (!oneOf(value.preExceptionOutcome, OUTCOMES) || !oneOf(value.outcome, OUTCOMES) || !count(value.violationCount) || !count(value.waivedCount)) return null;
  if (!Array.isArray(value.violations) || value.violations.length > value.violationCount || value.waivedCount > value.violationCount) return null;
  if (typeof value.violationsTruncated !== 'boolean' || value.violationsTruncated !== (value.violations.length < value.violationCount)) return null;
  // Unassessed rules (provenance, signature) can never pass or block.
  if (!value.assessed && (value.effect !== 'off' || value.outcome !== 'off' || value.preExceptionOutcome !== 'off')) return null;
  if (value.preExceptionOutcome !== (value.effect === 'off' ? 'off' : value.violationCount > 0 ? value.effect : 'pass')) return null;
  if (!value.waivable && value.waivedCount > 0) return null;
  if (value.effect !== 'off' && value.outcome !== (value.violationCount > value.waivedCount ? value.effect : 'pass')) return null;
  const violations: ReleaseViolation[] = [];
  for (const raw of value.violations) {
    if (!isRecord(raw) || !(raw.findingId === null || uuid(raw.findingId)) || !text(raw.reason, 64)) return null;
    if (!(raw.waivedByExceptionId === null || uuid(raw.waivedByExceptionId))) return null;
    if (!value.waivable && raw.waivedByExceptionId !== null) return null;
    violations.push({ findingId: raw.findingId, reason: raw.reason, waivedByExceptionId: raw.waivedByExceptionId });
  }
  if (!value.violationsTruncated && violations.filter(item => item.waivedByExceptionId !== null).length !== value.waivedCount) return null;
  return {
    key, effect: value.effect, assessed: value.assessed, waivable: value.waivable, preExceptionOutcome: value.preExceptionOutcome, outcome: value.outcome,
    violationCount: value.violationCount, waivedCount: value.waivedCount, violations, violationsTruncated: value.violationsTruncated,
  };
}

function readRecord(value: unknown): ReleaseRecord | null {
  if (!isRecord(value) || !uuid(value.evaluationId) || !isRecord(value.policy) || !text(value.policy.version, 64)) return null;
  if (!oneOf(value.decision, DECISIONS) || !oneOf(value.preExceptionDecision, DECISIONS) || !text(value.evaluatedAt, 64)) return null;
  if (!(value.scanId === null || uuid(value.scanId)) || !(value.sbomId === null || uuid(value.sbomId))) return null;
  if (typeof value.evaluationDigest !== 'string' || !HASH.test(value.evaluationDigest)) return null;
  return {
    evaluationId: value.evaluationId, version: value.policy.version, decision: value.decision, preExceptionDecision: value.preExceptionDecision,
    evaluatedAt: value.evaluatedAt, scanId: value.scanId, sbomId: value.sbomId, evaluationDigest: value.evaluationDigest,
  };
}

export function readReadiness(value: unknown, digest: string): Readiness | null {
  if (!isRecord(value) || value.artifactDigest !== digest || typeof value.changedSinceRecorded !== 'boolean') return null;
  const preview = value.preview;
  if (!isRecord(preview) || !isRecord(preview.policy) || !text(preview.policy.version, 64) || !text(preview.policy.title, 120) || !text(preview.evaluatedAt, 64)) return null;
  const input = preview.input;
  const result = preview.result;
  if (!isRecord(input) || input.artifactDigest !== digest || !Array.isArray(input.findings)) return null;
  if (!(input.scanId === null || uuid(input.scanId)) || !(input.sbomId === null || uuid(input.sbomId))) return null;
  if (!(input.scanCompletedAt === null || text(input.scanCompletedAt, 64))) return null;
  if (!isRecord(result) || !Array.isArray(result.rules) || result.rules.length !== RELEASE_RULES.length) return null;
  const rules = RELEASE_RULES.map((key, index) => readRule((result.rules as unknown[])[index], key));
  if (rules.some((rule) => rule === null)) return null;
  const checked = rules as ReleaseRuleResult[];
  const trust = trustInput(input, checked, preview.evaluatedAt);
  if (trust === null) return null;
  if (!oneOf(preview.decision, DECISIONS) || !oneOf(preview.preExceptionDecision, DECISIONS)) return null;
  if (strongest(checked.map((rule) => rule.outcome)) !== preview.decision || strongest(checked.map((rule) => rule.preExceptionOutcome)) !== preview.preExceptionDecision) return null;
  const recorded = value.recorded === null ? null : readRecord(value.recorded);
  if (value.recorded !== null && (recorded === null || !isRecord(value.recorded) || value.recorded.artifactDigest !== digest)) return null;
  const provenance = value.provenance === undefined || value.provenance === null ? null : readProvenanceSummary(value.provenance);
  if (value.provenance !== undefined && value.provenance !== null && provenance === null) return null;
  if (!Array.isArray(value.exceptionsExpiringSoon)) return null;
  const expiringSoon: Readiness['expiringSoon'] = [];
  for (const raw of value.exceptionsExpiringSoon) {
    if (!isRecord(raw) || !uuid(raw.findingId) || !uuid(raw.exceptionId) || !text(raw.expiresAt, 64)) return null;
    expiringSoon.push({ findingId: raw.findingId, exceptionId: raw.exceptionId, expiresAt: raw.expiresAt });
  }
  return {
    artifactDigest: digest, version: preview.policy.version, title: preview.policy.title, evaluatedAt: preview.evaluatedAt,
    decision: preview.decision, preExceptionDecision: preview.preExceptionDecision, scanId: input.scanId,
    scanCompletedAt: input.scanCompletedAt, sbomId: input.sbomId, findingCount: input.findings.length, rules: checked,
    recorded, changedSinceRecorded: value.changedSinceRecorded, expiringSoon,
    provenance, ...trust,
  };
}

export function readReleaseRecords(value: unknown): { items: (ReleaseRecord & { artifactDigest: string })[]; nextOffset: number | null } | null {
  if (!isRecord(value) || !Array.isArray(value.items) || !(value.nextOffset === null || count(value.nextOffset))) return null;
  if (value.items.length > 100 || (value.nextOffset !== null && value.nextOffset > 100_000)) return null;
  const items: (ReleaseRecord & { artifactDigest: string })[] = [];
  for (const raw of value.items) {
    const record = readRecord(raw);
    if (!record || !isRecord(raw) || typeof raw.artifactDigest !== 'string' || !DIGEST.test(raw.artifactDigest)) return null;
    items.push({ ...record, artifactDigest: raw.artifactDigest });
  }
  if (new Set(items.map(item => item.evaluationId)).size !== items.length) return null;
  return { items, nextOffset: value.nextOffset };
}

export function normaliseDigest(value: string): string | null {
  const trimmed = value.trim().toLowerCase();
  return DIGEST.test(trimmed) ? trimmed : null;
}

export const ARTIFACT_CATALOGUE_PAGE_SIZE = 25;
const ARTIFACT_CATALOGUE_MAX_OFFSET = 100_000;

export function readArtifactCatalogueEnvelope(value: unknown, offset: number) {
  if (!count(offset) || offset > ARTIFACT_CATALOGUE_MAX_OFFSET || !isRecord(value) ||
      !Array.isArray(value.items) || value.items.length > ARTIFACT_CATALOGUE_PAGE_SIZE) return null;
  const nextOffset = value.nextOffset;
  if (nextOffset !== null && (nextOffset !== offset + ARTIFACT_CATALOGUE_PAGE_SIZE ||
      value.items.length !== ARTIFACT_CATALOGUE_PAGE_SIZE)) return null;
  const atLimit = nextOffset !== null && nextOffset > ARTIFACT_CATALOGUE_MAX_OFFSET;
  return { envelope: atLimit ? { ...value, nextOffset: null } : value, atLimit };
}

export function readReleaseCataloguePage(value: unknown, digest: string | null, offset: number) {
  const bounded = readArtifactCatalogueEnvelope(value, offset);
  if (!bounded) return null;
  const page = readReleaseRecords(bounded.envelope);
  if (!page || (digest !== null && page.items.some(item => item.artifactDigest !== digest))) return null;
  return { ...page, atLimit: bounded.atLimit };
}

export function readinessPath(digest: string): string {
  return `/api/v1/releases/readiness?${new URLSearchParams({ artifactDigest: digest }).toString()}`;
}

export function recordBody(digest: string): Record<string, unknown> {
  return { schemaVersion: 'release-evaluation-request-v1', artifactDigest: digest };
}

export interface ReleaseEvaluation extends ReleaseRecord {
  trust: ReleaseTrust | null;
  trustAssessed: boolean;
  artifactDigest: string;
  title: string;
  policyVersionId: string;
  definitionDigest: string;
  activationSequence: number;
  inputDigest: string;
  evidenceDigest: string;
  actorType: string;
  actorId: string;
  asOf: string;
  scanCompletedAt: string | null;
  findingCount: number;
  findingsTruncated: boolean;
  rules: ReleaseRuleResult[];
}

interface ReleaseFindingInput {
  findingId: string;
  type: 'vulnerability' | 'misconfiguration' | 'secret' | 'license';
  severity: 'unknown' | 'low' | 'medium' | 'high' | 'critical';
  riskBand: 'low' | 'moderate' | 'high' | 'severe' | 'immediate' | null;
  riskEvaluationId: string | null;
  knownExploited: boolean | null;
  exception: { exceptionId: string; expiresAt: string } | null;
}

export interface VerifiedReleaseEvaluation extends ReleaseEvaluation {
  findings: ReleaseFindingInput[];
}

function readReleaseFindingInputs(values: unknown): ReleaseFindingInput[] | null {
  if (!Array.isArray(values) || values.length > 1000) return null;
  const seen = new Set<string>();
  const findings: ReleaseFindingInput[] = [];
  for (const raw of values) {
    if (!isRecord(raw) || !evidenceKeys(raw, 'findingId type severity riskBand riskEvaluationId knownExploited exception')
        || !uuid(raw.findingId) || seen.has(raw.findingId)
        || !oneOf(raw.type, ['vulnerability', 'misconfiguration', 'secret', 'license'] as const)
        || !oneOf(raw.severity, ['unknown', 'low', 'medium', 'high', 'critical'] as const)
        || !(raw.riskBand === null ? raw.riskEvaluationId === null
          : oneOf(raw.riskBand, ['low', 'moderate', 'high', 'severe', 'immediate'] as const) && uuid(raw.riskEvaluationId))
        || !(raw.knownExploited === null || typeof raw.knownExploited === 'boolean')) return null;
    let exception: ReleaseFindingInput['exception'] = null;
    if (raw.exception !== null) {
      if (!isRecord(raw.exception) || !evidenceKeys(raw.exception, 'exceptionId expiresAt')
          || !uuid(raw.exception.exceptionId) || !instant(raw.exception.expiresAt)) return null;
      exception = { exceptionId: raw.exception.exceptionId, expiresAt: raw.exception.expiresAt };
    }
    seen.add(raw.findingId);
    findings.push({ findingId: raw.findingId, type: raw.type, severity: raw.severity,
      riskBand: raw.riskBand as ReleaseFindingInput['riskBand'], riskEvaluationId: raw.riskEvaluationId as string | null,
      knownExploited: raw.knownExploited, exception });
  }
  return findings;
}

function instant(value: unknown): value is string {
  return text(value, 64) && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value));
}

function instantMicros(value: unknown): bigint | null {
  if (!instant(value)) return null;
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})$/.exec(value);
  if (!match) return null;
  return BigInt(Date.parse(match[1] + match[3])) * 1000n + BigInt((match[2] ?? '').padEnd(6, '0'));
}

type ArtifactCatalogue = { digest: string | null; offset: number };

export function artifactCatalogueSearch(digest: string | null, offset: number): string {
  const params = new URLSearchParams();
  if (digest) params.set('artifactDigest', digest);
  if (offset) params.set('offset', String(offset));
  return params.toString();
}

export function readArtifactCatalogueSearch(value: string | string[] | undefined): string | null {
  if (typeof value !== 'string' || value.length > 128) return null;
  const { digest, invalidDigest, offset } = readReleaseSearch(value);
  return !invalidDigest && artifactCatalogueSearch(digest, offset) === value ? value : null;
}

export function releaseCataloguePage(digest: string | null, offset: number): string {
  const query = artifactCatalogueSearch(digest, offset);
  return query ? `/releases?${query}` : '/releases';
}

export function readReleaseCatalogueReturn(value: string | string[] | undefined): string | null {
  const query = readArtifactCatalogueSearch(value);
  return query === null ? null : query ? `/releases?${query}` : '/releases';
}

export function releaseEvaluationPage(
  { evaluationId, evaluationDigest }: Pick<ReleaseRecord, 'evaluationId' | 'evaluationDigest'>,
  catalogue?: ArtifactCatalogue,
): string {
  const params = new URLSearchParams({ evaluationDigest });
  if (catalogue) params.set('catalogue', artifactCatalogueSearch(catalogue.digest, catalogue.offset));
  return `/releases/${encodeURIComponent(evaluationId)}?${params}`;
}

export function readReleaseEvaluationSelector(value: string | string[] | undefined): string | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === 'string' && HASH.test(value) ? value : null;
}

/** Project only the fields used in the UI; bind every link to the retained subject. */
export function readReleaseEvaluation(value: unknown, evaluationId: string, expectedDigest?: string): ReleaseEvaluation | null {
  const record = readRecord(value);
  if (!record || !isRecord(value) || value.evaluationId !== evaluationId || !uuid(evaluationId)) return null;
  if (expectedDigest !== undefined && record.evaluationDigest !== expectedDigest) return null;
  if (typeof value.artifactDigest !== 'string' || !DIGEST.test(value.artifactDigest)) return null;
  const policy = value.policy;
  const input = value.input;
  const result = value.result;
  if (!isRecord(policy) || !uuid(policy.policyVersionId) || !text(policy.title, 120) || typeof policy.definitionDigest !== 'string' || !HASH.test(policy.definitionDigest)) return null;
  if (!count(value.activationSequence) || typeof value.inputDigest !== 'string' || !HASH.test(value.inputDigest) || typeof value.evidenceDigest !== 'string' || !HASH.test(value.evidenceDigest)) return null;
  if (!isRecord(value.evaluatedBy) || !oneOf(value.evaluatedBy.actorType, ['user', 'service'] as const) || !uuid(value.evaluatedBy.actorId)) return null;
  if (!isRecord(input) || !oneOf(input.schemaVersion, ['release-input-v1', 'release-input-v2'] as const) || input.artifactDigest !== value.artifactDigest || input.scanId !== record.scanId || input.sbomId !== record.sbomId) return null;
  if (!instant(input.asOf) || !instant(record.evaluatedAt) || Date.parse(input.asOf) !== Date.parse(record.evaluatedAt)) return null;
  if (!(input.scanCompletedAt === null || instant(input.scanCompletedAt)) || (input.scanCompletedAt === null) !== (record.scanId === null)) return null;
  if (!Array.isArray(input.findings) || input.findings.length > 1000 || typeof input.findingsTruncated !== 'boolean') return null;
  if (!isRecord(result) || result.schemaVersion !== 'release-result-v1' || result.decision !== record.decision || result.preExceptionDecision !== record.preExceptionDecision || !Array.isArray(result.rules) || result.rules.length !== RELEASE_RULES.length) return null;
  const rules = RELEASE_RULES.map((key, index) => readRule((result.rules as unknown[])[index], key));
  if (rules.some(rule => rule === null)) return null;
  const checked = rules as ReleaseRuleResult[];
  const trust = trustInput(input, checked, input.asOf);
  if (trust === null) return null;
  if (strongest(checked.map(rule => rule.outcome)) !== record.decision || strongest(checked.map(rule => rule.preExceptionOutcome)) !== record.preExceptionDecision) return null;
  return {
    ...record, artifactDigest: value.artifactDigest, title: policy.title, policyVersionId: policy.policyVersionId,
    definitionDigest: policy.definitionDigest, activationSequence: value.activationSequence,
    inputDigest: value.inputDigest, evidenceDigest: value.evidenceDigest,
    actorType: value.evaluatedBy.actorType, actorId: value.evaluatedBy.actorId,
    asOf: input.asOf, scanCompletedAt: input.scanCompletedAt, findingCount: input.findings.length,
    findingsTruncated: input.findingsTruncated, rules: checked, ...trust,
  };
}

/** Match the server's canonical release input, evidence and decision digest preimages. */
export async function readVerifiedReleaseEvaluation(value: unknown, evaluationId: string, expectedDigest?: string): Promise<VerifiedReleaseEvaluation | null> {
  const evaluation = readReleaseEvaluation(value, evaluationId, expectedDigest);
  if (!evaluation || !isRecord(value) || !isRecord(value.input)) return null;
  const findings = readReleaseFindingInputs(value.input.findings);
  if (!findings) return null;
  const { asOf: _asOf, ...evidence } = value.input;
  try {
    const [inputDigest, evidenceDigest, evaluationDigest] = await Promise.all([
      evidenceHash(value.input),
      evidenceHash(evidence),
      evidenceHash({
        definitionDigest: evaluation.definitionDigest.slice(7),
        inputDigest: evaluation.inputDigest.slice(7),
        result: value.result,
      }),
    ]);
    return inputDigest === evaluation.inputDigest && evidenceDigest === evaluation.evidenceDigest
      && evaluationDigest === evaluation.evaluationDigest ? { ...evaluation, findings } : null;
  } catch { return null; }
}

export interface ReleaseReplay {
  reproducible: boolean;
  replayedDecision: Decision;
  storedEvaluationDigest: string;
  replayedEvaluationDigest: string;
}

export function readReleaseReplay(value: unknown, evaluation: ReleaseEvaluation): ReleaseReplay | null {
  if (!isRecord(value) || value.evaluationId !== evaluation.evaluationId || value.decision !== evaluation.decision || value.storedEvaluationDigest !== evaluation.evaluationDigest) return null;
  if (typeof value.reproducible !== 'boolean' || !oneOf(value.replayedDecision, DECISIONS) || typeof value.replayedEvaluationDigest !== 'string' || !HASH.test(value.replayedEvaluationDigest)) return null;
  if (value.reproducible !== (value.storedEvaluationDigest === value.replayedEvaluationDigest) || (value.reproducible && value.replayedDecision !== evaluation.decision)) return null;
  return { reproducible: value.reproducible, replayedDecision: value.replayedDecision, storedEvaluationDigest: value.storedEvaluationDigest, replayedEvaluationDigest: value.replayedEvaluationDigest };
}

export interface ExceptionExpiry {
  exceptionId: string;
  findingId: string;
  kind: ExceptionKind;
  expiresAt: string;
  state: 'expired' | 'expiring';
}

export function readExceptionExpiry(value: unknown): { assessedAt: string; items: ExceptionExpiry[] } | null {
  if (!isRecord(value) || !instant(value.assessedAt) || !Array.isArray(value.items) || value.items.length > 100) return null;
  const items: ExceptionExpiry[] = [];
  const ids = new Set<string>();
  for (const raw of value.items) {
    if (!isRecord(raw) || !uuid(raw.exceptionId) || ids.has(raw.exceptionId) || !uuid(raw.findingId) || !oneOf(raw.kind, EXCEPTION_KINDS) || !instant(raw.expiresAt) || !oneOf(raw.state, ['expired', 'expiring'] as const)) return null;
    if ((raw.state === 'expired') !== (Date.parse(raw.expiresAt) <= Date.parse(value.assessedAt))) return null;
    const distance = Date.parse(raw.expiresAt) - Date.parse(value.assessedAt);
    if (distance <= -30 * 86_400_000 || distance > 7 * 86_400_000) return null;
    ids.add(raw.exceptionId);
    items.push({ exceptionId: raw.exceptionId, findingId: raw.findingId, kind: raw.kind, expiresAt: raw.expiresAt, state: raw.state });
  }
  return { assessedAt: value.assessedAt, items };
}

export function readReleaseSearch(search: string): { digest: string | null; invalidDigest: boolean; offset: number } {
  const params = new URLSearchParams(search);
  const digests = params.getAll('artifactDigest');
  const digest = digests.length === 1 ? normaliseDigest(digests[0]) : null;
  const offsets = params.getAll('offset');
  const offset = offsets.length === 1 ? offsets[0] : '0';
  return { digest, invalidDigest: digests.length > 0 && digest === null, offset: /^(?:0|[1-9][0-9]{0,5})(?![\s\S])/.test(offset) && Number(offset) <= ARTIFACT_CATALOGUE_MAX_OFFSET ? Number(offset) : 0 };
}

export function releaseRecordsPath(digest: string | null, offset: number): string {
  const params = new URLSearchParams({ limit: String(ARTIFACT_CATALOGUE_PAGE_SIZE), offset: String(offset) });
  if (digest) params.set('artifactDigest', digest);
  return `/api/v1/releases/evaluations?${params}`;
}

export interface ReleasePolicyVersion {
  policyVersionId: string;
  version: string;
  title: string;
  definitionDigest: string;
  effects: { key: ReleaseRule; effect: 'off' | 'warn' | 'block' }[];
}

export function readReleasePolicies(value: unknown): { active: ReleasePolicyVersion & { activationSequence: number }; versions: ReleasePolicyVersion[]; truncated: boolean } | null {
  if (!isRecord(value) || value.kind !== 'release' || !isRecord(value.active) || !Array.isArray(value.versions) || value.versions.length > 101) return null;
  const readVersion = (raw: unknown): ReleasePolicyVersion | null => {
    if (!isRecord(raw) || raw.kind !== 'release' || !uuid(raw.policyVersionId) || !text(raw.version, 64) || !text(raw.title, 120) || typeof raw.definitionDigest !== 'string' || !HASH.test(raw.definitionDigest)) return null;
    const definition = raw.definition;
    if (!isRecord(definition) || !oneOf(definition.schemaVersion, ['vulnweave-release-policy-v1', 'vulnweave-release-policy-v2'] as const) || definition.kind !== 'release' || definition.version !== raw.version || definition.title !== raw.title || !isRecord(definition.rules)) return null;
    const effects: ReleasePolicyVersion['effects'] = [];
    for (const key of RELEASE_RULES) {
      const rule = definition.rules[key];
      if (!isRecord(rule) || !oneOf(rule.effect, ['off', 'warn', 'block'] as const)) return null;
      if (definition.schemaVersion === 'vulnweave-release-policy-v1' && (key === 'provenance' || key === 'signature') && rule.effect !== 'off') return null;
      effects.push({ key, effect: rule.effect });
    }
    return { policyVersionId: raw.policyVersionId, version: raw.version, title: raw.title, definitionDigest: raw.definitionDigest, effects };
  };
  const active = readVersion(value.active);
  const versions = value.versions.map(readVersion);
  if (!active || !count(value.active.activationSequence) || versions.some(version => version === null)) return null;
  const checked = versions as ReleasePolicyVersion[];
  if (new Set(checked.map(version => version.policyVersionId)).size !== checked.length) return null;
  if (value.truncated !== undefined && typeof value.truncated !== 'boolean') return null;
  if (value.builtinVersions !== undefined && (!Array.isArray(value.builtinVersions) || value.builtinVersions.length > 16)) return null;
  const builtins = Array.isArray(value.builtinVersions) ? value.builtinVersions.map(readVersion) : [];
  if (builtins.some(version => version === null)) return null;
  const merged = new Map(checked.map(version => [version.policyVersionId, version]));
  for (const version of [...(builtins as ReleasePolicyVersion[]), active]) {
    const existing = merged.get(version.policyVersionId);
    if (existing && (existing.definitionDigest !== version.definitionDigest || existing.version !== version.version || existing.title !== version.title)) return null;
    merged.set(version.policyVersionId, version);
  }
  return { active: { ...active, activationSequence: value.active.activationSequence }, versions: [...merged.values()], truncated: value.truncated === true };
}

export function matchesReleaseActivation(value: unknown, chosen: ReleasePolicyVersion, previous: ReleasePolicyVersion & { activationSequence: number }): boolean {
  return isRecord(value) && uuid(value.activationId) && value.policyVersionId === chosen.policyVersionId && value.version === chosen.version
    && value.previousPolicyVersionId === previous.policyVersionId && value.previousVersion === previous.version
    && value.sequence === previous.activationSequence + 1 && uuid(value.actorId) && instant(value.activatedAt);
}
