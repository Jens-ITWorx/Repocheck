/** Host-scoped estate decisions. Config identities never become release artifacts. */
import { evidenceDigest, evidenceHash, evidenceKeys, evidenceUuid } from './artifact-evidence.ts';
import { readEstateScheduledProvenance, type EstateScheduledProvenance } from './estate-schedule.ts';
import { findingExceptionPath } from './finding-exceptions.ts';
import { runtimeArtifactPage, runtimeInventoryPage } from './runtime-artifact-links.ts';
export type { EstateScheduledProvenance } from './estate-schedule.ts';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const HEX = /^[0-9a-f]{64}$/;
const CODE = /^[a-zA-Z][a-zA-Z0-9_]{0,79}$/;
type Decision = 'pass' | 'warn' | 'block';
type Outcome = Decision | 'off';
function record(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function text(value: unknown, pattern: RegExp): value is string { return typeof value === 'string' && pattern.test(value); }
function count(value: unknown, max = Number.MAX_SAFE_INTEGER): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= max; }
function instant(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) && !value.startsWith('0000') && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`;
}
function decision(value: unknown): value is Decision { return value === 'pass' || value === 'warn' || value === 'block'; }
function outcome(value: unknown): value is Outcome { return value === 'off' || decision(value); }
function nullableId(value: unknown): value is string | null { return value === null || text(value, UUID); }
function scope(raw: Record<string, unknown>): boolean { return raw.assessmentScope === 'vulnerability_only' && raw.overallClean === null; }
function next(value: unknown): value is number | null { return value === null || count(value, 100000); }
export interface EstateInventoryRef { snapshotId: string | null; manifestDigest: string | null }
export interface EstateFindingFact {
  findingId: string;
  severity: string;
  riskBand: string | null;
  riskEvaluationId: string | null;
  riskEvaluationDigest: string | null;
  riskCurrent: boolean;
  knownExploited: boolean | null;
  exception: { exceptionId: string; expiresAt: string } | null;
}
interface EstateConfigFacts {
  configDigest: string;
  workloadCount: number;
  scan: {
    scanId: string;
    completedAt: string;
    vulnerabilityCoverage: 'complete' | 'unsupported' | 'incomplete';
    findings: EstateFindingFact[];
  } | null;
}
export interface EstateFacts extends EstateInventoryRef {
  collectorStatus: string; inventoryFreshness: string; credentialGeneration: string | null;
  configCount: number; scannedCount: number; workloadCount: number; configs: EstateConfigFacts[];
}
function findingFact(raw: unknown): EstateFindingFact | null {
  if (!record(raw) || !text(raw.findingId, UUID)
      || !text(raw.severity, /^(unknown|low|medium|high|critical)$/)
      || !(raw.riskBand === null || text(raw.riskBand, /^(low|moderate|high|severe|immediate)$/))
      || !nullableId(raw.riskEvaluationId)
      || !(raw.riskEvaluationDigest === null || evidenceDigest(raw.riskEvaluationDigest))
      || typeof raw.riskCurrent !== 'boolean'
      || !(raw.knownExploited === null || typeof raw.knownExploited === 'boolean')) return null;
  let exception: EstateFindingFact['exception'] = null;
  if (raw.exception !== null) {
    if (!record(raw.exception) || !text(raw.exception.exceptionId, UUID) || !instant(raw.exception.expiresAt)) return null;
    exception = { exceptionId: raw.exception.exceptionId, expiresAt: raw.exception.expiresAt };
  }
  return {
    findingId: raw.findingId, severity: raw.severity, riskBand: raw.riskBand, riskEvaluationId: raw.riskEvaluationId,
    riskEvaluationDigest: raw.riskEvaluationDigest, riskCurrent: raw.riskCurrent, knownExploited: raw.knownExploited,
    exception,
  };
}
function facts(raw: unknown, collectorId: string, host: string, assessedAt: string): EstateFacts | null {
  if (!record(raw) || raw.schemaVersion !== 'estate-input-v1' || raw.collectorId !== collectorId || raw.hostIdentity !== host || raw.assessedAt !== assessedAt || !text(raw.organisationId, UUID) || !nullableId(raw.runtimeHostId) || !record(raw.collector) || !record(raw.inventory) || !Array.isArray(raw.configs) || raw.configs.length > 512) return null;
  const collector = raw.collector, inventory = raw.inventory;
  if (typeof collector.status !== 'string' || !['healthy', 'stale', 'offline', 'incompatible', 'revoked'].includes(collector.status) || !nullableId(collector.credentialGeneration) || !(collector.lastSeenAt === null || instant(collector.lastSeenAt)) || typeof inventory.freshness !== 'string' || !['fresh', 'stale', 'never_received'].includes(inventory.freshness)) return null;
  let snapshotId: string | null = null;
  let manifestDigest: string | null = null;
  for (const key of ['lastComplete', 'lastAttempt']) {
    const value = inventory[key];
    if (value === null) continue;
    if (!record(value) || !text(value.snapshotId, UUID) || !text(value.manifestDigest, DIGEST) || !instant(value.receivedAt) || !instant(value.observedAt) || !text(value.credentialGeneration, UUID) || typeof value.complete !== 'boolean' || key === 'lastComplete' && !value.complete) return null;
    if (key === 'lastComplete') {
      snapshotId = value.snapshotId;
      manifestDigest = value.manifestDigest;
    }
  }
  if (inventory.freshness === 'fresh' && (snapshotId === null || !record(inventory.lastComplete) || inventory.lastComplete.credentialGeneration !== collector.credentialGeneration)) return null;
  if (snapshotId === null && raw.configs.length > 0) return null;
  const configs = new Set<string>(), workloads = new Set<string>();
  const configFacts: EstateConfigFacts[] = [];
  let scannedCount = 0;
  let findingCount = 0;
  for (const item of raw.configs) {
    if (!record(item) || !evidenceDigest(item.configDigest) || configs.has(item.configDigest) || !Array.isArray(item.workloadIds) || item.workloadIds.length === 0 || item.workloadIds.length > 512 || item.workloadIds.some(id => !text(id, HEX) || workloads.has(id)) || new Set(item.workloadIds).size !== item.workloadIds.length || !Array.isArray(item.findings) || item.findings.length > 1000) return null;
    configs.add(item.configDigest);
    for (const id of item.workloadIds as string[]) workloads.add(id);
    let scan: EstateConfigFacts['scan'] = null;
    if (item.scan !== null) {
      if (!record(item.scan) || !text(item.scan.scanId, UUID) || !instant(item.scan.completedAt) || item.scan.credentialGeneration !== collector.credentialGeneration) return null;
      const coverage = item.scan.vulnerabilityCoverage;
      if (coverage !== 'complete' && coverage !== 'unsupported' && coverage !== 'incomplete') return null;
      findingCount += item.findings.length;
      if (findingCount > 1000) return null;
      const findings: EstateFindingFact[] = [];
      for (const rawFinding of item.findings) {
        const finding = findingFact(rawFinding);
        if (!finding || (findings.length > 0 && findings[findings.length - 1].findingId >= finding.findingId)) return null;
        findings.push(finding);
      }
      scan = { scanId: item.scan.scanId, completedAt: item.scan.completedAt, vulnerabilityCoverage: coverage, findings };
      scannedCount += 1;
    } else if (item.findings.length > 0) return null;
    configFacts.push({ configDigest: item.configDigest, workloadCount: item.workloadIds.length, scan });
  }
  const unassessed = ['production_context', 'internet_exposure', 'secret', 'misconfiguration', 'license', 'upgrade_availability', 'workload_exclusions'];
  if (!Array.isArray(raw.unassessed) || raw.unassessed.length !== unassessed.length || raw.unassessed.some((item, index) => item !== unassessed[index])) return null;
  return { collectorStatus: collector.status, inventoryFreshness: inventory.freshness, snapshotId, manifestDigest, credentialGeneration: collector.credentialGeneration, configCount: configs.size, scannedCount, workloadCount: workloads.size, configs: configFacts };
}
export interface EstatePolicyRef { policyVersionId: string; kind: 'estate'; version: string; definitionDigest: string }
function policy(raw: unknown): EstatePolicyRef | null {
  if (!record(raw) || !text(raw.policyVersionId, UUID) || raw.kind !== 'estate' || !text(raw.version, /^[a-z0-9][a-z0-9._-]{0,63}$/) || !text(raw.definitionDigest, DIGEST)) return null;
  return { policyVersionId: raw.policyVersionId, kind: 'estate', version: raw.version, definitionDigest: raw.definitionDigest };
}
export interface EstateAction {
  actionId: string; ruleId: string; code: string; effect: 'warn' | 'block'; configDigest: string | null; workloadIds: string[];
  findingId: string | null; scanId: string | null; exceptionId: string | null; waived: boolean;
  recommendation: 'refresh_inventory' | 'scan_image' | 'review_finding' | 'review_exception' | 'refresh_intelligence';
}
export function estateActionEvidence(collectorId: string, { snapshotId, manifestDigest }: EstateInventoryRef, item: EstateAction) {
  const inventory = snapshotId ? runtimeInventoryPage(collectorId, snapshotId, null, null, null, manifestDigest) : null;
  return {
    inventory,
    config: inventory && snapshotId && item.configDigest ? runtimeArtifactPage(collectorId, snapshotId, item.configDigest, null, null, manifestDigest) : null,
    exception: item.findingId && item.exceptionId ? findingExceptionPath(item.findingId, item.exceptionId) : null,
  };
}

function action(raw: unknown): EstateAction | null {
  if (!record(raw) || !text(raw.actionId, HEX) || !text(raw.ruleId, CODE) || !text(raw.code, CODE) || !(raw.effect === 'warn' || raw.effect === 'block') || !(raw.configDigest === null || text(raw.configDigest, DIGEST)) || !nullableId(raw.findingId) || !nullableId(raw.scanId) || !nullableId(raw.exceptionId) || typeof raw.waived !== 'boolean') return null;
  if (!Array.isArray(raw.workloadIds) || raw.workloadIds.length > 512 || raw.workloadIds.some(id => !text(id, HEX)) || raw.workloadIds.some((id, index, all) => index > 0 && all[index - 1] >= id)) return null;
  if (typeof raw.recommendation !== 'string' || !['refresh_inventory', 'scan_image', 'review_finding', 'review_exception', 'refresh_intelligence'].includes(raw.recommendation)) return null;
  return { actionId: raw.actionId, ruleId: raw.ruleId, code: raw.code, effect: raw.effect, configDigest: raw.configDigest, workloadIds: raw.workloadIds,
    findingId: raw.findingId, scanId: raw.scanId, exceptionId: raw.exceptionId, waived: raw.waived, recommendation: raw.recommendation as EstateAction['recommendation'] };
}
export interface EstateRule { ruleId: string; effect: Outcome; outcome: Outcome; preExceptionOutcome: Outcome; violationCount: number; waivedCount: number }
export interface EstateResult { decision: Decision; preExceptionDecision: Decision; rules: EstateRule[]; actions: EstateAction[] }
function result(raw: unknown): EstateResult | null {
  if (!record(raw) || raw.schemaVersion !== 'estate-result-v1' || !scope(raw) || !decision(raw.decision) || !decision(raw.preExceptionDecision) || !Array.isArray(raw.rules) || raw.rules.length !== ESTATE_RULES.length || !Array.isArray(raw.actions) || raw.actions.length > 1000) return null;
  const rules: EstateRule[] = [];
  for (const item of raw.rules) {
    if (!record(item) || typeof item.ruleId !== 'string' || !(ESTATE_RULES as readonly string[]).includes(item.ruleId) || !outcome(item.effect) || item.effect === 'pass' || !outcome(item.outcome) || !outcome(item.preExceptionOutcome) || !count(item.violationCount, 1000) || !count(item.waivedCount, item.violationCount)) return null;
    rules.push({ ruleId: item.ruleId, effect: item.effect, outcome: item.outcome, preExceptionOutcome: item.preExceptionOutcome, violationCount: item.violationCount, waivedCount: item.waivedCount });
  }
  const actions = raw.actions.map(action);
  if (actions.some(item => !item || !rules.some(rule => rule.ruleId === item.ruleId)) || new Set(rules.map(item => item.ruleId)).size !== rules.length || new Set(actions.map(item => item?.actionId)).size !== actions.length) return null;
  for (const rule of rules) {
    const violations = (actions as EstateAction[]).filter(item => item.ruleId === rule.ruleId);
    const waived = violations.filter(item => item.waived).length;
    if (rule.violationCount !== violations.length || rule.waivedCount !== waived || violations.some(item => item.effect !== rule.effect || item.waived && item.exceptionId === null)) return null;
    const expected = rule.effect === 'off' ? 'off' : rule.violationCount > rule.waivedCount ? rule.effect : 'pass';
    const pre = rule.effect === 'off' ? 'off' : rule.violationCount > 0 ? rule.effect : 'pass';
    if (rule.effect === 'off' && rule.violationCount !== 0 || rule.outcome !== expected || rule.preExceptionOutcome !== pre) return null;
  }
  const weight = { off: 0, pass: 0, warn: 1, block: 2 };
  const aggregate = (key: 'outcome' | 'preExceptionOutcome'): Decision => rules.some(item => weight[item[key]] === 2) ? 'block' : rules.some(item => weight[item[key]] === 1) ? 'warn' : 'pass';
  if (raw.decision !== aggregate('outcome') || raw.preExceptionDecision !== aggregate('preExceptionOutcome')) return null;
  return { decision: raw.decision, preExceptionDecision: raw.preExceptionDecision, rules, actions: actions as EstateAction[] };
}
export interface EstateSummary {
  evaluationId: string; collectorId: string; hostIdentity: string; policy: EstatePolicyRef; activationSequence: number; snapshotId: string | null;
  decision: Decision; preExceptionDecision: Decision; evaluatedAt: string; evaluatedBy: { actorType: string; actorId: string };
  inputDigest: string; evidenceDigest: string; evaluationDigest: string; actionCount: number;
  scheduledProvenance?: EstateScheduledProvenance;
}
export function readEstateSummary(raw: unknown, collectorId: string, hostIdentity: string): EstateSummary | null {
  if (!record(raw) || typeof raw.schemaVersion !== 'string' || !['estate-evaluation-summary-v1', 'estate-evaluation-v1', 'estate-evaluation-summary-v2', 'estate-evaluation-v2'].includes(raw.schemaVersion) || !scope(raw) || raw.collectorId !== collectorId || raw.hostIdentity !== hostIdentity || !text(raw.evaluationId, UUID) || !count(raw.activationSequence) || !nullableId(raw.snapshotId) || !decision(raw.decision) || !decision(raw.preExceptionDecision) || !instant(raw.evaluatedAt) || !text(raw.inputDigest, DIGEST) || !text(raw.evidenceDigest, DIGEST) || !text(raw.evaluationDigest, DIGEST) || !count(raw.actionCount, 1000)) return null;
  const ref = policy(raw.policy);
  if (!ref || !record(raw.evaluatedBy) || !text(raw.evaluatedBy.actorId, UUID)) return null;
  const scheduled = raw.schemaVersion.endsWith('-v2');
  const provenance = scheduled ? readEstateScheduledProvenance(raw.scheduledProvenance) : null;
  if (scheduled ? !provenance || raw.evaluatedBy.actorType !== 'system' || raw.evaluatedBy.actorId !== provenance.jobId || raw.evaluatedAt < provenance.enqueuedAt : raw.evaluatedBy.actorType !== 'user' || Object.hasOwn(raw, 'scheduledProvenance')) return null;
  return { evaluationId: raw.evaluationId, collectorId, hostIdentity, policy: ref, activationSequence: raw.activationSequence, snapshotId: raw.snapshotId, decision: raw.decision, preExceptionDecision: raw.preExceptionDecision,
    evaluatedAt: raw.evaluatedAt, evaluatedBy: { actorType: raw.evaluatedBy.actorType as string, actorId: raw.evaluatedBy.actorId }, inputDigest: raw.inputDigest, evidenceDigest: raw.evidenceDigest, evaluationDigest: raw.evaluationDigest, actionCount: raw.actionCount, ...(provenance ? { scheduledProvenance: provenance } : {}) };
}
export function readEstateDetail(raw: unknown, collectorId: string, host: string, evaluationId?: string): (EstateSummary & { result: EstateResult; facts: EstateFacts }) | null {
  const summary = readEstateSummary(raw, collectorId, host);
  if (!summary || !record(raw) || raw.schemaVersion !== (summary.scheduledProvenance ? 'estate-evaluation-v2' : 'estate-evaluation-v1') || evaluationId !== undefined && summary.evaluationId !== evaluationId || !record(raw.definition) || !record(raw.input)) return null;
  const checked = result(raw.result);
  const checkedFacts = facts(raw.input, collectorId, host, summary.evaluatedAt), definition = readEstateDefinition(raw.definition);
  if (!checkedFacts || !definition || definition.version !== summary.policy.version || checkedFacts.snapshotId !== summary.snapshotId || !checked || checked.decision !== summary.decision || checked.preExceptionDecision !== summary.preExceptionDecision || checked.actions.filter(item => !item.waived).length !== summary.actionCount) return null;
  return { ...summary, result: checked, facts: checkedFacts };
}

export interface EstateEvaluationBinding {
  collectorId: string; hostIdentity: string; organisationId: string;
  evaluationId?: string; evaluationDigest?: string | null;
}

export async function readVerifiedEstateDetail(raw: unknown, binding: EstateEvaluationBinding): Promise<ReturnType<typeof readEstateDetail>> {
  const detail = readEstateDetail(raw, binding.collectorId, binding.hostIdentity, binding.evaluationId);
  if (!detail || !record(raw) || !record(raw.input) || raw.input.organisationId !== binding.organisationId
    || binding.evaluationDigest != null && detail.evaluationDigest !== binding.evaluationDigest) return null;
  const { assessedAt: _assessedAt, ...evidence } = raw.input;
  try {
    const [definition, inputDigest, evidenceDigest, evaluationDigest] = await Promise.all([
      evidenceHash(raw.definition),
      evidenceHash(raw.input),
      evidenceHash(evidence),
      evidenceHash({
        definitionDigest: detail.policy.definitionDigest.slice(7),
        inputDigest: detail.inputDigest.slice(7),
        result: raw.result,
      }),
    ]);
    return definition === detail.policy.definitionDigest && inputDigest === detail.inputDigest
      && evidenceDigest === detail.evidenceDigest && evaluationDigest === detail.evaluationDigest ? detail : null;
  } catch { return null; }
}
export function readEstateHistory(raw: unknown, collectorId: string, host: string): { items: EstateSummary[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'estate-evaluation-list-v1' || raw.collectorId !== collectorId || !Array.isArray(raw.items) || raw.items.length > 100 || !next(raw.nextOffset)) return null;
  const items = raw.items.map(item => readEstateSummary(item, collectorId, host));
  if (items.some(item => !item) || new Set(items.map(item => item?.evaluationId)).size !== items.length) return null;
  return { items: items as EstateSummary[], nextOffset: raw.nextOffset };
}
export function readEstateReadiness(raw: unknown, collectorId: string, host: string): { assessedAt: string; policy: EstatePolicyRef; inputDigest: string; evidenceDigest: string; result: EstateResult; facts: EstateFacts; recorded: EstateSummary | null; changedSinceRecorded: boolean } | null {
  if (!record(raw) || raw.schemaVersion !== 'estate-readiness-v1' || !scope(raw) || raw.collectorId !== collectorId || raw.hostIdentity !== host || !instant(raw.assessedAt) || typeof raw.changedSinceRecorded !== 'boolean' || !record(raw.preview) || !text(raw.preview.inputDigest, DIGEST) || !text(raw.preview.evidenceDigest, DIGEST) || !record(raw.preview.input)) return null;
  const ref = policy(raw.preview.policy), checked = result(raw.preview.result);
  const checkedFacts = facts(raw.preview.input, collectorId, host, raw.assessedAt);
  const recorded = raw.recorded === null ? null : readEstateSummary(raw.recorded, collectorId, host);
  if (!checkedFacts || !ref || !checked || checked.decision !== raw.preview.decision || checked.preExceptionDecision !== raw.preview.preExceptionDecision || raw.recorded !== null && !recorded) return null;
  return { assessedAt: raw.assessedAt, policy: ref, inputDigest: raw.preview.inputDigest, evidenceDigest: raw.preview.evidenceDigest, result: checked, facts: checkedFacts, recorded, changedSinceRecorded: raw.changedSinceRecorded };
}
interface EstateActionPage extends EstateInventoryRef {
  items: EstateAction[]; nextOffset: number | null; assessedAt: string; decision: Decision;
  changedSinceRecorded: boolean; policy: EstatePolicyRef | null;
}

export function readEstateActions(raw: unknown, collectorId: string, host: string): EstateActionPage | null {
  if (!record(raw) || raw.schemaVersion !== 'estate-action-list-v1' || !scope(raw) || raw.collectorId !== collectorId || raw.hostIdentity !== host || !instant(raw.assessedAt) || !decision(raw.decision) || typeof raw.changedSinceRecorded !== 'boolean' || !nullableId(raw.recordedEvaluationId) || !Array.isArray(raw.items) || raw.items.length > 100 || !next(raw.nextOffset)) return null;
  const items = raw.items.map(action);
  if (items.some(item => !item || item.waived) || new Set(items.map(item => item?.actionId)).size !== items.length) return null;
  const snapshotId = raw.snapshotId === undefined ? null : raw.snapshotId;
  const policyRef = raw.policy === undefined ? null : policy(raw.policy);
  if (!nullableId(snapshotId) || raw.policy !== undefined && !policyRef) return null;
  if (raw.manifestDigest !== undefined && (snapshotId === null ? raw.manifestDigest !== null : !text(raw.manifestDigest, DIGEST))) return null;
  const manifestDigest = typeof raw.manifestDigest === 'string' ? raw.manifestDigest : null;
  return { items: items as EstateAction[], nextOffset: raw.nextOffset, assessedAt: raw.assessedAt, decision: raw.decision,
    changedSinceRecorded: raw.changedSinceRecorded, snapshotId, manifestDigest, policy: policyRef };
}
export function readEstateReplay(raw: unknown, summary: EstateSummary): boolean | null {
  if (!record(raw) || raw.schemaVersion !== (summary.scheduledProvenance ? 'estate-replay-v2' : 'estate-replay-v1') || raw.collectorId !== summary.collectorId || raw.evaluationId !== summary.evaluationId || typeof raw.reproducible !== 'boolean' || raw.storedEvaluationDigest !== summary.evaluationDigest || !text(raw.replayedEvaluationDigest, DIGEST)) return null;
  if (summary.scheduledProvenance) {
    const provenance = readEstateScheduledProvenance(raw.scheduledProvenance);
    if (!provenance || (Object.keys(provenance) as (keyof EstateScheduledProvenance)[]).some(key => provenance[key] !== summary.scheduledProvenance![key])) return null;
  } else if (Object.hasOwn(raw, 'scheduledProvenance')) return null;
  if (raw.reproducible !== (raw.storedEvaluationDigest === raw.replayedEvaluationDigest)) return null;
  return raw.reproducible;
}
export function estateDecisionReferencePath(evaluationId: string): string | null {
  return evidenceUuid(evaluationId) ? `/api/v1/runtime/estate-evaluations/${evaluationId}/reference` : null;
}

export function readEstateDecisionReference(raw: unknown, organisationId: string, evaluationId: string): string | null {
  if (!evidenceUuid(organisationId) || !evidenceUuid(evaluationId) || !record(raw)
    || !evidenceKeys(raw, 'schemaVersion organisationId collectorId evaluationId evaluationDigest')
    || raw.schemaVersion !== 'estate-evaluation-reference-v1' || raw.organisationId !== organisationId
    || raw.evaluationId !== evaluationId || !evidenceUuid(raw.collectorId) || !evidenceDigest(raw.evaluationDigest)) return null;
  return estateDecisionPage(raw.collectorId, { evaluationId, evaluationDigest: raw.evaluationDigest });
}

export function estateSelection(search: string): { evaluationId: string | null; evaluationDigest: string | null; historyOffset: number; actionOffset: number; invalid: boolean } {
  const params = new URLSearchParams(search);
  const id = params.get('evaluationId'), digest = params.get('evaluationDigest');
  const page = (key: string) => { const raw = params.get(key); return raw === null ? 0 : /^\d{1,6}$/.test(raw) && Number(raw) <= 100000 && Number(raw) % 25 === 0 ? Number(raw) : null; };
  const historyOffset = page('historyOffset'), actionOffset = page('actionOffset');
  return { evaluationId: id, evaluationDigest: digest, historyOffset: historyOffset ?? 0, actionOffset: actionOffset ?? 0,
    invalid: id !== null && !text(id, UUID) || digest !== null && (id === null || !text(digest, DIGEST)) || historyOffset === null || actionOffset === null
      || ['evaluationId', 'evaluationDigest', 'historyOffset', 'actionOffset'].some(key => params.getAll(key).length > 1) };
}

export function estateDecisionPage(collectorId: string, decision: Pick<EstateSummary, 'evaluationId' | 'evaluationDigest'> | null, search = ''): string {
  const params = new URLSearchParams(search);
  if (decision) {
    params.set('evaluationId', decision.evaluationId);
    params.set('evaluationDigest', decision.evaluationDigest);
  } else {
    params.delete('evaluationId');
    params.delete('evaluationDigest');
  }
  return `/runtime/${collectorId}/estate${params.size ? `?${params}` : ''}`;
}
export const ESTATE_RULES = ['evidence', 'knownExploited', 'critical', 'immediateRisk', 'unknownIntelligence', 'expiredException'] as const;
export const ESTATE_RULE_LABELS: Readonly<Record<string, string>> = {
  evidence: 'Current host and scan evidence', knownExploited: 'Known-exploited vulnerabilities', critical: 'Critical vulnerabilities',
  immediateRisk: 'Immediate-risk findings', unknownIntelligence: 'Unknown vulnerability intelligence', expiredException: 'Expired exceptions',
};
export interface EstateDefinition { schemaVersion: 'vulnweave-estate-policy-v1'; kind: 'estate'; version: string; title: string; rules: Record<string, { effect: 'off' | 'warn' | 'block'; waivable?: boolean; maxScanAgeHours?: number }> }
export function readEstateDefinition(raw: unknown): EstateDefinition | null {
  if (!record(raw) || raw.schemaVersion !== 'vulnweave-estate-policy-v1' || raw.kind !== 'estate' || !text(raw.version, /^[a-z0-9][a-z0-9._-]{0,63}$/) || typeof raw.title !== 'string' || !raw.title.trim() || raw.title.length > 120 || !record(raw.rules) || Object.keys(raw.rules).sort().join('|') !== [...ESTATE_RULES].sort().join('|')) return null;
  const rules: EstateDefinition['rules'] = {};
  for (const key of ESTATE_RULES) {
    const rule = raw.rules[key];
    if (!record(rule) || !outcome(rule.effect) || rule.effect === 'pass') return null;
    if (key === 'evidence') {
      if (rule.effect === 'off' || !count(rule.maxScanAgeHours, 2160) || rule.maxScanAgeHours < 1 || Object.keys(rule).sort().join('|') !== 'effect|maxScanAgeHours') return null;
      rules[key] = { effect: rule.effect, maxScanAgeHours: rule.maxScanAgeHours };
    } else {
      if (typeof rule.waivable !== 'boolean' || ['unknownIntelligence', 'expiredException'].includes(key) && rule.waivable || Object.keys(rule).sort().join('|') !== 'effect|waivable') return null;
      rules[key] = { effect: rule.effect, waivable: rule.waivable };
    }
  }
  if (Object.keys(raw).sort().join('|') !== 'kind|rules|schemaVersion|title|version') return null;
  return { schemaVersion: 'vulnweave-estate-policy-v1', kind: 'estate', version: raw.version, title: raw.title, rules };
}
export interface EstatePolicyVersion extends EstatePolicyRef { title: string; definition: EstateDefinition }
export function readEstatePolicy(raw: unknown): EstatePolicyVersion | null {
  const ref = policy(raw);
  if (!ref || !record(raw)) return null;
  const definition = readEstateDefinition(raw.definition);
  return definition && definition.version === ref.version && definition.title === raw.title ? { ...ref, title: definition.title, definition } : null;
}
export function readEstatePolicies(raw: unknown): { active: EstatePolicyVersion & { activationSequence: number }; versions: EstatePolicyVersion[]; truncated: boolean } | null {
  if (!record(raw) || raw.kind !== 'estate' || !record(raw.active) || !count(raw.active.activationSequence) || !Array.isArray(raw.versions) || raw.versions.length > 101 || raw.truncated !== undefined && typeof raw.truncated !== 'boolean') return null;
  const active = readEstatePolicy(raw.active), versions = raw.versions.map(readEstatePolicy);
  if (!active || versions.some(item => !item) || new Set(versions.map(item => item?.policyVersionId)).size !== versions.length) return null;
  if (raw.builtinVersions !== undefined && (!Array.isArray(raw.builtinVersions) || raw.builtinVersions.length > 16)) return null;
  const builtins = Array.isArray(raw.builtinVersions) ? raw.builtinVersions.map(readEstatePolicy) : [];
  if (builtins.some(item => !item)) return null;
  const merged = new Map<string, EstatePolicyVersion>();
  for (const item of [...versions, ...builtins, active] as EstatePolicyVersion[]) {
    const previous = merged.get(item.policyVersionId);
    if (previous && (previous.definitionDigest !== item.definitionDigest || previous.version !== item.version || previous.title !== item.title)) return null;
    merged.set(item.policyVersionId, item);
  }
  return { active: { ...active, activationSequence: raw.active.activationSequence }, versions: [...merged.values()], truncated: raw.truncated === true };
}
export function matchesEstateActivation(raw: unknown, chosen: EstatePolicyVersion, previous: EstatePolicyVersion & { activationSequence: number }): boolean {
  return record(raw) && text(raw.activationId, UUID) && raw.policyVersionId === chosen.policyVersionId && raw.version === chosen.version && raw.previousPolicyVersionId === previous.policyVersionId && raw.previousVersion === previous.version && raw.sequence === previous.activationSequence + 1 && text(raw.actorId, UUID) && instant(raw.activatedAt);
}
export async function verifyEstateDefinition(version: EstatePolicyVersion): Promise<boolean> {
  const canonical = (value: unknown): string => {
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    if (record(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
    return JSON.stringify(value);
  };
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(version.definition)));
  return `sha256:${Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('')}` === version.definitionDigest;
}
