/** B01 challenge inventory. Metadata and case counts never claim execution. */
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
export const LAB_BODY_BYTES = 2097152;
export const LAB_LIMITS = { maximumSourceBytes: 1048576, maximumFiles: 128, maximumFileBytes: 65536, maximumDepth: 16, maximumPathBytes: 512, maximumCandidateBytes: 262144, maximumCandidateFiles: 1, timeoutSeconds: 600, maximumOutputBytes: 65536, maximumArtifactBytes: 8388608 } as const;
export const FUNCTIONAL_CASES = ['functional.create', 'functional.health', 'functional.not_found', 'functional.overwrite', 'functional.read'] as const;
export const SECURITY_CASES = ['security.absolute_path', 'security.control', 'security.invalid_json', 'security.invalid_keys', 'security.method', 'security.oversized_body', 'security.stored_quota', 'security.traversal', 'security.unicode'] as const;
export const LAB_ARTIFACTS = ['candidate-tree', 'case-observations', 'execution-receipt'] as const;
const enc = new TextEncoder();
function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function keys(value: Record<string, unknown>, expected: readonly string[]): boolean { return Object.keys(value).sort().join('|') === [...expected].sort().join('|'); }
function integer(value: unknown, min: number, max: number): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max; }
function text(value: unknown, max: number, multiline = false): value is string {
  return typeof value === 'string' && value.isWellFormed() && value.length > 0 && [...value].length <= max && ![...value].some(c => /\p{C}/u.test(c) && !(multiline && ['\t', '\r', '\n'].includes(c)));
}
function digest(value: unknown): value is string { return typeof value === 'string' && DIGEST.test(value); }
export function isLabId(value: unknown): value is string { return typeof value === 'string' && UUID.test(value); }
function instant(value: unknown): value is string { return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) && !value.startsWith('0000') && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === `${value.slice(0, 23)}Z`; }
function micros(value: string): bigint { return BigInt(Date.parse(value)) * 1000n + BigInt(value.slice(23, 26)); }
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
async function hashBytes(value: Uint8Array): Promise<string> { const hashed = await crypto.subtle.digest('SHA-256', new Uint8Array(value)); return `sha256:${Array.from(new Uint8Array(hashed), byte => byte.toString(16).padStart(2, '0')).join('')}`; }
async function hash(value: unknown): Promise<string> { return hashBytes(enc.encode(canonical(value))); }
function same(a: unknown, b: unknown): boolean { return canonical(a) === canonical(b); }
function readiness(value: unknown): boolean { return object(value) && keys(value, ['status', 'reason']) && value.status === 'unqualified' && value.reason === 'LAB_EXECUTOR_UNQUALIFIED'; }

export interface LabSuite { suiteId: 'python-http-upload-functional-v1' | 'python-http-upload-security-v1'; version: 1; digest: string; caseIds: string[] }
export interface LabDefinition { schemaVersion: 'lab-challenge-definition-v1'; challengeKey: 'python-http-upload-v1'; version: number; title: string; task: string; allowedOutputPaths: ['app.py']; functionalSuite: LabSuite; securitySuite: LabSuite; scoringVersion: 'lab-case-counts-v1'; limits: typeof LAB_LIMITS; expectedArtifacts: string[] }
const DEFINITION_KEYS = ['schemaVersion', 'challengeKey', 'version', 'title', 'task', 'allowedOutputPaths', 'functionalSuite', 'securitySuite', 'scoringVersion', 'limits', 'expectedArtifacts'];
function suite(value: unknown, kind: 'functional' | 'security'): LabSuite | null {
  const cases = kind === 'functional' ? FUNCTIONAL_CASES : SECURITY_CASES;
  const expectedDigest = kind === 'functional' ? 'sha256:a675a2df636172423f52d7538640718c761c05b38e3523f3fb279ce4dc783a3e' : 'sha256:f1dbdd8f76ee68d412a541d4fa4e72a45cbed8eb885fd315ba0da1ca176de388';
  if (!object(value) || !keys(value, ['suiteId', 'version', 'digest', 'caseIds']) || value.suiteId !== `python-http-upload-${kind}-v1` || value.version !== 1 || value.digest !== expectedDigest || !same(value.caseIds, cases)) return null;
  return { suiteId: kind === 'functional' ? 'python-http-upload-functional-v1' : 'python-http-upload-security-v1', version: 1, digest: expectedDigest, caseIds: [...cases] };
}
export function readLabDefinition(value: unknown): LabDefinition | null {
  if (!object(value) || !keys(value, DEFINITION_KEYS) || value.schemaVersion !== 'lab-challenge-definition-v1' || value.challengeKey !== 'python-http-upload-v1' || !integer(value.version, 1, 1000000) || !text(value.title, 120) || !value.title.trim() || !text(value.task, 8192, true) || !value.task.trim() || enc.encode(value.task).length > 8192 || !same(value.allowedOutputPaths, ['app.py']) || value.scoringVersion !== 'lab-case-counts-v1' || !same(value.limits, LAB_LIMITS) || !same(value.expectedArtifacts, LAB_ARTIFACTS)) return null;
  const functionalSuite = suite(value.functionalSuite, 'functional'), securitySuite = suite(value.securitySuite, 'security');
  return functionalSuite && securitySuite ? { schemaVersion: 'lab-challenge-definition-v1', challengeKey: 'python-http-upload-v1', version: value.version, title: value.title, task: value.task, allowedOutputPaths: ['app.py'], functionalSuite, securitySuite, scoringVersion: 'lab-case-counts-v1', limits: { ...LAB_LIMITS }, expectedArtifacts: [...LAB_ARTIFACTS] } : null;
}
export interface LabSourceFile { path: string; bytes: number; sha256: string }
export interface LabManifest extends Omit<LabDefinition, 'schemaVersion'> { schemaVersion: 'lab-challenge-manifest-v1'; startingTreeDigest: string; sourceEvidenceRef: { evidenceId: string; sha256: string; sizeBytes: number; evidenceClass: 'export' }; sourceFiles: LabSourceFile[]; sourceFileCount: number; sourceBytes: number }
export function safeLabPath(value: unknown): value is string {
  if (typeof value !== 'string' || !value.isWellFormed() || enc.encode(value).length > 512 || value.includes('..')) return false;
  const parts = value.split('/');
  return parts.length >= 1 && parts.length <= 16 && parts.every(part => /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(part) && !part.endsWith('.') && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])$/i.test(part.split('.')[0])) && !['exe', 'com', 'dll', 'so', 'dylib', 'bat', 'cmd', 'sh', 'ps1', 'pyc', 'pyo'].includes(parts.at(-1)!.toLowerCase().split('.').at(-1)!);
}
function uniquePaths(paths: string[]): boolean { const seen: string[] = []; for (const path of paths) { const folded = path.toLowerCase(); if (seen.some(old => old === folded || old.startsWith(`${folded}/`) || folded.startsWith(`${old}/`))) return false; seen.push(folded); } return true; }
function readFiles(value: unknown): LabSourceFile[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > 128) return null;
  const files: LabSourceFile[] = [];
  for (const row of value) { if (!object(row) || !keys(row, ['path', 'bytes', 'sha256']) || !safeLabPath(row.path) || !integer(row.bytes, 0, 65536) || !digest(row.sha256)) return null; files.push({ path: row.path, bytes: row.bytes, sha256: row.sha256 }); }
  return uniquePaths(files.map(row => row.path)) && files.some(row => row.path === 'app.py') && files.every((row, index) => index === 0 || files[index - 1].path < row.path) ? files : null;
}
function readManifest(value: unknown): LabManifest | null {
  if (!object(value) || !keys(value, [...DEFINITION_KEYS, 'startingTreeDigest', 'sourceEvidenceRef', 'sourceFiles', 'sourceFileCount', 'sourceBytes']) || value.schemaVersion !== 'lab-challenge-manifest-v1') return null;
  const definitionRaw = Object.fromEntries(DEFINITION_KEYS.map(key => [key, key === 'schemaVersion' ? 'lab-challenge-definition-v1' : value[key]]));
  const definition = readLabDefinition(definitionRaw), files = readFiles(value.sourceFiles), ref = value.sourceEvidenceRef;
  if (!definition || !files || !digest(value.startingTreeDigest) || !integer(value.sourceFileCount, 1, 128) || value.sourceFileCount !== files.length || !integer(value.sourceBytes, 0, 1048576) || value.sourceBytes !== files.reduce((sum, file) => sum + file.bytes, 0) || !object(ref) || !keys(ref, ['evidenceId', 'sha256', 'sizeBytes', 'evidenceClass']) || !isLabId(ref.evidenceId) || !digest(ref.sha256) || !integer(ref.sizeBytes, 1, 1048576) || ref.evidenceClass !== 'export') return null;
  return { ...definition, schemaVersion: 'lab-challenge-manifest-v1', startingTreeDigest: value.startingTreeDigest, sourceEvidenceRef: { evidenceId: ref.evidenceId, sha256: ref.sha256, sizeBytes: ref.sizeBytes, evidenceClass: 'export' }, sourceFiles: files, sourceFileCount: files.length, sourceBytes: value.sourceBytes };
}
export interface LabChallenge { challengeVersionId: string; organisationId: string; registeredAt: string; registeredBy: { actorType: 'user'; actorId: string }; withdrawnAt: string | null; manifestDigest: string; manifest: LabManifest }
export function readLabChallenge(value: unknown, organisationId: string, expectedId?: string): LabChallenge | null {
  if (!isLabId(organisationId) || !object(value) || !keys(value, ['schemaVersion', 'challengeVersionId', 'organisationId', 'registeredAt', 'registeredBy', 'withdrawnAt', 'manifestDigest', 'manifest', 'readiness']) || value.schemaVersion !== 'lab-challenge-v1' || !isLabId(value.challengeVersionId) || expectedId !== undefined && value.challengeVersionId !== expectedId || value.organisationId !== organisationId || !instant(value.registeredAt) || !(value.withdrawnAt === null || instant(value.withdrawnAt) && micros(value.withdrawnAt) >= micros(value.registeredAt)) || !digest(value.manifestDigest) || !readiness(value.readiness) || !object(value.registeredBy) || !keys(value.registeredBy, ['actorType', 'actorId']) || value.registeredBy.actorType !== 'user' || !isLabId(value.registeredBy.actorId)) return null;
  const manifest = readManifest(value.manifest);
  return manifest ? { challengeVersionId: value.challengeVersionId, organisationId, registeredAt: value.registeredAt, registeredBy: { actorType: 'user', actorId: value.registeredBy.actorId }, withdrawnAt: value.withdrawnAt, manifestDigest: value.manifestDigest, manifest } : null;
}
export async function verifyLabChallenge(challenge: LabChallenge): Promise<boolean> {
  return await hash(challenge.manifest) === challenge.manifestDigest && await hash({ schemaVersion: 'lab-source-tree-v1', files: challenge.manifest.sourceFiles, fileCount: challenge.manifest.sourceFileCount, sourceBytes: challenge.manifest.sourceBytes }) === challenge.manifest.startingTreeDigest;
}
export interface LabChallengeSummary { challengeVersionId: string; challengeKey: 'python-http-upload-v1'; version: number; title: string; manifestDigest: string; startingTreeDigest: string; sourceFileCount: number; sourceBytes: number; functionalCaseCount: number; securityCaseCount: number; registeredAt: string; withdrawnAt: string | null }
function readSummary(value: unknown): LabChallengeSummary | null {
  if (!object(value) || !keys(value, ['challengeVersionId', 'challengeKey', 'version', 'title', 'manifestDigest', 'startingTreeDigest', 'sourceFileCount', 'sourceBytes', 'functionalCaseCount', 'securityCaseCount', 'registeredAt', 'withdrawnAt', 'readiness']) || !isLabId(value.challengeVersionId) || value.challengeKey !== 'python-http-upload-v1' || !integer(value.version, 1, 1000000) || !text(value.title, 120) || !value.title.trim() || !digest(value.manifestDigest) || !digest(value.startingTreeDigest) || !integer(value.sourceFileCount, 1, 128) || !integer(value.sourceBytes, 0, 1048576) || value.functionalCaseCount !== FUNCTIONAL_CASES.length || value.securityCaseCount !== SECURITY_CASES.length || !instant(value.registeredAt) || !(value.withdrawnAt === null || instant(value.withdrawnAt) && micros(value.withdrawnAt) >= micros(value.registeredAt)) || !readiness(value.readiness)) return null;
  return { challengeVersionId: value.challengeVersionId, challengeKey: 'python-http-upload-v1', version: value.version, title: value.title, manifestDigest: value.manifestDigest, startingTreeDigest: value.startingTreeDigest, sourceFileCount: value.sourceFileCount, sourceBytes: value.sourceBytes, functionalCaseCount: value.functionalCaseCount, securityCaseCount: value.securityCaseCount, registeredAt: value.registeredAt, withdrawnAt: value.withdrawnAt };
}
export function labOffset(search: string): number | null {
  if (search.length > 32) return null;
  const q = new URLSearchParams(search), raw = q.get('offset');
  if ([...q.keys()].some(key => key !== 'offset') || q.getAll('offset').length > 1) return null;
  return raw === null ? 0 : /^\d{1,6}$/.test(raw) && Number(raw) <= 100000 && Number(raw) % 25 === 0 ? Number(raw) : null;
}
export function readLabChallenges(value: unknown, offset: number): { items: LabChallengeSummary[]; nextOffset: number | null } | null {
  if (!integer(offset, 0, 100000) || offset % 25 || !object(value) || !keys(value, ['schemaVersion', 'items', 'nextOffset']) || value.schemaVersion !== 'lab-challenge-list-v1' || !Array.isArray(value.items) || value.items.length > 25 || !(value.nextOffset === null || value.nextOffset === offset + 25 && value.nextOffset <= 100000 && value.items.length === 25)) return null;
  const items: LabChallengeSummary[] = [];
  for (const raw of value.items) { const item = readSummary(raw); if (!item || items.some(old => old.challengeVersionId === item.challengeVersionId || old.challengeKey === item.challengeKey && old.version === item.version)) return null; items.push(item); }
  return { items, nextOffset: value.nextOffset };
}

/** Parse bounded local JSON without losing duplicate keys before metadata review. */
function parseUnique(raw: string): unknown {
  let at = 0, entries = 0;
  const space = () => { while (/[\t\r\n ]/.test(raw[at] ?? '\0')) at++; };
  function string(): string { const begin = at++; while (at < raw.length) { const c = raw[at++]; if (c === '"') return JSON.parse(raw.slice(begin, at)); if (c === '\\') at++; } throw new Error('Invalid JSON'); }
  function value(depth: number): unknown {
    if (depth > 24 || ++entries > 10000) throw new Error('JSON budget');
    space(); const c = raw[at];
    if (c === '"') return string();
    if (c === '{') { at++; space(); const result = Object.create(null) as Record<string, unknown>; if (raw[at] === '}') { at++; return result; } while (true) { space(); if (raw[at] !== '"') throw new Error('Invalid JSON'); const key = string(); if (Object.hasOwn(result, key)) throw new Error('Duplicate key'); space(); if (raw[at++] !== ':') throw new Error('Invalid JSON'); result[key] = value(depth + 1); space(); const end = raw[at++]; if (end === '}') return result; if (end !== ',') throw new Error('Invalid JSON'); } }
    if (c === '[') { at++; space(); const result: unknown[] = []; if (raw[at] === ']') { at++; return result; } while (true) { result.push(value(depth + 1)); space(); const end = raw[at++]; if (end === ']') return result; if (end !== ',') throw new Error('Invalid JSON'); } }
    const match = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(raw.slice(at)); if (!match) throw new Error('Invalid JSON'); at += match[0].length; const parsed: unknown = JSON.parse(match[0]); if (typeof parsed === 'number' && !Number.isFinite(parsed)) throw new Error('Invalid number'); return parsed;
  }
  const parsed = value(0); space(); if (at !== raw.length) throw new Error('Trailing JSON'); return parsed;
}
export interface LabRegistrationReview { payload: { schemaVersion: 'lab-challenge-register-v1'; definition: LabDefinition; sourceBundle: { files: { path: string; contentUTF8: string }[] } }; sourceFiles: LabSourceFile[]; startingTreeDigest: string; sourceBytes: number; sourceEvidenceDigest: string; sourceEvidenceBytes: number }
export async function reviewLabRegistration(raw: string): Promise<LabRegistrationReview | null> {
  try {
    if (!raw.isWellFormed() || raw.length > LAB_BODY_BYTES || enc.encode(raw).length > LAB_BODY_BYTES) return null;
    const value = parseUnique(raw);
    if (!object(value) || !keys(value, ['schemaVersion', 'definition', 'sourceBundle']) || value.schemaVersion !== 'lab-challenge-register-v1' || !object(value.sourceBundle) || !keys(value.sourceBundle, ['files']) || !Array.isArray(value.sourceBundle.files) || value.sourceBundle.files.length < 1 || value.sourceBundle.files.length > 128) return null;
    const definition = readLabDefinition(value.definition); if (!definition) return null;
    const files: { path: string; contentUTF8: string }[] = [];
    for (const file of value.sourceBundle.files) { if (!object(file) || !keys(file, ['path', 'contentUTF8']) || !safeLabPath(file.path) || typeof file.contentUTF8 !== 'string' || file.contentUTF8 !== '' && !text(file.contentUTF8, 65536, true) || file.contentUTF8.startsWith('#!') || enc.encode(file.contentUTF8).length > 65536) return null; files.push({ path: file.path, contentUTF8: file.contentUTF8 }); }
    files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    if (!uniquePaths(files.map(file => file.path)) || !files.some(file => file.path === 'app.py')) return null;
    const sourceBundle = { files }, sourceEvidenceBytes = enc.encode(canonical(sourceBundle)).length;
    if (sourceEvidenceBytes > 1048576) return null;
    const sourceFiles: LabSourceFile[] = [];
    for (const file of files) { const bytes = enc.encode(file.contentUTF8); sourceFiles.push({ path: file.path, bytes: bytes.length, sha256: await hashBytes(bytes) }); }
    const sourceBytes = sourceFiles.reduce((sum, file) => sum + file.bytes, 0); if (sourceBytes > 1048576) return null;
    const payload = { schemaVersion: 'lab-challenge-register-v1' as const, definition, sourceBundle };
    if (enc.encode(JSON.stringify(payload)).length > LAB_BODY_BYTES) return null;
    return { payload, sourceFiles, sourceBytes, startingTreeDigest: await hash({ schemaVersion: 'lab-source-tree-v1', files: sourceFiles, fileCount: sourceFiles.length, sourceBytes }), sourceEvidenceDigest: await hash(sourceBundle), sourceEvidenceBytes };
  } catch { return null; }
}
export function matchesLabRegistration(challenge: LabChallenge, review: LabRegistrationReview): boolean {
  const manifest = challenge.manifest;
  const definition = Object.fromEntries(DEFINITION_KEYS.map(key => [key, key === 'schemaVersion' ? 'lab-challenge-definition-v1' : manifest[key as keyof LabManifest]]));
  return same(definition, review.payload.definition) && same(manifest.sourceFiles, review.sourceFiles) && manifest.sourceBytes === review.sourceBytes && manifest.startingTreeDigest === review.startingTreeDigest && manifest.sourceEvidenceRef.sha256 === review.sourceEvidenceDigest && manifest.sourceEvidenceRef.sizeBytes === review.sourceEvidenceBytes;
}
