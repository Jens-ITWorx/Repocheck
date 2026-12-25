const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BEARER = /^Bearer [A-Za-z0-9._~+/-]+=*$/;

export interface ProxyConfig {
  apiBaseUrl: string;
  allowDevelopment: boolean;
  authMode?: 'token' | 'oidc';
  publicOrigin?: string;
}

export const SESSION_COOKIE_NAME = '__Host-repocheck_session';
export const BINDING_COOKIE_NAME = '__Host-repocheck_oidc';
const OPAQUE_SESSION_VALUE = /^[A-Za-z0-9_-]{43}$/;

function jsonResponse(
  status: number,
  code: string,
  message: string,
  requestId: string | null = null,
): Response {
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  if (requestId) headers.set('x-request-id', requestId);
  return new Response(
    JSON.stringify({
      error: { code, message, requestId, details: {} },
    }),
    { status, headers },
  );
}

function isUuid(value: string): boolean {
  return UUID_SEGMENT.test(value);
}

function isAllowedPath(path: string[]): boolean {
  if (
    path.length === 0 ||
    path.some(
      (segment) =>
        segment.length === 0 ||
        segment === '.' ||
        segment === '..' ||
        /[%/\\\u0000-\u001f\u007f]/.test(segment),
    )
  ) {
    return false;
  }

  const [resource, id, suffix] = path;
  if (resource === 'me') return path.length === 1;
  if (resource === 'demo') return path.length === 2 && ['metadata', 'stories'].includes(id);
  if (resource === 'intelligence') return id === 'providers' && (
    path.length === 2 ||
    path.length === 5 && ['cisa-kev', 'first-epss'].includes(suffix) && path[3] === 'snapshots' && isUuid(path[4])
  );
  if (resource === 'scan-comparisons') return path.length === 1;
  if (resource === 'action-queue') return path.length === 1;
  if (resource === 'posture') return path.length === 1 || path.length === 2 && id === 'attention';
  if (resource === 'nexus') return path.length === 2 && (id === 'runtime' || id === 'captures') || path.length === 3 && id === 'runtime' && suffix === 'overview' || id === 'captures' && (path.length === 3 && (isUuid(suffix) || suffix === 'select' || suffix === 'diff') || path.length === 4 && isUuid(suffix) && path[3] === 'export');
  if (resource === 'lab') return path.length === 2 && ['challenges', 'runs', 'run-comparison', 'candidate-plans', 'execution-profiles', 'execution-qualifications'].includes(id)
    || path.length === 3 && ['challenges', 'runs', 'candidate-plans'].includes(id) && isUuid(suffix)
    || id === 'runs' && path.length === 4 && isUuid(suffix) && path[3] === 'receipt';
  if (resource === 'policies') return path.length === 1 || (path.length === 2 && id === 'activations');
  if (resource === 'policy-checks') return isUuid(id) && (path.length === 2 || path.length === 3 && suffix === 'deliveries');
  if (resource === 'agents') return path.length === 1;
  if (resource === 'agent-tasks') return path.length === 1 || path.length === 3 && isUuid(id) && suffix === 'outcomes';
  if (resource === 'provenance') return path.length === 1 || (path.length === 2 && (isUuid(id) || id === 'trust-roots' || id === 'catalogue'))
    || (path.length === 3 && isUuid(id) && suffix === 'verifications');
  if (resource === 'artifact-evidence') return path.length === 1 || path.length === 2 && isUuid(id);
  if (resource === 'passports') return path.length === 1 || (path.length === 2 && isUuid(id)) || (path.length === 3 && isUuid(id) && ['export', 'evidence-snapshots', 'supplements'].includes(suffix))
    || isUuid(id) && ['evidence-snapshots', 'supplements'].includes(suffix) && isUuid(path[3] ?? '') && (path.length === 4 || path.length === 5 && path[4] === 'export');
  if (resource === 'external-assessments') return path.length === 1 || path.length === 2 && (isUuid(id) || ['profiles', 'qualifications', 'watches'].includes(id)) || path.length === 3 && isUuid(id) && suffix === 'findings'
    || path.length === 3 && id === 'watches' && isUuid(suffix);
  if (resource === 'collectors') {
    if (path.length === 1 || path.length === 2 && isUuid(id)) return true;
    if (path.length === 3 && id === 'enrollments' && isUuid(suffix)) return true;
    if (path.length === 4 && id === 'enrollments' && isUuid(suffix) && ['heartbeat', 'inventory'].includes(path[3])) return true;
    if (path.length === 3 && isUuid(id) && ['scan-grants', 'scans', 'runtime-findings', 'estate-readiness', 'estate-evaluations', 'estate-actions', 'estate-schedule', 'estate-jobs'].includes(suffix)) return true;
    if (path.length === 4 && isUuid(id) && (suffix === 'estate-jobs' || suffix === 'scans') && isUuid(path[3])) return true;
    if (isUuid(id) && suffix === 'estate-evaluations' && isUuid(path[3] ?? '')) return path.length === 4 || path.length === 5 && path[4] === 'replay';
    if (!isUuid(id) || suffix !== 'inventory') return false;
    return path.length === 3 || path.length === 4 && ['snapshots', 'workloads', 'images', 'events'].includes(path[3])
      || path.length === 5 && ['snapshots', 'history'].includes(path[3]) && isUuid(path[4])
      || path.length === 6 && isUuid(path[4]) &&
        (path[3] === 'snapshots' && path[5] === 'scans' || path[3] === 'history' && path[5] === 'retirement');
  }
  if (resource === 'runtime') {
    if (id === 'inventory-retirements') return path.length === 3 && isUuid(suffix);
    if (id === 'scan-jobs' || id === 'scan-attempts' || id === 'estate-evaluations') return path.length === 4 && isUuid(suffix) && path[3] === 'reference';
    return id === 'scan-profiles' && (path.length === 2 || path.length === 3 && isUuid(suffix));
  }
  if (resource === 'lessons') {
    return path.length === 1 || (path.length === 2 && (isUuid(id) || id === 'catalogue'))
      || (path.length === 3 && isUuid(id) && (suffix === 'outcomes' || suffix === 'convergence'));
  }
  if (resource === 'lesson-candidates') return path.length === 1;
  if (resource === 'notifications') return path.length === 1;
  if (resource === 'admin') return path.length === 2 && ['access', 'platform', 'audit-events', 'human-access'].includes(id)
    || path.length === 3 && id === 'human-access' && (suffix === 'projects' || isUuid(suffix))
    || path.length === 4 && id === 'access' && suffix === 'identities' && isUuid(path[3] ?? '')
    || path.length === 5 && id === 'access' && suffix === 'identities' && isUuid(path[3] ?? '') && path[4] === 'tokens'
    || path.length === 6 && id === 'access' && suffix === 'identities' && isUuid(path[3] ?? '') && path[4] === 'token-issuance' && isUuid(path[5] ?? '')
    || path.length === 4 && id === 'repositories' && isUuid(suffix) && path[3] === 'inventory-verifiers';
  if (resource === 'releases') {
    return (path.length === 2 && (id === 'readiness' || id === 'exception-expiry' || id === 'evaluations'))
      || (path.length === 3 && id === 'evaluations' && isUuid(suffix))
      || (path.length === 4 && id === 'evaluations' && isUuid(suffix) && path[3] === 'replay');
  }
  if (resource === 'integrations') {
    return id === 'gitea' && (path.length === 2 || (path.length === 3 && (suffix === 'bindings' || suffix === 'pull-requests')) ||
      path.length === 5 && suffix === 'pull-requests' && isUuid(path[3]) && path[4] === 'checks');
  }
  if (resource === 'policy-evaluations') {
    return path.length === 1 || (path.length === 2 && isUuid(id)) || (path.length === 3 && isUuid(id) && suffix === 'replay');
  }
  if (resource === 'components') {
    return path.length === 1 || (path.length === 2 && id === 'search') || (path.length === 3 && isUuid(id) && suffix === 'impact');
  }
  if (resource === 'sboms') {
    return path.length === 1 || (path.length === 2 && (id === 'catalogue' || isUuid(id))) || (path.length === 3 && isUuid(id) && (suffix === 'components' || suffix === 'versions' || suffix === 'paths'));
  }
  if (resource === 'organisations') return path.length === 2 && isUuid(id);
  if (resource === 'projects') {
    return (
      path.length === 1 ||
      (path.length === 2 && isUuid(id)) ||
      (path.length === 3 && isUuid(id) && (suffix === 'security-summary' || suffix === 'sla-policy' || suffix === 'posture'))
      || (path.length === 5 && isUuid(id) && suffix === 'sla-policy' && path[3] === 'versions' && isUuid(path[4]))
    );
  }
  if (resource === 'repositories' || resource === 'scans') {
    return path.length === 1 || (path.length === 2 && isUuid(id)) || resource === 'repositories' && path.length === 3 && isUuid(id) && suffix === 'branches';
  }
  if (resource === 'findings') {
    return (
      path.length === 1 ||
      (path.length === 2 && (isUuid(id) || id === 'export')) ||
      (path.length === 3 &&
        isUuid(id) &&
        (suffix === 'events' ||
          suffix === 'evidence' ||
          suffix === 'risk' ||
          suffix === 'intelligence' ||
          suffix === 'sla' ||
          suffix === 'work' ||
          suffix === 'access' ||
          suffix === 'exceptions' ||
          suffix === 'remediations')) ||
      (path.length === 4 && isUuid(id) &&
        ((suffix === 'work' && ['timeline', 'assignees'].includes(path[3])) || (suffix === 'risk' && path[3] === 'history') || (suffix === 'exceptions' && isUuid(path[3]))))
    );
  }
  if (resource === 'evidence') {
    return path.length === 3 && isUuid(id) && ['metadata', 'availability'].includes(suffix);
  }
  if (resource === 'remediations') return path.length === 3 && isUuid(id) && suffix === 'reference';
  return false;
}

function safeApiBaseUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    if (
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      !url.hostname ||
      url.username ||
      url.password ||
      url.pathname !== '/' ||
      url.search ||
      url.hash
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

function browserOrigin(request: Request, incoming: URL, config: ProxyConfig): string | null {
  if (config.publicOrigin !== undefined) {
    const configured = safeApiBaseUrl(config.publicOrigin);
    if (!configured || configured.origin !== config.publicOrigin || (config.authMode === 'oidc' && configured.protocol !== 'https:')) return null;
    return configured.origin;
  }
  // NextRequest normalizes loopback URLs to localhost and can use an internal
  // server hostname. The direct Host preserves the browser's actual authority.
  // Reverse-proxy deployments configure publicOrigin; forwarded hosts are never
  // an authority for this check. Plain Request consumers may have no Host.
  const host = request.headers.get('host');
  return host === null ? incoming.origin : safeApiBaseUrl(`${incoming.protocol}//${host}`)?.origin ?? null;
}

function safeRequestId(response: Response, secrets: string[]): string | null {
  const requestId = response.headers.get('x-request-id');
  if (!requestId || !UUID.test(requestId)) return null;
  if (secrets.some((secret) => secret.length > 0 && requestId.includes(secret))) return null;
  return requestId;
}

function canonicalSessionCookie(request: Request): { valid: boolean; value: string | null } {
  const rawCookie = request.headers.get('cookie');
  if (!rawCookie) return { valid: true, value: null };

  let count = 0;
  let value: string | null = null;
  for (const part of rawCookie.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== SESSION_COOKIE_NAME) continue;
    count += 1;
    value = part.slice(separator + 1).trim();
  }
  if (count > 1) return { valid: false, value: null };
  if (count === 0) return { valid: true, value: null };
  if (!value || !OPAQUE_SESSION_VALUE.test(value)) return { valid: false, value: null };
  return { valid: true, value };
}

function upstreamError(status: number, requestId: string | null): Response {
  switch (status) {
    case 400:
    case 422:
      return jsonResponse(status, 'INVALID_REQUEST', 'The API rejected the request.', requestId);
    case 401:
      return jsonResponse(status, 'AUTHENTICATION_REQUIRED', 'Authentication is required.', requestId);
    case 403:
      return jsonResponse(status, 'ACCESS_DENIED', 'Access to this data is not permitted.', requestId);
    case 404:
      return jsonResponse(status, 'RESOURCE_NOT_FOUND', 'The requested resource was not found.', requestId);
    case 409:
      return jsonResponse(status, 'RESOURCE_CONFLICT', 'The requested data is not available.', requestId);
    case 410:
      return jsonResponse(status, 'RESOURCE_EXPIRED', 'The requested retained data has expired.', requestId);
    case 429:
      return jsonResponse(status, 'RATE_LIMITED', 'Too many requests. Try again shortly.', requestId);
    default:
      return jsonResponse(status >= 400 && status < 500 ? status : 502, 'UPSTREAM_ERROR', 'The API request could not be completed.', requestId);
  }
}

async function boundedJsonBody(
  response: Response,
  maximumBytes = MAX_RESPONSE_BYTES,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|\s*$)/i.test(contentType)) {
    await response.body?.cancel();
    return null;
  }
  const declaredLength = response.headers.get('content-length');
  if (declaredLength && /^\d+$/.test(declaredLength) && Number(declaredLength) > maximumBytes) {
    await response.body?.cancel();
    return null;
  }
  const reader = response.body?.getReader();
  if (!reader) return null;

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
  return bytes;
}

function localFetchError(error: unknown, signal: AbortSignal): Response {
  const reason = signal.reason as { name?: string } | undefined;
  if (reason?.name === 'TimeoutError') {
    return jsonResponse(504, 'UPSTREAM_TIMEOUT', 'The API request timed out.');
  }
  if (signal.aborted) {
    return jsonResponse(499, 'REQUEST_CANCELED', 'The request was canceled.');
  }
  void error;
  return jsonResponse(502, 'UPSTREAM_UNAVAILABLE', 'The API request could not be completed.');
}

interface ForwardedCredentials {
  headers: Headers;
  credentialSecrets: string[];
}

/** Copies exactly one accepted credential form into fresh upstream headers. */
function forwardedCredentials(request: Request, config: ProxyConfig): ForwardedCredentials | Response {
  const headers = new Headers({ accept: 'application/json' });
  const credentialSecrets: string[] = [];
  if (config.authMode === 'oidc') {
    const cookie = canonicalSessionCookie(request);
    if (!cookie.valid) {
      return jsonResponse(401, 'AUTHENTICATION_REQUIRED', 'Authentication is required.');
    }
    if (cookie.value) headers.set('cookie', `${SESSION_COOKIE_NAME}=${cookie.value}`);
  } else {
    const authorization = request.headers.get('authorization');
    const developmentSubject = request.headers.get('x-repocheck-user');
    if (authorization !== null) {
      if (!BEARER.test(authorization)) {
        return jsonResponse(401, 'AUTHENTICATION_REQUIRED', 'Authentication is required.');
      }
      headers.set('authorization', authorization);
      credentialSecrets.push(authorization.slice('Bearer '.length));
    } else if (developmentSubject !== null) {
      if (!config.allowDevelopment) {
        return jsonResponse(401, 'AUTHENTICATION_REQUIRED', 'Authentication is required.');
      }
      if (!developmentSubject || developmentSubject.length > 512 || /[\u0000-\u001f\u007f]/.test(developmentSubject)) {
        return jsonResponse(400, 'INVALID_CREDENTIAL', 'The development credential is invalid.');
      }
      headers.set('x-repocheck-user', developmentSubject);
      credentialSecrets.push(developmentSubject);
    }
  }
  return { headers, credentialSecrets };
}

/** Shared upstream checks: no redirects, same API origin, bounded JSON, safe request id. */
async function relayUpstream(
  upstream: Response,
  baseUrl: URL,
  credentialSecrets: string[],
  signal: AbortSignal,
  failure: (upstream: Response, requestId: string | null) => Promise<Response>,
  maximumBytes = MAX_RESPONSE_BYTES,
): Promise<Response> {
  if (upstream.redirected) {
    await upstream.body?.cancel();
    return jsonResponse(502, 'UPSTREAM_REDIRECT_REJECTED', 'The API request could not be completed.');
  }
  if (upstream.url) {
    try {
      if (new URL(upstream.url).origin !== baseUrl.origin) {
        await upstream.body?.cancel();
        return jsonResponse(502, 'UPSTREAM_ORIGIN_REJECTED', 'The API request could not be completed.');
      }
    } catch {
      await upstream.body?.cancel();
      return jsonResponse(502, 'UPSTREAM_ORIGIN_REJECTED', 'The API request could not be completed.');
    }
  }

  const requestId = safeRequestId(upstream, credentialSecrets);
  if (!upstream.ok) {
    return failure(upstream, requestId);
  }

  let body: Uint8Array<ArrayBuffer> | null;
  try {
    body = await boundedJsonBody(upstream, maximumBytes);
  } catch (error) {
    return localFetchError(error, signal);
  }
  if (!body) {
    return jsonResponse(502, 'INVALID_UPSTREAM_RESPONSE', 'The API returned an invalid response.', requestId);
  }
  const responseHeaders = new Headers({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  if (requestId) responseHeaders.set('x-request-id', requestId);
  return new Response(body, { status: upstream.status, headers: responseHeaders });
}

/** Same-origin, GET-only transport for the deliberately small browser API surface. */
export async function proxyGet(
  request: Request,
  path: string[],
  config: ProxyConfig,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== 'GET') {
    return jsonResponse(405, 'METHOD_NOT_ALLOWED', 'Only GET requests are supported.');
  }

  let incomingUrl: URL;
  try {
    incomingUrl = new URL(request.url);
  } catch {
    return jsonResponse(400, 'INVALID_REQUEST_PATH', 'The request path is invalid.');
  }
  const expectedPath = `/api/browse/${path.join('/')}`;
  if (
    incomingUrl.pathname !== expectedPath ||
    incomingUrl.pathname.includes('%') ||
    !isAllowedPath(path) ||
    path[0] === 'agent-tasks' && path.length === 3 && path[2] === 'outcomes' && Boolean(incomingUrl.search)
  ) {
    return jsonResponse(400, 'INVALID_REQUEST_PATH', 'The request path is invalid.');
  }

  const baseUrl = safeApiBaseUrl(config.apiBaseUrl);
  if (!baseUrl) {
    return jsonResponse(500, 'PROXY_CONFIGURATION_ERROR', 'The API proxy is not configured.');
  }

  const forwarded = forwardedCredentials(request, config);
  if (forwarded instanceof Response) return forwarded;
  const { headers, credentialSecrets } = forwarded;

  const targetUrl = new URL(`/api/v1/${path.join('/')}${incomingUrl.search}`, baseUrl);
  const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const signal = AbortSignal.any([request.signal, timeoutSignal]);
  let upstream: Response;
  try {
    upstream = await fetcher(targetUrl, {
      method: 'GET',
      headers,
      cache: 'no-store',
      redirect: 'error',
      signal,
    });
  } catch (error) {
    return localFetchError(error, signal);
  }

  return relayUpstream(upstream, baseUrl, credentialSecrets, signal, async (failed, requestId) => {
    if (failed.status === 410 && path.length === 5 && path[0] === 'collectors' && path[2] === 'inventory' && path[3] === 'snapshots') {
      return inventoryRetirementFailure(failed, requestId);
    }
    await failed.body?.cancel();
    return upstreamError(failed.status, requestId);
  }, path.length === 4 && path[0] === 'lab' && path[1] === 'runs' && path[3] === 'receipt' ? 65536 : MAX_RESPONSE_BYTES);
}

const CHANGE_BODY_LIMIT = 8192;
const CSRF_VALUE = /^[0-9a-f]{64}$/;
export const CHANGE_ERROR_CODES: Readonly<Record<string, string>> = {
  SBOM_ALREADY_CURRENT: 'This document already uses the current enabled adapter. No new reading was created.',
  SBOM_SUPERSEDED: 'A newer reading exists. Refresh and open that reading before reprocessing.',
  SBOM_INGEST_PAUSED: 'SBOM registration and reprocessing are temporarily paused.',
  SBOM_ADAPTER_UNAVAILABLE: 'No enabled adapter can read this SBOM format.',
  SBOM_EVIDENCE_UNAVAILABLE: 'The retained SBOM document could not be verified or read.',
  SBOM_EVIDENCE_INVALID: 'The retained evidence is not a supported SBOM object.',
  SBOM_LIMIT_EXCEEDED: 'The SBOM exceeds the supported size, count or nesting limits.',
  SBOM_UNSUPPORTED_VERSION: 'The enabled adapter does not support this SBOM version.',
  SBOM_UNSUPPORTED_FORMAT: 'The enabled adapters do not support this SBOM format.',
  SBOM_NOT_FOUND: 'The requested SBOM was not found.',
  SBOM_ACCESS_DENIED: 'Your role does not permit this SBOM action.',
  SBOM_INVALID_REQUEST: 'The SBOM action was not accepted.',
  SBOM_INTERNAL_ERROR: 'The SBOM reading could not be created.',
  EVIDENCE_RAW_RETIRING: 'The raw evidence is being retired. Retained metadata and normalized history remain readable.',
  EVIDENCE_RAW_RETIRED: 'The raw evidence was retired. This action requires new available evidence.',
  EVIDENCE_RAW_RETENTION_INTEGRITY: 'Raw evidence retirement metadata could not be verified.',
  EXTERNAL_EXECUTOR_UNQUALIFIED: 'Execution requires current signed native qualification for this exact assessment profile.',
  EXTERNAL_PROFILE_UNAVAILABLE: 'The assessment profile is revoked or its approved offline databases are no longer current.',
  EXTERNAL_ALREADY_ACCEPTED: 'This assessment already has retained scan evidence. Refresh to inspect its result.',
  EXTERNAL_RETRY_UNAVAILABLE: 'This request cannot be retried in its current state or has used its three attempts.',
  EXTERNAL_QUALIFICATION_CONFLICT: 'That qualification identifier already binds different retained evidence.',
  EXTERNAL_QUALIFICATION_BUDGET_EXCEEDED: 'Qualification history exceeds the verification budget. Revoke unavailable qualifications before retrying.',
  EXTERNAL_QUEUE_FULL: 'The bounded assessment queue is full. Finish or cancel pending requests before retrying.',
  EXTERNAL_PROVIDER_NOT_ALLOWED: 'Only github.com and Gitea origins allow-listed by the operator can be assessed.',
  WATCH_EXISTS: 'This repository branch is already watched in this organisation.',
  WATCH_NOT_FOUND: 'The repository watch was not found. Refresh the watch list.',
  WATCH_PROJECT_NOT_FOUND: 'The project was not found in this organisation.',
  WATCH_PROJECT_ARCHIVED: 'Archived projects cannot receive new repository watches.',
  WATCH_REPOSITORY_REGISTRATION_DENIED: 'Registering a new repository requires an administrator. Ask one to add it, or watch a repository already registered in this project.',
  WATCH_ASSESSMENT_RUNNING: 'An assessment for this watch is still queued or running. Wait for it to finish.',
  EXTERNAL_INTEGRITY_ERROR: 'The retained assessment evidence could not be verified.',
  ESTATE_INTEGRITY_ERROR: 'The retained estate evidence could not be verified. Refresh before continuing.',
  ESTATE_BUDGET_EXCEEDED: 'This host exceeds the bounded estate evaluation size. Narrow its inventory before retrying.',
  ESTATE_NOT_FOUND: 'The estate decision was not found for this host and organisation.',
  ESTATE_SCHEDULE_REVISION_CONFLICT: 'This schedule changed in another session. Refresh it and review the current settings before saving again.',
  ESTATE_JOB_RETRY_EXHAUSTED: 'The scheduled assessment exhausted its retry budget. Review the execution history; the next interval remains separate.',
  ESTATE_JOB_INTEGRITY_ERROR: 'The scheduled assessment could not verify its retained policy or evidence.',
  ESTATE_JOB_INPUT_UNAVAILABLE: 'The scheduled assessment could not obtain the required bounded host evidence.',
  ESTATE_JOB_CANCELLED: 'The scheduled assessment was cancelled because its execution authority changed.',
  INTELLIGENCE_CONFIGURATION_CONFLICT: 'This feed configuration changed in another session. Refresh and review it before saving again.',
  INTELLIGENCE_CONFIGURATION_INVALID: 'Use the fixed provider and a bounded list of canonical CVE identifiers.',
  INTELLIGENCE_DEMO_READ_ONLY: 'Live intelligence refresh cannot be enabled in the synthetic demo.',
  INTELLIGENCE_UNAVAILABLE: 'Feed configuration is temporarily unavailable. Refresh before continuing.',
  INTELLIGENCE_ACCESS_DENIED: 'This action requires human intelligence management access.',
  INTELLIGENCE_NOT_FOUND: 'The feed configuration was not found for this organisation.',
  RUNTIME_SCAN_INVENTORY_STALE: 'Refresh the host inventory before requesting scans.',
  RUNTIME_SCAN_PROFILE_EXPIRED: 'The approved scanner databases expired. Prepare and approve a refreshed profile.',
  RUNTIME_SCAN_PROFILE_REVOKED: 'This runtime scan profile was revoked.',
  NEXUS_BUDGET_EXCEEDED: 'This scene exceeds its size budget. Select fewer hosts; the paged runtime inventory remains available.',
  NEXUS_INTEGRITY_ERROR: 'The retained runtime evidence could not be verified.',
  NEXUS_INVALID_REQUEST: 'Select one to five hosts and valid snapshot or Finding references.',
  NEXUS_NOT_FOUND: 'This runtime relationship was not found in the selected scope.',
  NEXUS_CAPTURE_QUOTA_EXCEEDED: 'The capture quota for this organisation has been reached. Existing history remains available.',
  NEXUS_CAPTURE_BUDGET_EXCEEDED: 'This canonical scope exceeds the bounded history projection. Narrow the scope and retry.',
  NEXUS_CAPTURE_INTEGRITY_ERROR: 'The retained capture manifest or source evidence could not be verified.',
  NEXUS_CAPTURE_EXPIRED: 'This capture is outside its history availability period. Current facts were not substituted.',
  NEXUS_CAPTURE_NOT_FOUND: 'No retained capture was found for this organisation and scope.',
  NEXUS_CAPTURE_CONFLICT: 'This request identity or comparison refers to a different capture scope. Review the selected scope.',
  NEXUS_CAPTURE_REQUEST_CONFLICT: 'This capture request identity was already used for different scope. Start a new capture request.',
  NEXUS_CAPTURE_SCOPE_MISMATCH: 'Choose two captures of the same scene, selector and projection version.',
  NEXUS_CAPTURE_INVALID_REQUEST: 'Choose a supported canonical scene and valid scope selectors.',
  NEXUS_CAPTURE_EVIDENCE_UNAVAILABLE: 'The retained capture evidence is unavailable. Current facts were not substituted.',
  NEXUS_CAPTURE_ACCESS_DENIED: 'This account cannot perform that capture operation.',
  NEXUS_CAPTURE_BUSY: 'Concurrent updates prevented this capture. Retry the same capture request.',
  LAB_CHALLENGE_VERSION_CONFLICT: 'That challenge version already exists with different contents. Choose a new version.',
  LAB_CHALLENGE_NOT_FOUND: 'The challenge version was not found in this organisation.',
  LAB_CHALLENGE_INTEGRITY_ERROR: 'The retained challenge manifest or source evidence could not be verified.',
  LAB_EVIDENCE_UNAVAILABLE: 'The challenge source evidence is currently unavailable. No execution was started.',
  LAB_BODY_TOO_LARGE: 'The Lab request exceeds its bounded input size.',
  LAB_INVALID_REQUEST: 'The Lab request does not match the supported contract.',
  LAB_ACCESS_DENIED: 'This account cannot perform that challenge operation.',
  LAB_AUTHENTICATION_REQUIRED: 'Reconnect before accessing Agent Lab.',
  LAB_EXECUTION_DISABLED: 'Candidate execution is disabled by the operator.',
  LAB_EXECUTOR_UNQUALIFIED: 'This profile has no current trusted native execution qualification.',
  LAB_EXECUTOR_REVOKED: 'The executor qualification was revoked. Review its replacement before retrying.',
  LAB_EXECUTION_PROFILE_INVALID: 'The execution profile does not match the fixed supported isolation contract.',
  LAB_EXECUTION_PROFILE_NOT_FOUND: 'That execution profile was not found in this organisation.',
  LAB_EXECUTION_QUALIFICATION_INVALID: 'The signed qualification could not be verified for this execution profile.',
  LAB_QUALIFICATION_INVALID: 'The signed qualification could not be verified for this execution profile.',
  LAB_QUALIFICATION_NOT_FOUND: 'That qualification was not found in this organisation.',
  LAB_EXECUTION_INTEGRITY_ERROR: 'The retained run, receipt or qualification could not be verified.',
  LAB_RUN_NOT_FOUND: 'That run was not found in this organisation.',
  LAB_RUN_COMPARISON_INCOMPATIBLE: 'Choose runs with the same challenge version and execution profile digest.',
  LAB_CANDIDATE_PLAN_NOT_FOUND: 'That candidate plan was not found in this organisation.',
  LAB_CANDIDATE_PLAN_INTEGRITY_ERROR: 'The retained candidate plan, reservations or linked runs could not be verified.',
  LAB_CANDIDATE_PLAN_REQUEST_CONFLICT: 'This request identifier already belongs to a different candidate plan.',
  LAB_CANDIDATE_PLAN_QUOTA_EXCEEDED: 'The daily or retained candidate-plan allowance has been reached.',
  LAB_CANDIDATE_PLAN_SLOT_CONFLICT: 'The candidate or execution contract does not match this reserved plan slot.',
  LAB_CANDIDATE_PLAN_ORDER_CONFLICT: 'Complete or cancel earlier assigned runs before submitting this slot.',
  LAB_RUN_REQUEST_CONFLICT: 'This request identifier already belongs to a different candidate or profile.',
  LAB_RUN_LIMIT: 'The bounded run allowance has been reached. Review existing runs before submitting more.',
  LAB_RUN_QUOTA_EXCEEDED: 'The bounded active or daily run allowance has been reached. Review existing runs before submitting more.',
  LAB_BUDGET_EXCEEDED: 'This operation exceeds the fixed Lab resource allowance.',
  LAB_RUN_ALREADY_ACCEPTED: 'This run already has an accepted result and can no longer be cancelled.',
  LAB_RUN_RESULT_UNAVAILABLE: 'This run has no accepted receipt to export.',
  LAB_QUALIFICATION_CONFLICT: 'This qualification identifier already belongs to a different signed envelope.',
  LAB_REQUEST_UNAVAILABLE: 'Lab is temporarily unavailable. Retry with the same reviewed request identifier.',
  LAB_CHALLENGE_WITHDRAWN: 'This challenge was withdrawn and cannot accept new execution results.',
  LAB_EXECUTION_LEASE_EXPIRED: 'The execution attempt expired before its result could be accepted.',
  LAB_EXECUTION_CANCELLED: 'This execution was cancelled.',
  RUNTIME_SCAN_GRANT_REQUIRED: 'An administrator must create an active scan grant for this host and profile.',
  COLLECTOR_INVALID_REQUEST: 'The Collector request was not accepted.',
  RUNTIME_ARTIFACT_PROOF_INVALID: 'The exact manifest content path could not be verified.',
  RUNTIME_ARTIFACT_CONFIG_NOT_FOUND: 'That config was not observed in the selected complete inventory snapshot.',
  RUNTIME_ARTIFACT_COMPONENT_NOT_FOUND: 'The requested component was not found in this organisation.',
  COLLECTOR_NOT_FOUND: 'The Collector was not found in this organisation.',
  COLLECTOR_ACCESS_DENIED: 'Only authorised human administrators can manage host enrollment.',
  COLLECTOR_HOST_ALREADY_ENROLLED: 'This host already has an active Collector. Revoke it before enrolling again.',
  PASSPORT_INVALID_REQUEST: 'Select a retained release decision to issue a passport.',
  PASSPORT_NOT_FOUND: 'The passport was not found in this organisation.',
  PASSPORT_INTEGRITY_FAILED: 'The retained passport could not be verified.',
  PASSPORT_METADATA_MISSING: 'Referenced evidence metadata is unavailable; a passport cannot be issued.',
  PASSPORT_TOO_LARGE: 'This passport exceeds the bounded metadata export size.',
  PASSPORT_ISSUANCE_CONFLICT: 'Passport issuance changed concurrently. Refresh the release decision before retrying.',
  PASSPORT_SNAPSHOT_CONFLICT: 'This request identifier already belongs to another passport evidence snapshot.',
  PASSPORT_QUOTA_EXCEEDED: 'The bounded evidence snapshot allowance has been reached.',
  PASSPORT_EVIDENCE_UNAVAILABLE: 'Retained evidence could not be verified. No new snapshot was recorded.',
  PASSPORT_SNAPSHOT_EVIDENCE_UNAVAILABLE: 'Retained evidence could not be verified. No new snapshot was recorded.',
  PASSPORT_SNAPSHOT_QUOTA_EXCEEDED: 'The bounded daily or per-passport evidence snapshot allowance has been reached.',
  PASSPORT_SNAPSHOT_TOO_LARGE: 'This evidence snapshot exceeds the fixed verification or metadata limit.',
  PASSPORT_ACCESS_DENIED: 'This operation requires a human security analyst or administrator.',
  PASSPORT_SUPPLEMENT_BINDING_MISMATCH: 'Select an artifact record bound to this Passport and its retained provenance.',
  PASSPORT_SUPPLEMENT_CONFLICT: 'This request already belongs to another supplement. Refresh before creating a new request.',
  PASSPORT_SUPPLEMENT_RECORD_UNAVAILABLE: 'The selected artifact evidence record could not be verified.',
  PASSPORT_SUPPLEMENT_QUOTA_EXCEEDED: 'The daily or per-Passport supplement allowance has been reached.',
  ARTIFACT_EVIDENCE_ACCESS_DENIED: 'A security analyst, administrator or scoped CI producer is required.',
  ARTIFACT_EVIDENCE_CONFLICT: 'This request already belongs to another artifact evidence registration.',
  ARTIFACT_EVIDENCE_BINDING_MISMATCH: 'The evidence must match the exact artifact, repository revision and provenance.',
  ARTIFACT_EVIDENCE_INTEGRITY_FAILED: 'Retained artifact evidence metadata could not be verified.',
  ARTIFACT_EVIDENCE_INVALID: 'Provide a valid retained artifact-test-evidence-v1 attestation.',
  ARTIFACT_EVIDENCE_LIMIT_EXCEEDED: 'The artifact evidence exceeds its bounded size or case limit.',
  ARTIFACT_EVIDENCE_NOT_FOUND: 'The artifact evidence reference was not found in this organisation.',
  ARTIFACT_EVIDENCE_OBJECT_INVALID: 'Select retained JSON attestation evidence.',
  ARTIFACT_EVIDENCE_OBJECT_UNAVAILABLE: 'The exact retained attestation bytes could not be verified.',
  ARTIFACT_EVIDENCE_INGEST_PAUSED: 'Artifact evidence registration is paused by the operator.',
  EVIDENCE_RETIRED: 'This unreferenced report was retired under its retention policy. Historical disposal metadata remains retained.',
  WORK_INVALID_REQUEST: 'The change was not accepted.',
  WORK_ASSIGNEE_INVALID: 'The assignee is not an active member of this organisation.',
  WORK_DUE_DATE_INVALID: 'The due date must not be in the past.',
  WORK_VERSION_CONFLICT: 'Someone else changed this Finding. Reload and try again.',
  WORK_TRANSITION_REFUSED: 'This status change is not allowed.',
  WORK_NO_CHANGE: 'That value is already set.',
  WORK_WRITES_DISABLED: 'Work changes are temporarily disabled.',
  WORK_ACCESS_DENIED: 'Your role cannot change Finding work.',
  WORK_BULK_DISABLED: 'Bulk changes are temporarily disabled; single changes still work.',
  EXCEPTION_INVALID_REQUEST: 'The exception was not accepted.',
  EXCEPTION_EXPIRY_INVALID: 'Expiry must be in the future and at most 365 days away; a review date must fall before it.',
  EXCEPTION_EVIDENCE_INVALID: 'Linked evidence must be retained evidence of this organisation.',
  EXCEPTION_OWNER_INVALID: 'The owner is not an active member of this organisation.',
  EXCEPTION_PENDING: 'This Finding already has a pending exception request.',
  EXCEPTION_VERSION_CONFLICT: 'Someone else changed this exception. Reload and try again.',
  EXCEPTION_NOT_PENDING: 'Only a pending request can be decided.',
  EXCEPTION_NOT_REVOCABLE: 'Only a pending or effective exception can be revoked.',
  EXCEPTION_EXPIRED: 'This exception has expired and cannot change.',
  EXCEPTION_SELF_APPROVAL: 'You requested this exception, so someone else must decide it.',
  EXCEPTION_REQUESTS_PAUSED: 'New exception requests are temporarily paused.',
  EXCEPTION_ACCESS_DENIED: 'Your role cannot change exceptions.',
  REMEDIATION_INVALID_REQUEST: 'The remediation change was not accepted.',
  REMEDIATION_TARGET_INVALID: "The fix must be a verified commit of the Finding's repository.",
  REMEDIATION_UNSUPPORTED_LINEAGE: 'Only repository Findings can be remediated and verified.',
  REMEDIATION_NOT_ACTIVE: 'Only an active Finding can get a remediation attempt.',
  REMEDIATION_OPEN: 'This Finding already has an open remediation attempt.',
  REMEDIATION_NO_BASELINE: 'No profile-bound scan observed this Finding, so there is nothing to compare with.',
  REMEDIATION_VERSION_CONFLICT: 'Someone else changed this remediation. Reload and try again.',
  REMEDIATION_CLOSED: 'This remediation attempt is closed.',
  REMEDIATION_NOT_PENDING: 'Submit a fix commit before verifying.',
  REMEDIATION_WRITES_PAUSED: 'New remediation attempts are temporarily paused.',
  REMEDIATION_ACCESS_DENIED: 'Your role cannot change remediations.',
  POLICY_INVALID_REQUEST: 'The policy request was not accepted.',
  POLICY_ACCESS_DENIED: 'Your role cannot do this with policies.',
  POLICY_ACTIVATION_CONFLICT: 'The active policy changed. Reload and try again.',
  POLICY_ALREADY_ACTIVE: 'This policy version is already active.',
  POLICY_NOT_FOUND: 'The policy version or scan was not found.',
  POLICY_SCAN_NOT_FOUND: 'Both scans must exist in this organisation.',
  POLICY_EVALUATION_PAUSED: 'Policy evaluation is temporarily paused.',
  AGENT_ACCESS_DENIED: 'Only administrators can revoke agent identities.',
  AGENT_NOT_FOUND: 'This agent identity no longer exists.',
  LESSON_INVALID_REQUEST: 'The lesson was not accepted.',
  LESSON_ACCESS_DENIED: 'Your role cannot curate lessons.',
  LESSON_KEY_EXISTS: 'A lesson with this key already exists.',
  LESSON_EVIDENCE_INVALID: 'Evidence must be a Finding, remediation, scan or policy decision of this organisation.',
  LESSON_CONTRADICTION_INVALID: 'Contradicted lessons must be other existing lessons.',
  LESSON_EVIDENCE_REQUIRED: 'A lesson needs evidence before it can become active.',
  LESSON_SELF_REVIEW: 'You proposed this version, so someone else must review it.',
  LESSON_REVIEW_PENDING: 'This lesson already has a version waiting for review.',
  LESSON_VERSION_CONFLICT: 'The lesson changed. Reload and try again.',
  LESSON_NOT_PROPOSED: 'Only a proposed version can be reviewed.',
  LESSON_NOT_ACTIVE: 'Only an active lesson can be deprecated.',
  LESSON_RETRIEVAL_PAUSED: 'Lesson retrieval is temporarily paused.',
  LESSON_NOT_FOUND: 'The lesson or project was not found.',
  CANDIDATE_NOT_OPEN: 'This candidate was already promoted, dismissed or replaced.',
  CANDIDATES_PAUSED: 'Candidate generation is temporarily paused.',
  FEEDBACK_NOT_RECEIVED: 'Feedback is only accepted for lessons you received.',
  FEEDBACK_ALREADY_GIVEN: 'You already gave feedback on this lesson version.',
  TASK_ACCESS_DENIED: 'Only security analysts and administrators prepare or cancel agent tasks.',
  TASK_INVALID_REQUEST: 'The agent task was not accepted.',
  TASK_NOT_FOUND: 'The finding or task was not found.',
  TASK_AGENT_NOT_FOUND: 'Choose an active agent identity.',
  TASK_UNSUPPORTED_LINEAGE: 'Only repository findings can be prepared for an agent.',
  TASK_FINDING_NOT_ACTIVE: 'Only an active finding can be prepared for an agent.',
  TASK_NO_REVISION: 'No profile-bound scan observed this finding, so there is no revision to work from.',
  TASK_OPEN: 'This finding already has an open agent task.',
  TASK_IDEMPOTENCY_CONFLICT: 'This request was already used for a different task.',
  TASK_VERSION_CONFLICT: 'The task changed. Reload and try again.',
  TASK_CLOSED: 'The task is already cancelled.',
  OUTCOME_SELF_VERIFICATION: 'An agent identity cannot verify agent work.',
  ACCESS_DENIED: 'Only administrators can manage access.',
  ACCESS_INVALID_REQUEST: 'The access change was not accepted. Review the selected account, role, assignments or credential settings.',
  ACCESS_REVISION_CONFLICT: 'Local access changed or the selection is unchanged. Refresh and review before saving again.',
  ACCESS_LAST_ADMIN: 'Another enabled local administrator is required before this role can change.',
  ACCESS_READ_ONLY: 'Local access changes are unavailable in the synthetic demo.',
  ACCESS_SCOPE_NOT_ALLOWED: 'This kind of identity may not hold one of the chosen scopes.',
  ACCESS_NAME_EXISTS: 'An identity with this name already exists.',
  ACCESS_NOT_FOUND: 'The access record was not found in this organisation.',
  ACCESS_REVOKED: 'The identity is revoked; create a new one instead.',
  POLICY_DEFINITION_INVALID: 'The policy draft does not match the policy schema.',
  POLICY_VERSION_EXISTS: 'A policy version with this name already exists.',
  SLA_ACCESS_DENIED: 'Only administrators can configure SLA targets.',
  SLA_INVALID_QUERY: 'The SLA targets were not accepted.',
  SLA_NOT_FOUND: 'The project was not found.',
  SLA_CONFLICT: 'This SLA version name is already used with different targets.',
  GITEA_ACCESS_DENIED: 'Only administrators can connect repositories.',
  GITEA_INVALID_REQUEST: 'The repository binding was not accepted.',
  GITEA_INTEGRATION_DISABLED: 'The Gitea integration is not enabled by the operator.',
  GITEA_BINDING_EXISTS: 'This Gitea repository is already connected.',
  GITEA_NOT_FOUND: 'The repository or binding was not found.',
  PROVENANCE_ACCESS_DENIED: 'Your role cannot change provenance trust.',
  PROVENANCE_INVALID_REQUEST: 'The request was not accepted.',
  PROVENANCE_TRUST_KEY_INVALID: 'Paste one PEM public key (P-256 or Ed25519). Never paste a private key.',
  PROVENANCE_TRUST_ROOT_EXISTS: 'A trust root with this key or name already exists.',
  PROVENANCE_NOT_FOUND: 'The statement or trust root was not found.',
  PROVENANCE_EVIDENCE_UNAVAILABLE: 'The signed evidence could not be read and verified.',
  PROVENANCE_INVALID: 'The evidence is not a well-formed signature envelope.',
};

async function readFailureCode(upstream: Response, maximumBytes?: number): Promise<string | null> {
  const body = await boundedJsonBody(upstream, maximumBytes).catch(() => null);
  if (!body) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(body)) as { error?: { code?: unknown } };
    const candidate = parsed.error?.code;
    return typeof candidate === 'string' ? candidate : null;
  } catch {
    return null;
  }
}

async function inventoryRetirementFailure(upstream: Response, requestId: string | null): Promise<Response> {
  const code = await readFailureCode(upstream, 8192);
  return code === 'COLLECTOR_INVENTORY_RETIRED'
    ? jsonResponse(410, code, 'Detailed inventory was retired for this snapshot.', requestId)
    : upstreamError(upstream.status, requestId);
}

async function changeFailure(upstream: Response, requestId: string | null): Promise<Response> {
  // Only fixed, allowlisted API codes cross the proxy; messages are local text.
  const code = await readFailureCode(upstream);
  if (code === null || !Object.hasOwn(CHANGE_ERROR_CODES, code)) return upstreamError(upstream.status, requestId);
  return jsonResponse(upstream.status, code, CHANGE_ERROR_CODES[code], requestId);
}

async function boundedRequestBody(request: Request, limit = CHANGE_BODY_LIMIT): Promise<Uint8Array<ArrayBuffer> | null> {
  const declared = request.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > limit)) return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (total === 0) return null;
  const bytes = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/** The only browser mutations: Finding work (single and bulk), exception decisions, remediation steps and policy decisions/activation. */
function isArtifactLinkQuery(path: string[]): boolean {
  return path.length === 7 && path[0] === 'collectors' && isUuid(path[1]) && path[2] === 'inventory'
    && path[3] === 'snapshots' && isUuid(path[4]) && path[5] === 'artifact-links' && path[6] === 'query';
}

function isAllowedChange(path: string[]): boolean {
  if (isArtifactLinkQuery(path)) return true;
  if (path[0] === 'artifact-evidence' && path.length === 2 && path[1] === 'uploads') return true;
  if(path[0]==='nexus')return path.length===2&&path[1]==='captures';
  if (path[0] === 'lab') return path.length === 2 && ['challenges', 'runs', 'candidate-plans', 'execution-profiles', 'execution-qualifications'].includes(path[1]) || path.length === 4 && isUuid(path[2]) && (path[1] === 'challenges' && path[3] === 'withdraw' || path[1] === 'runs' && path[3] === 'cancel' || path[1] === 'execution-qualifications' && path[3] === 'revoke');
  const [resource, id, action] = path;
  if (resource === 'v2') return path.length === 2 && ['projects', 'repositories'].includes(id)
    || id === 'repositories' && isUuid(path[2] ?? '') && (path.length === 4 && path[3] === 'inventory-verifiers'
      || path.length === 6 && isUuid(path[4] ?? '') && (path[3] === 'branches' && path[5] === 'tracking' || path[3] === 'inventory-verifiers' && path[5] === 'revoke'));
  if (resource === 'admin' && id === 'human-access' && path.length === 3 && isUuid(action)) return true;
  // Administrators queue one test notification; the API enforces the role.
  if (resource === 'notifications') return path.length === 2 && id === 'test';
  if (resource === 'passports' && path.length === 3 && isUuid(id) && ['evidence-snapshots', 'supplements'].includes(action)) return true;
  if (resource === 'intelligence') return path.length === 4 && id === 'providers' && ['cisa-kev', 'first-epss'].includes(action) && path[3] === 'configuration';
  // Repository watches: create, settings, scan now and remove; the API enforces roles.
  if (resource === 'external-assessments') return path.length === 1
    || path.length === 2 && ['profiles', 'qualifications', 'watches'].includes(id)
    || path.length === 4 && id === 'watches' && isUuid(action) && ['settings', 'scan', 'remove'].includes(path[3])
    || path.length === 3 && isUuid(id) && ['cancel', 'retry'].includes(action)
    || path.length === 4 && ['profiles', 'qualifications'].includes(id) && isUuid(action) && path[3] === 'revoke';
  if (resource === 'collectors') return (path.length === 2 && id === 'enrollments')
    || (path.length === 4 && id === 'enrollments' && isUuid(action) && path[3] === 'cancel')
    || (path.length === 3 && isUuid(id) && ['revoke', 'scan-grants', 'scans', 'estate-evaluations', 'estate-schedule'].includes(action))
    || (path.length === 5 && isUuid(id) && isUuid(path[3]) && (action === 'scan-grants' && path[4] === 'revoke' || action === 'scans' && path[4] === 'cancel'));
  if (resource === 'runtime') return id === 'scan-profiles' && (path.length === 2 || path.length === 4 && isUuid(action) && path[3] === 'revoke');
  if (path.length === 1) return resource === 'policy-evaluations' || resource === 'lessons' || resource === 'agent-tasks' || resource === 'passports' || resource === 'artifact-evidence';
  if (path.length === 4) {
    return (resource === 'agents' && id === 'identities' && isUuid(action) && path[3] === 'revoke')
      || (resource === 'admin' && id === 'projects' && isUuid(action) && path[3] === 'sla-policy')
      || (resource === 'provenance' && id === 'trust-roots' && isUuid(action) && path[3] === 'revoke');
  }
  // Settings: identities, SLA targets and Gitea bindings (administrators only, enforced by the API).
  if (path.length === 5) {
    return (resource === 'admin' && id === 'access' && action === 'identities' && isUuid(path[3]) && (path[4] === 'rotate' || path[4] === 'revoke'))
      || (resource === 'integrations' && id === 'gitea' && action === 'bindings' && isUuid(path[3]) && path[4] === 'disable');
  }
  if (path.length === 3 && resource === 'admin' && id === 'access' && action === 'identities') return true;
  if (path.length === 3 && resource === 'integrations' && id === 'gitea' && action === 'bindings') return true;
  if (path.length === 2 && resource === 'provenance' && id === 'trust-roots') return true;
  if (path.length === 3 && resource === 'provenance' && isUuid(id) && action === 'verifications') return true;
  if (path.length === 2) {
    return (resource === 'finding-work' && id === 'bulk') || (resource === 'policies' && (id === 'activations' || id === 'versions')) || (resource === 'releases' && id === 'evaluations')
      || (resource === 'lessons' && (id === 'search' || id === 'feedback')) || (resource === 'lesson-candidates' && id === 'generate');
  }
  if (path.length !== 3 || !isUuid(id)) return false;
  if (resource === 'sboms') return action === 'reprocess';
  if (resource === 'findings') return action === 'work' || action === 'exceptions' || action === 'remediations';
  if (resource === 'exceptions') return action === 'decision' || action === 'revoke';
  if (resource === 'remediations') return action === 'fix' || action === 'verify' || action === 'cancel';
  if (resource === 'lessons') return action === 'versions' || action === 'review' || action === 'deprecate';
  if (resource === 'lesson-candidates') return action === 'promote' || action === 'dismiss';
  if (resource === 'agent-tasks') return action === 'cancel' || action === 'outcomes';
  return false;
}

/**
 * Same-origin POST for the fixed change routes in `isAllowedChange`.
 *
 * The browser must send a same-origin `Origin`. In OIDC mode the session's
 * CSRF token and that origin are forwarded so the API applies its own check.
 */
export async function proxyChange(
  request: Request,
  path: string[],
  config: ProxyConfig,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== 'POST') {
    return jsonResponse(405, 'METHOD_NOT_ALLOWED', 'Only POST requests are supported.');
  }
  let incomingUrl: URL;
  try {
    incomingUrl = new URL(request.url);
  } catch {
    return jsonResponse(400, 'INVALID_REQUEST_PATH', 'The request path is invalid.');
  }
  if (
    !isAllowedChange(path) ||
    incomingUrl.pathname !== `/api/browse/${path.join('/')}` ||
    incomingUrl.search
  ) {
    return jsonResponse(400, 'INVALID_REQUEST_PATH', 'The request path is invalid.');
  }
  const origin = request.headers.get('origin');
  const expectedOrigin = browserOrigin(request, incomingUrl, config);
  if (expectedOrigin === null) {
    return jsonResponse(500, 'PROXY_CONFIGURATION_ERROR', 'The browser origin is not configured.');
  }
  if (origin === null || origin !== expectedOrigin) {
    return jsonResponse(403, 'CSRF_REJECTED', 'The request could not be verified.');
  }
  const contentType = (request.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') {
    return jsonResponse(400, 'INVALID_REQUEST', 'The change was not accepted.');
  }
  const baseUrl = safeApiBaseUrl(config.apiBaseUrl);
  if (!baseUrl) {
    return jsonResponse(500, 'PROXY_CONFIGURATION_ERROR', 'The API proxy is not configured.');
  }
  const forwarded = forwardedCredentials(request, config);
  if (forwarded instanceof Response) return forwarded;
  const { headers, credentialSecrets } = forwarded;
  if (config.authMode === 'oidc') {
    const csrf = request.headers.get('x-csrf-token');
    if (!csrf || !CSRF_VALUE.test(csrf)) {
      return jsonResponse(403, 'CSRF_REJECTED', 'The request could not be verified.');
    }
    headers.set('x-csrf-token', csrf);
    headers.set('origin', origin);
  }
  // A selection can contain 512 immutable config digests. Match this API route's
  // explicit 64 KiB budget while retaining the smaller budget for other writes.
  let bodyLimit = CHANGE_BODY_LIMIT;
  if (path.length === 2 && path[0] === 'lab' && ['challenges', 'runs'].includes(path[1])) bodyLimit = 2 * 1024 * 1024;
  else if (path.length === 2 && path[0] === 'artifact-evidence' && path[1] === 'uploads') bodyLimit = 2 * 1024 * 1024 + 8192;
  else if (isArtifactLinkQuery(path)) bodyLimit = 8 * 1024 * 1024 + 16384;
  else if (path.length === 2 && path[0] === 'lab' && path[1] === 'candidate-plans') bodyLimit = 8192;
  else if (path.length === 2 && path[0] === 'lab' && ['execution-profiles', 'execution-qualifications'].includes(path[1])
    || path.length === 3 && path[0] === 'collectors' && isUuid(path[1]) && path[2] === 'scans') bodyLimit = 65536;
  const body = await boundedRequestBody(request, bodyLimit).catch(() => null);
  if (!body) return jsonResponse(400, 'INVALID_REQUEST', 'The change was not accepted.');
  headers.set('content-type', 'application/json');

  const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const signal = AbortSignal.any([request.signal, timeoutSignal]);
  let upstream: Response;
  try {
    const upstreamPath = path[0] === 'v2' ? `/api/v2/${path.slice(1).join('/')}` : `/api/v1/${path.join('/')}`;
    upstream = await fetcher(new URL(upstreamPath, baseUrl), {
      method: 'POST',
      headers,
      body,
      cache: 'no-store',
      redirect: 'error',
      signal,
    });
  } catch (error) {
    return localFetchError(error, signal);
  }
  return relayUpstream(upstream, baseUrl, credentialSecrets, signal, (failed, requestId) =>
    failed.status === 410 && isArtifactLinkQuery(path)
      ? inventoryRetirementFailure(failed, requestId)
      : changeFailure(failed, requestId));
}
