export type Credentials =
  | { kind: 'token'; token: string }
  | { kind: 'development'; subject: string }
  | { kind: 'session' };

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;

  constructor(
    message: string,
    status: number,
    code: string,
    requestId: string | null = null,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

const API_PREFIX = '/api/v1';
const PROXY_PREFIX = '/api/browse';
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 15_000;
const EXACT_INVENTORY_SNAPSHOT = /^\/api\/browse\/collectors\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/inventory\/snapshots\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SAFE_REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function proxyPath(path: string, inventoryWrite = false): string {
  if (inventoryWrite && (path === '/api/v2/projects' || path === '/api/v2/repositories')) {
    return `${PROXY_PREFIX}/v2/${path.slice('/api/v2/'.length)}`;
  }
  if (inventoryWrite) {
    const id = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
    const match = new RegExp(`^/api/v2/repositories/${id}/(?:branches/${id}/tracking|inventory-verifiers(?:/${id}/revoke)?)$`).exec(path);
    if (match && match[0] === path) return `${PROXY_PREFIX}/v2/${path.slice('/api/v2/'.length)}`;
  }
  if (!path.startsWith(`${API_PREFIX}/`) || path.includes('#')) {
    throw new ApiError('The API path is invalid.', 0, 'INVALID_API_PATH');
  }

  let parsed: URL;
  try {
    parsed = new URL(path, 'http://vulnweave.invalid');
  } catch {
    throw new ApiError('The API path is invalid.', 0, 'INVALID_API_PATH');
  }
  if (
    parsed.origin !== 'http://vulnweave.invalid' ||
    parsed.username ||
    parsed.password ||
    !parsed.pathname.startsWith(`${API_PREFIX}/`)
  ) {
    throw new ApiError('The API path is invalid.', 0, 'INVALID_API_PATH');
  }

  return `${PROXY_PREFIX}${parsed.pathname.slice(API_PREFIX.length)}${parsed.search}`;
}

function credentialHeaders(credentials: Credentials): Headers {
  const headers = new Headers({ accept: 'application/json' });
  if (credentials.kind === 'token') {
    if (!credentials.token || /[\r\n]/.test(credentials.token)) {
      throw new ApiError('A valid service token is required.', 0, 'INVALID_CREDENTIALS');
    }
    headers.set('authorization', `Bearer ${credentials.token}`);
  } else if (credentials.kind === 'development') {
    if (!credentials.subject || /[\r\n]/.test(credentials.subject)) {
      throw new ApiError('A development subject is required.', 0, 'INVALID_CREDENTIALS');
    }
    headers.set('x-repocheck-user', credentials.subject);
  }
  return headers;
}

function messageForStatus(status: number): string {
  switch (status) {
    case 400:
    case 422:
      return 'The request was not accepted.';
    case 401:
      return 'Authentication is required. Reconnect with a valid credential.';
    case 403:
      return 'This connection does not have access to that data.';
    case 404:
      return 'The requested resource was not found.';
    case 409:
      return 'The requested data is not available in its current state.';
    case 410:
      return 'The requested retained data has expired. Choose another available record.';
    case 429:
      return 'Too many requests. Try again shortly.';
    default:
      return status >= 500
        ? 'The service could not complete the request.'
        : 'The request could not be completed.';
  }
}

function safeRequestId(
  response: Response,
  body: unknown,
  credentials: Credentials,
): string | null {
  const headerId = response.headers.get('x-request-id');
  let requestId = headerId && SAFE_REQUEST_ID.test(headerId) ? headerId : null;
  if (!requestId && typeof body === 'object' && body !== null && 'error' in body) {
    const error = (body as { error?: unknown }).error;
    if (typeof error === 'object' && error !== null && 'requestId' in error) {
      const bodyId = (error as { requestId?: unknown }).requestId;
      if (typeof bodyId === 'string' && SAFE_REQUEST_ID.test(bodyId)) requestId = bodyId;
    }
  }
  const secret = credentials.kind === 'token'
    ? credentials.token
    : credentials.kind === 'development'
      ? credentials.subject
      : '';
  return requestId && secret && requestId.includes(secret) ? null : requestId;
}

function codeForStatus(status: number): string {
  switch (status) {
    case 400:
    case 422:
      return 'INVALID_REQUEST';
    case 401:
      return 'AUTHENTICATION_REQUIRED';
    case 403:
      return 'ACCESS_DENIED';
    case 404:
      return 'RESOURCE_NOT_FOUND';
    case 410:
      return 'RESOURCE_EXPIRED';
    case 409:
      return 'RESOURCE_CONFLICT';
    case 429:
      return 'RATE_LIMITED';
    default:
      return status >= 500 ? 'UPSTREAM_ERROR' : 'API_REQUEST_FAILED';
  }
}

async function readBytes(response: Response, maximumBytes = MAX_RESPONSE_BYTES): Promise<Uint8Array<ArrayBuffer>> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|\s*$)/i.test(contentType)) {
    throw new ApiError('The service returned an invalid response.', response.status, 'INVALID_RESPONSE');
  }

  const reader = response.body?.getReader();
  if (!reader) {
    throw new ApiError('The service returned an invalid response.', response.status, 'INVALID_RESPONSE');
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        throw new ApiError('The service response was too large.', response.status, 'RESPONSE_TOO_LARGE');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function readJson(response: Response): Promise<unknown> {
  const bytes = await readBytes(response);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
  } catch {
    throw new ApiError('The service returned an invalid response.', response.status, 'INVALID_RESPONSE');
  }
}

function requestFailure(error: unknown, signal: AbortSignal): ApiError {
  if (signal.aborted) {
    const reason = signal.reason as { name?: string } | undefined;
    if (reason?.name === 'TimeoutError') {
      return new ApiError('The request timed out. Try again.', 0, 'REQUEST_TIMEOUT');
    }
    return new ApiError('The request was canceled.', 0, 'REQUEST_ABORTED');
  }
  if (error instanceof ApiError) return error;
  return new ApiError('The service could not be reached.', 0, 'REQUEST_FAILED');
}

/** Calls the same-origin browse proxy; credentials are sent only as request headers. */
export async function fetchApi<T>(
  path: string,
  credentials: Credentials,
  signal?: AbortSignal,
): Promise<T> {
  const proxyUrl = proxyPath(path);
  const headers = credentialHeaders(credentials);
  const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const requestSignal = signal
    ? AbortSignal.any([signal, timeoutSignal])
    : timeoutSignal;
  const origin =
    typeof globalThis.location === 'object' && globalThis.location
      ? globalThis.location.origin
      : 'http://localhost';

  let response: Response;
  try {
    response = await fetch(new URL(proxyUrl, origin), {
      method: 'GET',
      headers,
      signal: requestSignal,
      cache: 'no-store',
      credentials: credentials.kind === 'session' ? 'same-origin' : 'omit',
      redirect: 'error',
    });
  } catch (error) {
    throw requestFailure(error, requestSignal);
  }

  let body: unknown;
  try {
    body = await readJson(response);
  } catch (error) {
    throw requestFailure(error, requestSignal);
  }

  if (!response.ok) {
    // The proxy forwards this fixed code only for confirmed retirement.
    const retiredInventory = response.status === 410 && EXACT_INVENTORY_SNAPSHOT.test(proxyUrl)
      && typeof body === 'object' && body !== null
      && (body as { error?: { code?: unknown } }).error?.code === 'COLLECTOR_INVENTORY_RETIRED';
    throw new ApiError(
      messageForStatus(response.status),
      response.status,
      retiredInventory ? 'COLLECTOR_INVENTORY_RETIRED' : codeForStatus(response.status),
      safeRequestId(response, body, credentials),
    );
  }
  return body as T;
}

/** Exact metadata export bytes, through the same bounded authenticated proxy. */
export async function fetchPassportExport(path: string, credentials: Credentials, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  if (!/^\/api\/v1\/passports\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/export$/.test(path)) {
    throw new ApiError('The export path is invalid.', 0, 'INVALID_API_PATH');
  }
  return fetchMetadataExport(path,credentials,signal);
}

export async function fetchNexusCaptureExport(path: string, credentials: Credentials, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  if (!/^\/api\/v1\/nexus\/captures\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/export$/.test(path)) throw new ApiError('The export path is invalid.',0,'INVALID_API_PATH');
  return fetchMetadataExport(path,credentials,signal);
}

export async function fetchLabRunReceipt(path: string, credentials: Credentials, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  if (!path.endsWith('/receipt') || !/^\/api\/v1\/lab\/runs\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/receipt$/.test(path)) throw new ApiError('The receipt path is invalid.', 0, 'INVALID_API_PATH');
  return fetchMetadataExport(path, credentials, signal, 65536);
}

export async function fetchPassportEvidenceExport(path: string, credentials: Credentials, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
  if (!path.endsWith('/export') || !new RegExp(`^/api/v1/passports/${uuid}/evidence-snapshots/${uuid}/export$`).test(path)) throw new ApiError('The evidence snapshot export path is invalid.', 0, 'INVALID_API_PATH');
  return fetchMetadataExport(path, credentials, signal);
}

export async function fetchPassportSupplementExport(path: string, credentials: Credentials, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
  const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
  if (!path.endsWith('/export') || !new RegExp(`^/api/v1/passports/${uuid}/supplements/${uuid}/export$`).test(path)) throw new ApiError('The supplement export path is invalid.', 0, 'INVALID_API_PATH');
  return fetchMetadataExport(path, credentials, signal);
}

async function fetchMetadataExport(path: string, credentials: Credentials, signal?: AbortSignal, maximumBytes = MAX_RESPONSE_BYTES): Promise<Uint8Array<ArrayBuffer>> {
  const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const requestSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;
  const origin = typeof globalThis.location === 'object' && globalThis.location ? globalThis.location.origin : 'http://localhost';
  try {
    const response = await fetch(new URL(proxyPath(path), origin), {
      method: 'GET', headers: credentialHeaders(credentials), signal: requestSignal, cache: 'no-store',
      credentials: credentials.kind === 'session' ? 'same-origin' : 'omit', redirect: 'error',
    });
    if (!response.ok) {
      const body = await readJson(response);
      throw new ApiError(messageForStatus(response.status), response.status, codeForStatus(response.status), safeRequestId(response, body, credentials));
    }
    return await readBytes(response, maximumBytes);
  } catch (error) {
    throw requestFailure(error, requestSignal);
  }
}

const CHANGE_CODE = /^(?:WORK|EXCEPTION|REMEDIATION|POLICY|ESTATE|INTELLIGENCE|EXTERNAL|PASSPORT|COLLECTOR|RUNTIME|LESSON|AGENT|LAB|NEXUS|TASK|OUTCOME|CANDIDATE|CANDIDATES|FEEDBACK|ACCESS|SLA|GITEA|PROVENANCE|ARTIFACT_EVIDENCE|SBOM)_[A-Z_]{1,40}$/;

/**
 * Sends one JSON change through the same-origin proxy. Browser sessions add
 * their in-memory CSRF token; token credentials never rely on cookies.
 */
export async function postApi<T>(
  path: string,
  payload: unknown,
  credentials: Credentials,
  csrfToken: string | null,
  signal?: AbortSignal,
): Promise<T> {
  const proxyUrl = proxyPath(path, true);
  if (proxyUrl.includes('?')) throw new ApiError('The API path is invalid.', 0, 'INVALID_API_PATH');
  const headers = credentialHeaders(credentials);
  headers.set('content-type', 'application/json');
  if (credentials.kind === 'session') {
    if (!csrfToken) throw new ApiError('The browser session could not be verified.', 401, 'AUTHENTICATION_REQUIRED');
    headers.set('x-csrf-token', csrfToken);
  }
  const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const requestSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;
  const origin =
    typeof globalThis.location === 'object' && globalThis.location
      ? globalThis.location.origin
      : 'http://localhost';

  let response: Response;
  try {
    response = await fetch(new URL(proxyUrl, origin), {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: requestSignal,
      cache: 'no-store',
      credentials: credentials.kind === 'session' ? 'same-origin' : 'omit',
      redirect: 'error',
    });
  } catch (error) {
    throw requestFailure(error, requestSignal);
  }

  let body: unknown;
  try {
    body = await readJson(response);
  } catch (error) {
    throw requestFailure(error, requestSignal);
  }
  if (!response.ok) {
    const error = typeof body === 'object' && body !== null ? (body as { error?: { code?: unknown; message?: unknown } }).error : undefined;
    const known = typeof error?.code === 'string' && CHANGE_CODE.test(error.code) && typeof error.message === 'string';
    throw new ApiError(
      known ? (error.message as string) : messageForStatus(response.status),
      response.status,
      known ? (error.code as string) : codeForStatus(response.status),
      safeRequestId(response, body, credentials),
    );
  }
  return body as T;
}
