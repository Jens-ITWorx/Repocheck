import {
  BINDING_COOKIE_NAME,
  SESSION_COOKIE_NAME,
} from './proxy.ts';

const REQUEST_TIMEOUT_MS = 5_000;
const MAX_AUTH_RESPONSE_BYTES = 64 * 1024;
const MAX_CALLBACK_CODE_LENGTH = 2_048;
const MAX_CALLBACK_STATE_LENGTH = 256;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OPAQUE_COOKIE_VALUE = /^[A-Za-z0-9_-]{43}$/;
const CSRF_VALUE = /^[0-9a-f]{64}$/;

export type WebAuthMode = 'token' | 'oidc';

export interface AuthProxyConfig {
  readonly authMode: WebAuthMode;
  readonly apiBaseUrl: string;
  readonly publicOrigin: string;
  readonly oidcIssuer: string;
}

type CookieValues = { readonly valid: true; readonly value: string | null } | { readonly valid: false };

export function readAuthProxyConfig(
  environment: Record<string, string | undefined> = process.env,
): AuthProxyConfig | null {
  const mode = environment.REPOCHECK_WEB_AUTH_MODE ?? 'token';
  if (mode !== 'token' && mode !== 'oidc') return null;
  return {
    authMode: mode,
    apiBaseUrl: environment.REPOCHECK_API_BASE_URL ?? '',
    publicOrigin: environment.REPOCHECK_PUBLIC_ORIGIN ?? '',
    oidcIssuer: environment.REPOCHECK_OIDC_ISSUER ?? '',
  };
}

function jsonResponse(status: number, code: string, message: string, body?: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body ?? { error: { code, message, details: {} } }), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
    },
  });
}

function authError(status: number, code: string, message: string): Response {
  return jsonResponse(status, code, message);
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

function safePublicOrigin(value: string): URL | null {
  try {
    const url = new URL(value);
    if (
      url.protocol !== 'https:' ||
      !url.hostname ||
      url.username ||
      url.password ||
      url.pathname !== '/' ||
      url.search ||
      url.hash ||
      url.origin !== value
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

function safeIssuer(value: string): URL | null {
  try {
    const url = new URL(value);
    if (
      url.protocol !== 'https:' ||
      !url.hostname ||
      url.username ||
      url.password ||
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

function validOidcConfig(config: AuthProxyConfig): { api: URL; publicOrigin: URL; issuer: URL } | null {
  if (config.authMode !== 'oidc') return null;
  const api = safeApiBaseUrl(config.apiBaseUrl);
  const publicOrigin = safePublicOrigin(config.publicOrigin);
  const issuer = safeIssuer(config.oidcIssuer);
  if (!api || !publicOrigin || !issuer) return null;
  return { api, publicOrigin, issuer };
}

function readCookie(request: Request, name: string): CookieValues {
  const header = request.headers.get('cookie');
  if (!header) return { valid: true, value: null };

  let count = 0;
  let value: string | null = null;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    count += 1;
    value = part.slice(separator + 1).trim();
  }
  if (count > 1) return { valid: false };
  if (count === 0) return { valid: true, value: null };
  if (!value || !OPAQUE_COOKIE_VALUE.test(value)) return { valid: false };
  return { valid: true, value };
}

function baseHeaders(): Headers {
  return new Headers({ accept: 'application/json' });
}

function upstreamError(status: number, code: string, message: string): Response {
  const safeStatus = status >= 400 && status <= 599 ? status : 502;
  return authError(safeStatus, code, message);
}

async function cancelBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // The upstream body is discarded in all redirect and error cases.
  }
}

async function fetchUpstream(
  request: Request,
  url: URL,
  init: RequestInit,
  apiOrigin: string,
  fetcher: typeof fetch,
): Promise<Response | null> {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const signal = AbortSignal.any([request.signal, timeout]);
  let response: Response;
  try {
    response = await fetcher(url, {
      ...init,
      cache: 'no-store',
      redirect: 'manual',
      signal,
    });
  } catch {
    return null;
  }

  if (response.redirected) {
    await cancelBody(response);
    return null;
  }
  if (response.url) {
    try {
      if (new URL(response.url).origin !== apiOrigin) {
        await cancelBody(response);
        return null;
      }
    } catch {
      await cancelBody(response);
      return null;
    }
  }
  return response;
}

async function readBoundedJson(response: Response): Promise<unknown | null> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|\s*$)/i.test(contentType)) {
    await cancelBody(response);
    return null;
  }
  const declaredLength = response.headers.get('content-length');
  if (
    declaredLength &&
    /^\d+$/.test(declaredLength) &&
    Number(declaredLength) > MAX_AUTH_RESPONSE_BYTES
  ) {
    await cancelBody(response);
    return null;
  }

  const reader = response.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_AUTH_RESPONSE_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getSetCookieHeaders(headers: Headers): string[] {
  const withSetCookie = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof withSetCookie.getSetCookie === 'function') return withSetCookie.getSetCookie();
  const combined = headers.get('set-cookie');
  if (!combined) return [];
  return combined.split(/,(?=\s*__Host-repocheck_(?:session|oidc)=)/i);
}

function sanitizeSetCookie(raw: string, expectedName: string): string | null {
  if (raw.length > 2_048) return null;
  const parts = raw.split(';');
  const first = parts.shift()?.trim() ?? '';
  const separator = first.indexOf('=');
  if (separator <= 0 || first.slice(0, separator).trim() !== expectedName) return null;
  const value = first.slice(separator + 1).trim();
  if (value && !OPAQUE_COOKIE_VALUE.test(value)) return null;

  const attributes = new Map<string, string | null>();
  for (const part of parts) {
    const attribute = part.trim();
    if (!attribute) return null;
    const equals = attribute.indexOf('=');
    const key = (equals < 0 ? attribute : attribute.slice(0, equals)).trim().toLowerCase();
    const attributeValue = equals < 0 ? null : attribute.slice(equals + 1).trim();
    if (attributes.has(key)) return null;
    attributes.set(key, attributeValue);
  }

  if (
    attributes.get('path') !== '/' ||
    attributes.get('secure') !== null ||
    attributes.get('httponly') !== null ||
    attributes.get('samesite')?.toLowerCase() !== 'lax' ||
    [...attributes.keys()].some((key) => !['path', 'secure', 'httponly', 'samesite', 'max-age', 'expires'].includes(key))
  ) {
    return null;
  }

  const maxAgeText = attributes.get('max-age');
  let maxAge: number | null = null;
  const maxAgeLimit = expectedName === SESSION_COOKIE_NAME ? 28_800 : 600;
  if (maxAgeText !== undefined) {
    if (!maxAgeText || !/^\d+$/.test(maxAgeText)) return null;
    maxAge = Number(maxAgeText);
    if (!Number.isSafeInteger(maxAge) || maxAge > maxAgeLimit) return null;
  }
  // The API contract always sends Max-Age. Requiring it keeps cookies finite-lived even
  // if a future response accidentally drops the server's configured lifetime.
  if (maxAge === null) return null;

  const expiresText = attributes.get('expires');
  let expires: string | null = null;
  if (expiresText !== undefined) {
    if (!expiresText) return null;
    const date = new Date(expiresText);
    if (!Number.isFinite(date.getTime())) return null;
    const maximumExpiry = Date.now() + (maxAge === 0 ? 0 : maxAge * 1_000 + 60_000);
    if (date.getTime() > maximumExpiry) return null;
    expires = date.toUTCString();
  }

  const clearsCookie = maxAge === 0 || (expires !== null && Date.parse(expires) <= Date.now());
  if (!value && !clearsCookie) return null;

  const safeParts = [first, 'Path=/', 'Secure', 'HttpOnly', 'SameSite=Lax'];
  if (maxAge !== null) safeParts.push(`Max-Age=${maxAge}`);
  if (expires !== null) safeParts.push(`Expires=${expires}`);
  return safeParts.join('; ');
}

function safeSetCookies(response: Response, allowed: readonly string[], required: readonly string[]): string[] | null {
  const rawCookies = getSetCookieHeaders(response.headers);
  const output: string[] = [];
  const seen = new Set<string>();
  for (const raw of rawCookies) {
    const separator = raw.indexOf('=');
    const name = separator <= 0 ? '' : raw.slice(0, separator).trim();
    if (!allowed.includes(name) || seen.has(name)) return null;
    const safe = sanitizeSetCookie(raw, name);
    if (!safe) return null;
    seen.add(name);
    output.push(safe);
  }
  if (required.some((name) => !seen.has(name))) return null;
  return output;
}

function authHeadersWithCookies(cookies: readonly string[]): Headers {
  const headers = new Headers({
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
  });
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return headers;
}

function redirectResponse(location: string, cookies: readonly string[] = []): Response {
  const headers = authHeadersWithCookies(cookies);
  headers.set('location', location);
  return new Response(null, { status: 302, headers });
}

function uniqueQuery(url: URL, expected: readonly string[]): Map<string, string> | null {
  const result = new Map<string, string>();
  for (const [key, value] of url.searchParams) {
    if (!expected.includes(key) || result.has(key)) return null;
    result.set(key, value);
  }
  if (result.size !== expected.length) return null;
  return result;
}

function validCallbackValue(value: string | undefined, maximum: number, minimum: number): value is string {
  return (
    typeof value === 'string' &&
    value.length >= minimum &&
    value.length <= maximum &&
    value === value.trim() &&
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

function safeProviderLocation(location: string, issuer: URL, publicOrigin: URL): string | null {
  let url: URL;
  try {
    url = new URL(location);
  } catch {
    return null;
  }
  if (
    url.protocol !== 'https:' ||
    url.origin !== issuer.origin ||
    url.username ||
    url.password ||
    url.hash
  ) {
    return null;
  }

  const parameterNames = new Set<string>();
  for (const [key] of url.searchParams) {
    if (parameterNames.has(key)) return null;
    parameterNames.add(key);
  }
  const redirectUris = url.searchParams.getAll('redirect_uri');
  const responseTypes = url.searchParams.getAll('response_type');
  const states = url.searchParams.getAll('state');
  const nonces = url.searchParams.getAll('nonce');
  const challenges = url.searchParams.getAll('code_challenge');
  const challengeMethods = url.searchParams.getAll('code_challenge_method');
  const scopes = url.searchParams.getAll('scope');
  const expectedCallback = `${publicOrigin.origin}/api/auth/callback/authentik`;
  if (
    redirectUris.length !== 1 || redirectUris[0] !== expectedCallback ||
    responseTypes.length !== 1 || responseTypes[0] !== 'code' ||
    states.length !== 1 || !states[0] ||
    nonces.length !== 1 || !nonces[0] ||
    challenges.length !== 1 || !/^[A-Za-z0-9_-]{43,128}$/.test(challenges[0] ?? '') ||
    challengeMethods.length !== 1 || challengeMethods[0] !== 'S256' ||
    scopes.length !== 1 || !scopes[0]?.split(/\s+/).includes('openid')
  ) {
    return null;
  }
  return url.href;
}

function safeCallbackLocation(location: string, publicOrigin: URL): string | null {
  try {
    const url = new URL(location);
    if (
      url.origin !== publicOrigin.origin ||
      url.pathname !== '/' ||
      url.search ||
      url.hash ||
      url.username ||
      url.password
    ) {
      return null;
    }
    return `${publicOrigin.origin}/`;
  } catch {
    return null;
  }
}

function validateRequestPath(request: Request, path: string[]): string | null {
  if (
    path.length === 0 ||
    path.length > 2 ||
    path.some((segment) => !segment || /[%/\\\u0000-\u001f\u007f]/.test(segment))
  ) {
    return null;
  }
  const joined = path.join('/');
  if (!['config', 'login', 'session', 'logout', 'callback/authentik'].includes(joined)) return null;
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return null;
  }
  if (url.pathname !== `/api/auth/${joined}` || url.pathname.includes('%')) return null;
  return joined;
}

function modeDisabled(): Response {
  return authError(404, 'AUTHENTICATION_UNAVAILABLE', 'The requested authentication flow is unavailable.');
}

async function getConfig(
  request: Request,
  validated: { api: URL },
  fetcher: typeof fetch,
): Promise<Response> {
  const upstream = await fetchUpstream(
    request,
    new URL('/api/v1/auth/config', validated.api),
    { method: 'GET', headers: baseHeaders() },
    validated.api.origin,
    fetcher,
  );
  if (!upstream) return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in is temporarily unavailable.');
  if (upstream.status !== 200) {
    await cancelBody(upstream);
    return upstreamError(upstream.status, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in is temporarily unavailable.');
  }
  if (safeSetCookies(upstream, [], []) === null) {
    await cancelBody(upstream);
    return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in is temporarily unavailable.');
  }
  const body = await readBoundedJson(upstream);
  if (!isRecord(body) || typeof body.enabled !== 'boolean') {
    return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in is temporarily unavailable.');
  }
  return jsonResponse(200, '', '', { enabled: body.enabled });
}

async function getSession(
  request: Request,
  validated: { api: URL },
  fetcher: typeof fetch,
): Promise<Response> {
  const cookie = readCookie(request, SESSION_COOKIE_NAME);
  if (!cookie.valid) return authError(401, 'AUTHENTICATION_REQUIRED', 'Sign-in is required.');
  if (!cookie.value) return authError(401, 'AUTHENTICATION_REQUIRED', 'Sign-in is required.');
  const headers = baseHeaders();
  headers.set('cookie', `${SESSION_COOKIE_NAME}=${cookie.value}`);
  const upstream = await fetchUpstream(
    request,
    new URL('/api/v1/auth/session', validated.api),
    { method: 'GET', headers },
    validated.api.origin,
    fetcher,
  );
  if (!upstream) return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'The session could not be verified.');
  if (upstream.status !== 200) {
    await cancelBody(upstream);
    return upstreamError(upstream.status, 'AUTHENTICATION_REQUIRED', 'The session could not be verified.');
  }
  if (safeSetCookies(upstream, [], []) === null) {
    await cancelBody(upstream);
    return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'The session could not be verified.');
  }
  const body = await readBoundedJson(upstream);
  if (!isRecord(body) || typeof body.csrfToken !== 'string' || !CSRF_VALUE.test(body.csrfToken)) {
    return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'The session could not be verified.');
  }
  return jsonResponse(200, '', '', { csrfToken: body.csrfToken });
}

async function login(
  request: Request,
  validated: { api: URL; publicOrigin: URL; issuer: URL },
  config: AuthProxyConfig,
  fetcher: typeof fetch,
): Promise<Response> {
  const incomingUrl = new URL(request.url);
  let organisationId: string | null = null;
  if (incomingUrl.search) {
    const query = uniqueQuery(incomingUrl, ['organisationId']);
    if (!query) return authError(400, 'INVALID_AUTH_REQUEST', 'The sign-in request is invalid.');
    organisationId = query.get('organisationId') ?? null;
    if (!organisationId || !UUID.test(organisationId)) {
      return authError(400, 'INVALID_AUTH_REQUEST', 'The sign-in request is invalid.');
    }
  }

  const binding = readCookie(request, BINDING_COOKIE_NAME);
  if (!binding.valid) return authError(401, 'AUTHENTICATION_REQUIRED', 'Sign-in could not be started.');
  const target = new URL('/api/v1/auth/login', validated.api);
  if (organisationId) target.searchParams.set('organisationId', organisationId);
  const headers = new Headers({ accept: 'text/plain' });
  if (binding.value) headers.set('cookie', `${BINDING_COOKIE_NAME}=${binding.value}`);
  const upstream = await fetchUpstream(
    request,
    target,
    { method: 'GET', headers },
    validated.api.origin,
    fetcher,
  );
  if (!upstream) return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in could not be started.');
  if (upstream.status !== 302 && upstream.status !== 303) {
    await cancelBody(upstream);
    return upstreamError(upstream.status, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in could not be started.');
  }
  const location = upstream.headers.get('location');
  const safeLocation = location
    ? safeProviderLocation(location, validated.issuer, validated.publicOrigin)
    : null;
  const cookies = safeSetCookies(upstream, [BINDING_COOKIE_NAME], [BINDING_COOKIE_NAME]);
  await cancelBody(upstream);
  if (!safeLocation || !cookies) {
    return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-in could not be started.');
  }
  return redirectResponse(safeLocation, cookies);
}

async function callback(
  request: Request,
  validated: { api: URL; publicOrigin: URL },
  fetcher: typeof fetch,
): Promise<Response> {
  const incomingUrl = new URL(request.url);
  if (incomingUrl.search.length > MAX_CALLBACK_CODE_LENGTH + MAX_CALLBACK_STATE_LENGTH + 64) {
    return authError(400, 'SIGN_IN_FAILED', 'Sign-in could not be completed.');
  }
  const query = uniqueQuery(incomingUrl, ['code', 'state']);
  const code = query?.get('code');
  const state = query?.get('state');
  if (
    !query ||
    !validCallbackValue(code, MAX_CALLBACK_CODE_LENGTH, 1) ||
    !validCallbackValue(state, MAX_CALLBACK_STATE_LENGTH, 16)
  ) {
    return authError(400, 'SIGN_IN_FAILED', 'Sign-in could not be completed.');
  }

  const binding = readCookie(request, BINDING_COOKIE_NAME);
  if (!binding.valid || !binding.value) {
    return authError(401, 'SIGN_IN_FAILED', 'Sign-in could not be completed.');
  }
  const headers = new Headers({
    accept: 'application/json',
    'content-type': 'application/json',
    cookie: `${BINDING_COOKIE_NAME}=${binding.value}`,
  });
  const upstream = await fetchUpstream(
    request,
    new URL('/api/v1/auth/callback/authentik', validated.api),
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ code, state }),
    },
    validated.api.origin,
    fetcher,
  );
  if (!upstream) return authError(502, 'SIGN_IN_FAILED', 'Sign-in could not be completed.');
  if (upstream.status !== 302 && upstream.status !== 303) {
    await cancelBody(upstream);
    return upstreamError(upstream.status, 'SIGN_IN_FAILED', 'Sign-in could not be completed.');
  }
  const location = upstream.headers.get('location');
  const safeLocation = location ? safeCallbackLocation(location, validated.publicOrigin) : null;
  const cookies = safeSetCookies(
    upstream,
    [SESSION_COOKIE_NAME, BINDING_COOKIE_NAME],
    [SESSION_COOKIE_NAME, BINDING_COOKIE_NAME],
  );
  await cancelBody(upstream);
  if (!safeLocation || !cookies) {
    return authError(502, 'SIGN_IN_FAILED', 'Sign-in could not be completed.');
  }
  return redirectResponse(safeLocation, cookies);
}

async function logout(
  request: Request,
  validated: { api: URL; publicOrigin: URL },
  fetcher: typeof fetch,
): Promise<Response> {
  if (request.headers.get('origin') !== validated.publicOrigin.origin) {
    return authError(403, 'CSRF_REJECTED', 'The sign-out request could not be verified.');
  }
  const csrfToken = request.headers.get('x-csrf-token');
  if (!csrfToken || !CSRF_VALUE.test(csrfToken)) {
    return authError(403, 'CSRF_REJECTED', 'The sign-out request could not be verified.');
  }
  const cookie = readCookie(request, SESSION_COOKIE_NAME);
  if (!cookie.valid || !cookie.value) {
    return authError(401, 'AUTHENTICATION_REQUIRED', 'Sign-in is required.');
  }
  const headers = new Headers({
    accept: 'application/json',
    cookie: `${SESSION_COOKIE_NAME}=${cookie.value}`,
    origin: validated.publicOrigin.origin,
    'x-csrf-token': csrfToken,
  });
  const upstream = await fetchUpstream(
    request,
    new URL('/api/v1/auth/logout', validated.api),
    { method: 'POST', headers },
    validated.api.origin,
    fetcher,
  );
  if (!upstream) return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-out could not be completed.');
  if (upstream.status !== 204) {
    await cancelBody(upstream);
    return upstreamError(upstream.status, 'AUTHENTICATION_REQUIRED', 'Sign-out could not be completed.');
  }
  const cookies = safeSetCookies(upstream, [SESSION_COOKIE_NAME], [SESSION_COOKIE_NAME]);
  await cancelBody(upstream);
  if (!cookies) return authError(502, 'AUTH_SERVICE_UNAVAILABLE', 'Sign-out could not be completed.');
  return new Response(null, { status: 204, headers: authHeadersWithCookies(cookies) });
}

/** Fixed same-origin BFF for browser OIDC entry, callback, session and logout. */
export async function proxyAuthRequest(
  request: Request,
  path: string[],
  config: AuthProxyConfig | null,
  fetcher: typeof fetch = fetch,
): Promise<Response> {
  const route = validateRequestPath(request, path);
  if (!route) return authError(400, 'INVALID_AUTH_REQUEST', 'The authentication request is invalid.');
  const expectedMethod = route === 'logout' ? 'POST' : 'GET';
  if (request.method !== expectedMethod) {
    return authError(405, 'METHOD_NOT_ALLOWED', 'The authentication method is not supported.');
  }
  if (!config) return authError(503, 'AUTH_CONFIGURATION_ERROR', 'Authentication is not configured.');
  if (route === 'config' && config.authMode === 'token') {
    return jsonResponse(200, '', '', { enabled: false });
  }
  if (config.authMode !== 'oidc') return modeDisabled();
  const validated = validOidcConfig(config);
  if (!validated) return authError(503, 'AUTH_CONFIGURATION_ERROR', 'Authentication is not configured.');

  switch (route) {
    case 'config':
      return getConfig(request, validated, fetcher);
    case 'login':
      return login(request, validated, config, fetcher);
    case 'session':
      return getSession(request, validated, fetcher);
    case 'logout':
      return logout(request, validated, fetcher);
    case 'callback/authentik':
      return callback(request, validated, fetcher);
    default:
      return authError(404, 'AUTHENTICATION_UNAVAILABLE', 'The requested authentication flow is unavailable.');
  }
}
