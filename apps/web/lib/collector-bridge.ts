const ENROLL = '/api/v1/collectors/enroll';
const CONTACT = /^\/api\/v1\/collectors\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/(heartbeat|inventory)$/;
const BASIC_CREDENTIAL = /^vwcc_[A-Za-z0-9_-]{43}$/;
const INVENTORY_CREDENTIAL = /^vwci_[A-Za-z0-9_-]{43}$/;
const INVENTORY_AUTH = /^Bearer vwci_[A-Za-z0-9_-]{43}$/;
const HEARTBEAT_AUTH = /^Bearer vwc[ci]_[A-Za-z0-9_-]{43}$/;
const INPUT_LIMIT = 8192;
const INVENTORY_LIMIT = 1024 * 1024;
const OUTPUT_LIMIT = 64 * 1024;

type Environment = Record<string, string | undefined>;

const responseHeaders = {
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
};

function failure(status: number, code: string): Response {
  return Response.json({ error: { code, message: 'The Collector request could not be completed.', details: {} } }, {
    status,
    headers: status === 401 ? { ...responseHeaders, 'www-authenticate': 'Bearer realm="vulnweave-collector"' } : responseHeaders,
  });
}

function origin(value: string): URL | null {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && url.pathname === '/' &&
      !url.username && !url.password && !url.search && !url.hash ? url : null;
  } catch {
    return null;
  }
}

function jsonType(headers: Headers): boolean {
  return headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() === 'application/json' &&
    (headers.get('content-encoding') ?? 'identity') === 'identity';
}

function jsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
  } catch {
    return null;
  }
}

async function readBody(message: Request | Response, size: number, signal: AbortSignal) {
  const length = message.headers.get('content-length');
  if (!message.body || length !== null && (!/^\d+$/.test(length) || Number(length) > size)) {
    void message.body?.cancel().catch(() => {});
    return null;
  }
  const reader = message.body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  try {
    signal.throwIfAborted();
    const bytes = new Uint8Array(size);
    let offset = 0;
    while (true) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) return bytes.subarray(0, offset);
      if (value.byteLength + offset > size) return null;
      bytes.set(value, offset);
      offset += value.byteLength;
    }
  } finally {
    cancel();
    signal.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
}

async function inventoryRefusal(upstream: Response, signal: AbortSignal): Promise<Response | null> {
  if (![400, 409].includes(upstream.status) || !jsonType(upstream.headers)) return null;
  const bytes = await readBody(upstream, OUTPUT_LIMIT, signal);
  const error = bytes && jsonObject(bytes)?.error;
  if (!error || typeof error !== 'object' || !('code' in error) || typeof error.code !== 'string') return null;
  const codes = upstream.status === 400 ? ['COLLECTOR_INVENTORY_TIME_INVALID'] :
    ['COLLECTOR_INVENTORY_OUT_OF_ORDER', 'COLLECTOR_INVENTORY_CONFLICT'];
  return codes.includes(error.code) ? failure(upstream.status, error.code) : null;
}

export async function bridgeCollectorContact(
  request: Request, environment: Environment = process.env, fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (environment.REPOCHECK_WEB_COLLECTOR_CONTACT !== 'true') return failure(503, 'COLLECTOR_BRIDGE_DISABLED');
  const base = origin(environment.REPOCHECK_API_BASE_URL ?? '');
  if (!base) return failure(503, 'COLLECTOR_BRIDGE_CONFIGURATION_ERROR');

  const { pathname, search } = new URL(request.url);
  const enroll = pathname === ENROLL;
  const operation = CONTACT.exec(pathname)?.[1];
  const inventory = operation === 'inventory';
  const inventoryEnabled = environment.REPOCHECK_WEB_COLLECTOR_INVENTORY === 'true';
  if (request.method !== 'POST' || (!enroll && !operation) || (inventory && !inventoryEnabled)) {
    return failure(404, 'COLLECTOR_ROUTE_UNAVAILABLE');
  }
  if (search || ['cookie', 'origin', 'x-csrf-token', 'x-repocheck-user'].some(name => request.headers.has(name))) {
    return failure(400, 'COLLECTOR_INVALID_REQUEST');
  }

  const authorization = request.headers.get('authorization');
  if (enroll && authorization !== null) return failure(400, 'COLLECTOR_INVALID_REQUEST');
  if (!enroll && (!authorization || !(inventory ? INVENTORY_AUTH : HEARTBEAT_AUTH).test(authorization))) {
    return failure(401, inventory ? 'COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED' : 'COLLECTOR_AUTHENTICATION_REQUIRED');
  }
  if (!jsonType(request.headers)) return failure(415, 'COLLECTOR_INVALID_REQUEST');

  const timeout = AbortSignal.timeout(9000);
  const signal = AbortSignal.any([request.signal, timeout]);
  try {
    const body = await readBody(request, inventory ? INVENTORY_LIMIT : INPUT_LIMIT, signal);
    if (!body) return failure(413, 'COLLECTOR_INVALID_REQUEST');
    const enrollmentVersion = enroll ? jsonObject(body)?.schemaVersion : undefined;
    const inventoryEnrollment = enrollmentVersion === 'collector-enroll-v2';
    if (inventoryEnrollment && !inventoryEnabled) return failure(503, 'COLLECTOR_INVENTORY_BRIDGE_DISABLED');
    if (enroll && enrollmentVersion !== 'collector-enroll-v1' && !inventoryEnrollment) {
      return failure(400, 'COLLECTOR_INVALID_REQUEST');
    }
    const headers = new Headers({ accept: 'application/json', 'content-type': 'application/json' });
    if (authorization) headers.set('authorization', authorization);
    const target = new URL(pathname, base);
    const upstream = await fetcher(target, { method: 'POST', headers, body, redirect: 'manual', cache: 'no-store', signal });
    const expected = enroll ? 201 : 200;
    if (upstream.redirected || (upstream.url && upstream.url !== target.href) || (upstream.status >= 300 && upstream.status < 400)) {
      void upstream.body?.cancel().catch(() => {});
      return failure(502, 'COLLECTOR_BRIDGE_UPSTREAM_UNAVAILABLE');
    }
    if (upstream.status !== expected || !jsonType(upstream.headers)) {
      if (inventory) {
        const refusal = await inventoryRefusal(upstream, signal);
        if (refusal) return refusal;
      }
      void upstream.body?.cancel().catch(() => {});
      switch (upstream.status) {
        case 400: return failure(400, 'COLLECTOR_INVALID_REQUEST');
        case 401: return failure(401, inventory ? 'COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED' : 'COLLECTOR_AUTHENTICATION_REQUIRED');
        case 403: return failure(403, 'COLLECTOR_ACCESS_DENIED');
        case 409: return failure(409, 'COLLECTOR_CONTACT_CONFLICT');
        default: return failure(502, 'COLLECTOR_BRIDGE_UPSTREAM_UNAVAILABLE');
      }
    }
    const bytes = await readBody(upstream, OUTPUT_LIMIT, signal);
    const result = bytes && jsonObject(bytes);
    let version = 'collector-v1';
    if (inventory) version = 'collector-inventory-ack-v1';
    if (enroll) version = inventoryEnrollment ? 'collector-enrolled-v2' : 'collector-enrolled-v1';
    if (!bytes || !result || result.schemaVersion !== version) {
      return failure(502, 'COLLECTOR_BRIDGE_INVALID_RESPONSE');
    }
    if (enroll && (typeof result.credential !== 'string' || !(inventoryEnrollment ? INVENTORY_CREDENTIAL : BASIC_CREDENTIAL).test(result.credential)) ||
        authorization && JSON.stringify(result).includes(authorization.slice(7))) {
      return failure(502, 'COLLECTOR_BRIDGE_INVALID_RESPONSE');
    }
    return new Response(bytes, { status: expected, headers: { ...responseHeaders, 'content-type': 'application/json' } });
  } catch {
    if (timeout.aborted) return failure(504, 'COLLECTOR_BRIDGE_TIMEOUT');
    if (request.signal.aborted) return failure(499, 'COLLECTOR_BRIDGE_CANCELLED');
    return failure(502, 'COLLECTOR_BRIDGE_UPSTREAM_UNAVAILABLE');
  }
}
