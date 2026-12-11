/** A fixed, opt-in machine transport. Human browser credentials never enter it. */
const MAX_BYTES = 64 * 1024;
const TIMEOUT_MS = 10_000;
const ENDPOINT = '/api/agents/mcp';
const API_ENDPOINT = '/api/v1/agents/mcp';
const BEARER = /^Bearer [A-Za-z0-9._~+/-]+=*$/;
const RPC_MESSAGES = new Map([
  [-32700, 'Parse error'],
  [-32600, 'Invalid request'],
  [-32601, 'Method not found'],
  [-32602, 'Invalid parameters'],
  [-32603, 'Internal error'],
]);

export interface AgentMcpBridgeConfig {
  readonly enabled: boolean;
  readonly apiBaseUrl: string;
  readonly publicOrigin: string;
}

export function readAgentMcpBridgeConfig(
  environment: Record<string, string | undefined> = process.env,
): AgentMcpBridgeConfig {
  return {
    enabled: environment.REPOCHECK_WEB_AGENT_MCP === 'true',
    apiBaseUrl: environment.REPOCHECK_API_BASE_URL ?? '',
    publicOrigin: environment.REPOCHECK_PUBLIC_ORIGIN ?? '',
  };
}

class BridgeFailure extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string) { super(code); this.status = status; this.code = code; }
}

function headers(json = true): Headers {
  const result = new Headers({
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  });
  if (json) result.set('content-type', 'application/json; charset=utf-8');
  return result;
}

function failure(status: number, code: string): Response {
  const responseHeaders = headers();
  if (status === 401) responseHeaders.set('www-authenticate', 'Bearer realm="vulnweave"');
  if (status === 405) responseHeaders.set('allow', 'POST');
  return new Response(JSON.stringify({ error: { code, message: 'The agent request could not be completed.', details: {} } }), { status, headers: responseHeaders });
}

function originUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname &&
      !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash ? url : null;
  } catch { return null; }
}

function abortable<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(new BridgeFailure(499, 'AGENT_BRIDGE_CANCELLED'));
  return new Promise<T>((resolve, reject) => {
    const abort = () => reject(new BridgeFailure(499, 'AGENT_BRIDGE_CANCELLED'));
    signal.addEventListener('abort', abort, { once: true });
    work.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
  });
}

async function boundedBody(
  body: ReadableStream<Uint8Array> | null, declaredLength: string | null,
  signal: AbortSignal, oversized: BridgeFailure,
): Promise<Uint8Array<ArrayBuffer>> {
  if (declaredLength !== null && (!/^[0-9]+$/.test(declaredLength) || Number(declaredLength) > MAX_BYTES)) {
    void body?.cancel().catch(() => {});
    throw oversized;
  }
  if (!body) return new Uint8Array();
  const reader = body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await abortable(reader.read(), signal);
      if (done) break;
      if (!(value instanceof Uint8Array) || size + value.byteLength > MAX_BYTES) throw oversized;
      parts.push(value);
      size += value.byteLength;
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const part of parts) { bytes.set(part, offset); offset += part.byteLength; }
    return bytes;
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function rpcFailure(payload: Record<string, unknown>, status: number): Response {
  const { id, error } = payload;
  const idValid = status === 400
    ? id === null
    : (typeof id === 'string' && id.length > 0 && id.length <= 128) || Number.isSafeInteger(id);
  if (payload.jsonrpc !== '2.0' || !idValid || Object.keys(payload).length !== 3 ||
      !object(error) || typeof error.code !== 'number' || typeof error.message !== 'string') {
    return failure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
  }
  const message = RPC_MESSAGES.get(error.code);
  if (!message || status === 400 && error.code !== -32700 && error.code !== -32600) {
    return failure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
  }
  return Response.json({ jsonrpc: '2.0', id, error: { code: error.code, message } }, { status, headers: headers() });
}

export async function bridgeAgentMcp(
  request: Request, config: AgentMcpBridgeConfig, fetcher: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== 'POST') return failure(405, 'AGENT_BRIDGE_METHOD_NOT_ALLOWED');
  if (!config.enabled) return failure(503, 'AGENT_BRIDGE_DISABLED');
  const base = originUrl(config.apiBaseUrl);
  const publicOrigin = originUrl(config.publicOrigin);
  if (!base || !publicOrigin || publicOrigin.protocol !== 'https:' || publicOrigin.origin !== config.publicOrigin) {
    return failure(503, 'AGENT_BRIDGE_CONFIGURATION_ERROR');
  }
  const incoming = new URL(request.url);
  if (incoming.pathname !== ENDPOINT || incoming.search || incoming.username || incoming.password) {
    return failure(400, 'AGENT_BRIDGE_INVALID_REQUEST');
  }
  const forbidden = ['cookie', 'x-repocheck-user', 'x-csrf-token', 'mcp-session-id', 'last-event-id'];
  if (forbidden.some(name => request.headers.has(name))) return failure(400, 'AGENT_BRIDGE_INVALID_CREDENTIAL');
  const authorization = request.headers.get('authorization');
  if (!authorization || authorization.length > 4096 || !BEARER.test(authorization)) return failure(401, 'AGENT_AUTHENTICATION_REQUIRED');
  const origin = request.headers.get('origin');
  if (origin !== null && origin !== config.publicOrigin) return failure(403, 'AGENT_ORIGIN_REJECTED');
  if (request.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/json' ||
      request.headers.has('content-encoding') && request.headers.get('content-encoding') !== 'identity') {
    return failure(415, 'AGENT_BRIDGE_JSON_REQUIRED');
  }
  const accept = request.headers.get('accept');
  if (accept !== null && !accept.split(',').some(value => ['application/json', 'application/*', '*/*'].includes(value.split(';', 1)[0].trim().toLowerCase()))) {
    return failure(406, 'AGENT_BRIDGE_JSON_REQUIRED');
  }
  const protocol = request.headers.get('mcp-protocol-version');
  if (protocol !== null && !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(protocol)) return failure(400, 'AGENT_BRIDGE_INVALID_PROTOCOL');
  const forwarded = new Headers({ authorization, accept: 'application/json', 'content-type': 'application/json' });
  if (origin !== null) forwarded.set('origin', origin);
  if (protocol !== null) forwarded.set('mcp-protocol-version', protocol);
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, TIMEOUT_MS);
  const cancel = () => controller.abort();
  request.signal.addEventListener('abort', cancel, { once: true });
  if (request.signal.aborted) controller.abort();
  try {
    if (controller.signal.aborted) throw new BridgeFailure(499, 'AGENT_BRIDGE_CANCELLED');
    const input = await boundedBody(request.body, request.headers.get('content-length'), controller.signal, new BridgeFailure(413, 'AGENT_BRIDGE_REQUEST_TOO_LARGE'));
    const target = new URL(API_ENDPOINT, base);
    const upstream = await abortable(fetcher(target, {
      method: 'POST', headers: forwarded, body: input, redirect: 'manual',
      credentials: 'omit', cache: 'no-store', signal: controller.signal,
    }), controller.signal);
    if (upstream.redirected || upstream.status >= 300 && upstream.status < 400 ||
        upstream.url && upstream.url !== target.href) {
      void upstream.body?.cancel().catch(() => {});
      throw new BridgeFailure(502, 'AGENT_BRIDGE_REDIRECT_REJECTED');
    }
    const bytes = await boundedBody(upstream.body, upstream.headers.get('content-length'), controller.signal, new BridgeFailure(502, 'AGENT_BRIDGE_RESPONSE_TOO_LARGE'));
    if (upstream.status === 202) {
      if (bytes.byteLength !== 0) throw new BridgeFailure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
      return new Response(null, { status: 202, headers: headers(false) });
    }
    if (upstream.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') throw new BridgeFailure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (text.includes(authorization.slice(7))) throw new BridgeFailure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
    const payload: unknown = JSON.parse(text);
    if (!object(payload)) throw new BridgeFailure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
    if (JSON.stringify(payload).includes(authorization.slice(7))) throw new BridgeFailure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
    if (upstream.status >= 400) {
      if (upstream.status === 400 && payload.jsonrpc === '2.0') return rpcFailure(payload, 400);
      return failure(upstream.status, 'AGENT_BRIDGE_UPSTREAM_REJECTED');
    }
    if (upstream.status !== 200 || payload.jsonrpc !== '2.0') {
      throw new BridgeFailure(502, 'AGENT_BRIDGE_INVALID_RESPONSE');
    }
    if (Object.hasOwn(payload, 'error')) return rpcFailure(payload, 200);
    return new Response(bytes, { status: upstream.status, headers: headers() });
  } catch (error) {
    if (controller.signal.aborted) return failure(timedOut ? 504 : 499, timedOut ? 'AGENT_BRIDGE_TIMEOUT' : 'AGENT_BRIDGE_CANCELLED');
    return error instanceof BridgeFailure ? failure(error.status, error.code) : failure(502, 'AGENT_BRIDGE_UPSTREAM_UNAVAILABLE');
  } finally {
    clearTimeout(timer);
    request.signal.removeEventListener('abort', cancel);
  }
}
