import { proxyGet, proxyChange, type ProxyConfig } from '../../../../lib/proxy';

interface BrowseRouteContext {
  params: Promise<{ path: string[] }>;
}

function proxyConfig(): ProxyConfig | null {
  const authMode = process.env.REPOCHECK_WEB_AUTH_MODE ?? 'token';
  if (authMode !== 'token' && authMode !== 'oidc') return null;
  return {
    apiBaseUrl: process.env.REPOCHECK_API_BASE_URL ?? 'http://127.0.0.1:8000',
    allowDevelopment: process.env.REPOCHECK_WEB_ALLOW_DEV_AUTH === 'true',
    authMode,
    publicOrigin: process.env.REPOCHECK_PUBLIC_ORIGIN,
  };
}

function notConfigured(): Response {
  return Response.json({ error: { code: 'PROXY_CONFIGURATION_ERROR', message: 'The API proxy is not configured.' } }, { status: 503, headers: { 'cache-control': 'no-store' } });
}

export async function GET(request: Request, context: BrowseRouteContext): Promise<Response> {
  const config = proxyConfig();
  if (!config) return notConfigured();
  const { path } = await context.params;
  return proxyGet(request, path, config);
}

/** The only browser mutations: the fixed change routes in lib/proxy.ts. */
export async function POST(request: Request, context: BrowseRouteContext): Promise<Response> {
  const config = proxyConfig();
  if (!config) return notConfigured();
  const { path } = await context.params;
  return proxyChange(request, path, config);
}
