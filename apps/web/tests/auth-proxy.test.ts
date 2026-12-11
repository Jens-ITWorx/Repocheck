import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  proxyAuthRequest,
  readAuthProxyConfig,
  type AuthProxyConfig,
} from '../lib/auth-proxy.ts';
import { BINDING_COOKIE_NAME, SESSION_COOKIE_NAME } from '../lib/proxy.ts';

const API_BASE_URL = 'http://api.internal:8000';
const PUBLIC_ORIGIN = 'https://vulnweave.example';
const ISSUER = 'https://sso.example/application/o/vulnweave/';
const SESSION = 'S'.repeat(43);
const BINDING = 'B'.repeat(43);
const CSRF = 'a'.repeat(64);
const CONFIG: AuthProxyConfig = {
  authMode: 'oidc',
  apiBaseUrl: API_BASE_URL,
  publicOrigin: PUBLIC_ORIGIN,
  oidcIssuer: ISSUER,
};

function request(path: string, init: RequestInit = {}): Request {
  return new Request(`${PUBLIC_ORIGIN}/api/auth/${path}`, init);
}

function responseWithCookies(
  status: number,
  headers: Record<string, string>,
  cookies: string[],
): Response {
  const responseHeaders = new Headers(headers);
  for (const cookie of cookies) responseHeaders.append('set-cookie', cookie);
  return new Response(null, { status, headers: responseHeaders });
}

function loginLocation(): string {
  const url = new URL('/application/o/authorize/', ISSUER);
  url.searchParams.set('client_id', 'vulnweave');
  url.searchParams.set('redirect_uri', `${PUBLIC_ORIGIN}/api/auth/callback/authentik`);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('state', 'state-value-from-provider-binding');
  url.searchParams.set('nonce', 'nonce-value-from-provider-binding');
  url.searchParams.set('code_challenge', 'C'.repeat(43));
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('scope', 'openid profile');
  return url.href;
}

test('auth config exposes only the enabled flag and never reflects provider details', async () => {
  let observedUrl = '';
  const response = await proxyAuthRequest(
    request('config'),
    ['config'],
    CONFIG,
    (async (input, init) => {
      observedUrl = String(input);
      assert.equal(init?.method, 'GET');
      assert.equal(new Headers(init?.headers).get('authorization'), null);
      return Response.json({ enabled: true, issuer: 'private-provider-value', secret: 'must-not-escape' });
    }) as typeof fetch,
  );

  assert.equal(response.status, 200);
  assert.equal(observedUrl, `${API_BASE_URL}/api/v1/auth/config`);
  assert.deepEqual(await response.json(), { enabled: true });
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('auth config is unavailable in token mode without making an upstream request', async () => {
  let called = false;
  const response = await proxyAuthRequest(
    request('config'),
    ['config'],
    { ...CONFIG, authMode: 'token' },
    (async () => {
      called = true;
      return Response.json({ enabled: true });
    }) as typeof fetch,
  );

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { enabled: false });
  assert.equal(called, false);
});

test('readAuthProxyConfig defaults to token mode and rejects an unknown mode', () => {
  assert.equal(readAuthProxyConfig({})?.authMode, 'token');
  assert.equal(readAuthProxyConfig({ REPOCHECK_WEB_AUTH_MODE: 'oidc' })?.authMode, 'oidc');
  assert.equal(readAuthProxyConfig({ REPOCHECK_WEB_AUTH_MODE: 'magic' }), null);
});

test('login validates a fixed issuer redirect and forwards only the binding cookie', async () => {
  const observed: { url?: URL; headers?: Headers } = {};
  const response = await proxyAuthRequest(
    request('login?organisationId=123e4567-e89b-12d3-a456-426614174000', {
      headers: {
        cookie: `${BINDING_COOKIE_NAME}=${BINDING}; unrelated=do-not-forward`,
        authorization: 'Bearer do-not-forward',
        'x-repocheck-user': 'do-not-forward',
      },
    }),
    ['login'],
    CONFIG,
    (async (input, init) => {
      observed.url = new URL(String(input));
      observed.headers = new Headers(init?.headers);
      return responseWithCookies(302, { location: loginLocation() }, [
        `${BINDING_COOKIE_NAME}=${BINDING}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ]);
    }) as typeof fetch,
  );

  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), loginLocation());
  assert.equal(response.headers.getSetCookie().length, 1);
  assert.match(response.headers.getSetCookie()[0] ?? '', new RegExp(`^${BINDING_COOKIE_NAME}=`));
  assert.equal(observed.url?.pathname, '/api/v1/auth/login');
  assert.equal(observed.url?.searchParams.get('organisationId'), '123e4567-e89b-12d3-a456-426614174000');
  assert.equal(observed.headers?.get('cookie'), `${BINDING_COOKIE_NAME}=${BINDING}`);
  assert.equal(observed.headers?.get('authorization'), null);
  assert.equal(observed.headers?.get('x-repocheck-user'), null);
});

test('login rejects duplicate query parameters and provider redirects outside the configured issuer', async () => {
  let calls = 0;
  const fetcher = (async () => {
    calls += 1;
    return responseWithCookies(302, { location: loginLocation() }, [
      `${BINDING_COOKIE_NAME}=${BINDING}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax`,
    ]);
  }) as typeof fetch;
  const duplicate = await proxyAuthRequest(
    request('login?organisationId=123e4567-e89b-12d3-a456-426614174000&organisationId=123e4567-e89b-12d3-a456-426614174000'),
    ['login'],
    CONFIG,
    fetcher,
  );
  assert.equal(duplicate.status, 400);
  assert.equal(calls, 0);

  const unsafe = await proxyAuthRequest(
    request('login'),
    ['login'],
    CONFIG,
    (async () =>
      responseWithCookies(302, { location: loginLocation().replace('https://sso.example', 'https://attacker.example') }, [
        `${BINDING_COOKIE_NAME}=${BINDING}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ])) as typeof fetch,
  );
  assert.equal(unsafe.status, 502);
});

test('session check forwards only the canonical session cookie and returns only the CSRF token', async () => {
  let observedHeaders = new Headers();
  const response = await proxyAuthRequest(
    request('session', {
      headers: {
        cookie: `${SESSION_COOKIE_NAME}=${SESSION}; other=private`,
        authorization: 'Bearer must-not-forward',
      },
    }),
    ['session'],
    CONFIG,
    (async (_input, init) => {
      observedHeaders = new Headers(init?.headers);
      return Response.json({ csrfToken: CSRF, principal: 'must-not-reflect' });
    }) as typeof fetch,
  );

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { csrfToken: CSRF });
  assert.equal(observedHeaders.get('cookie'), `${SESSION_COOKIE_NAME}=${SESSION}`);
  assert.equal(observedHeaders.get('authorization'), null);
});

test('callback translates the provider GET into a fixed private POST and forwards allowlisted cookies', async () => {
  const callbackUrl = 'callback/authentik?code=provider-code&state=provider-state-value';
  const observed: { url?: URL; init?: RequestInit } = {};
  const response = await proxyAuthRequest(
    request(callbackUrl, {
      headers: { cookie: `${BINDING_COOKIE_NAME}=${BINDING}; unrelated=private` },
    }),
    ['callback', 'authentik'],
    CONFIG,
    (async (input, init) => {
      observed.url = new URL(String(input));
      observed.init = init;
      return responseWithCookies(302, { location: `${PUBLIC_ORIGIN}/` }, [
        `${SESSION_COOKIE_NAME}=${SESSION}; Max-Age=28800; Path=/; Secure; HttpOnly; SameSite=Lax`,
        `${BINDING_COOKIE_NAME}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ]);
    }) as typeof fetch,
  );

  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), `${PUBLIC_ORIGIN}/`);
  assert.equal(response.headers.getSetCookie().length, 2);
  assert.equal(observed.url?.pathname, '/api/v1/auth/callback/authentik');
  assert.equal(observed.init?.method, 'POST');
  assert.equal(observed.init?.redirect, 'manual');
  assert.deepEqual(JSON.parse(String(observed.init?.body)), { code: 'provider-code', state: 'provider-state-value' });
  assert.equal(new Headers(observed.init?.headers).get('cookie'), `${BINDING_COOKIE_NAME}=${BINDING}`);
});

test('callback rejects duplicate and unexpected query parameters without contacting the API', async () => {
  let calls = 0;
  const fetcher = (async () => {
    calls += 1;
    return new Response(null, { status: 500 });
  }) as typeof fetch;
  const headers = { cookie: `${BINDING_COOKIE_NAME}=${BINDING}` };

  const duplicate = await proxyAuthRequest(
    request('callback/authentik?code=first&code=second&state=provider-state-value', { headers }),
    ['callback', 'authentik'],
    CONFIG,
    fetcher,
  );
  const extra = await proxyAuthRequest(
    request('callback/authentik?code=provider-code&state=provider-state-value&next=https://attacker.example', { headers }),
    ['callback', 'authentik'],
    CONFIG,
    fetcher,
  );

  assert.equal(duplicate.status, 400);
  assert.equal(extra.status, 400);
  assert.equal(calls, 0);
});

test('logout requires same-origin CSRF and only clears the session after upstream revocation', async () => {
  let observedHeaders = new Headers();
  let observedInit: RequestInit | undefined;
  const invalidOrigin = await proxyAuthRequest(
    request('logout', {
      method: 'POST',
      headers: {
        origin: 'https://attacker.example',
        'x-csrf-token': CSRF,
        cookie: `${SESSION_COOKIE_NAME}=${SESSION}`,
      },
    }),
    ['logout'],
    CONFIG,
    (async () => {
      throw new Error('must not make an upstream call');
    }) as typeof fetch,
  );
  assert.equal(invalidOrigin.status, 403);

  const response = await proxyAuthRequest(
    request('logout', {
      method: 'POST',
      headers: {
        origin: PUBLIC_ORIGIN,
        'x-csrf-token': CSRF,
        cookie: `${SESSION_COOKIE_NAME}=${SESSION}; unrelated=private`,
        authorization: 'Bearer must-not-forward',
      },
    }),
    ['logout'],
    CONFIG,
    (async (_input, init) => {
      observedHeaders = new Headers(init?.headers);
      observedInit = init;
      return responseWithCookies(204, {}, [
        `${SESSION_COOKIE_NAME}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ]);
    }) as typeof fetch,
  );

  assert.equal(response.status, 204);
  assert.equal(response.headers.getSetCookie().length, 1);
  assert.equal(observedInit?.method, 'POST');
  assert.equal(observedHeaders.get('origin'), PUBLIC_ORIGIN);
  assert.equal(observedHeaders.get('x-csrf-token'), CSRF);
  assert.equal(observedHeaders.get('cookie'), `${SESSION_COOKIE_NAME}=${SESSION}`);
  assert.equal(observedHeaders.get('authorization'), null);
});

test('BFF rejects invalid cookie scope or names instead of reflecting them', async () => {
  const response = await proxyAuthRequest(
    request('login'),
    ['login'],
    CONFIG,
    (async () =>
      responseWithCookies(302, { location: loginLocation() }, [
        `${BINDING_COOKIE_NAME}=${BINDING}; Domain=evil.example; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ])) as typeof fetch,
  );

  assert.equal(response.status, 502);
  assert.equal(response.headers.getSetCookie().length, 0);
  assert.equal((await response.text()).includes('evil.example'), false);
});

test('BFF rejects cookies without bounded Max-Age or with a conflicting long expiry', async () => {
  const noLifetime = await proxyAuthRequest(
    request('login'),
    ['login'],
    CONFIG,
    (async () =>
      responseWithCookies(302, { location: loginLocation() }, [
        `${BINDING_COOKIE_NAME}=${BINDING}; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ])) as typeof fetch,
  );
  const longExpiry = new Date(Date.now() + 86_400_000).toUTCString();
  const conflictingExpiry = await proxyAuthRequest(
    request('login'),
    ['login'],
    CONFIG,
    (async () =>
      responseWithCookies(302, { location: loginLocation() }, [
        `${BINDING_COOKIE_NAME}=${BINDING}; Max-Age=600; Expires=${longExpiry}; Path=/; Secure; HttpOnly; SameSite=Lax`,
      ])) as typeof fetch,
  );

  assert.equal(noLifetime.status, 502);
  assert.equal(conflictingExpiry.status, 502);
});
