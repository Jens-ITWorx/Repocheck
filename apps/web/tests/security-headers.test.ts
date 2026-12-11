import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import ts from 'typescript';
import { CONTENT_SECURITY_POLICY, SECURITY_HEADERS } from '../lib/security-headers.ts';

const headers = new Map(SECURITY_HEADERS.map(header => [header.key.toLowerCase(), header.value]));

test('every route gets the baseline security headers', () => {
  assert.equal(headers.get('strict-transport-security'), 'max-age=31536000');
  assert.equal(headers.get('x-content-type-options'), 'nosniff');
  assert.equal(headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
  assert.equal(headers.get('x-frame-options'), 'DENY');
  assert.equal(headers.get('content-security-policy'), CONTENT_SECURITY_POLICY);
  const permissions = headers.get('permissions-policy') ?? '';
  for (const feature of ['camera=()', 'microphone=()', 'geolocation=()']) assert.ok(permissions.includes(feature), feature);
  assert.equal(new Set(SECURITY_HEADERS.map(header => header.key.toLowerCase())).size, SECURITY_HEADERS.length, 'no duplicate header names');
});

test('HSTS is not preloaded and does not pin other subdomains', () => {
  const hsts = headers.get('strict-transport-security') ?? '';
  assert.equal(/preload/i.test(hsts), false);
  assert.equal(/includeSubDomains/i.test(hsts), false);
});

test('the content security policy forbids framing, plugins, base rewrites and foreign form posts', () => {
  const directives = new Map(CONTENT_SECURITY_POLICY.split(';').map(part => part.trim().split(/\s+/)).map(([name, ...values]) => [name, values.join(' ')]));
  assert.equal(directives.get('frame-ancestors'), "'none'");
  assert.equal(directives.get('object-src'), "'none'");
  assert.equal(directives.get('base-uri'), "'self'");
  assert.equal(directives.get('form-action'), "'self'");
  // Not yet: script/style/connect/worker policy needs nonces and a browser-verified Nexus.
  for (const name of ['default-src', 'script-src', 'style-src']) assert.equal(directives.has(name), false, name);
  assert.equal(CONTENT_SECURITY_POLICY.includes('unsafe'), false);
});

test('next.config disables X-Powered-By and applies the headers to every path', async () => {
  // Transpile the config to CommonJS so __dirname and its relative import resolve as Next resolves them.
  const url = new URL('../next.config.ts', import.meta.url);
  const output = ts.transpileModule(readFileSync(url, 'utf8'), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true,
  } }).outputText;
  const module = { exports: {} as { default?: { poweredByHeader?: boolean; headers?: () => Promise<{ source: string; headers: { key: string; value: string }[] }[]> } } };
  const require = (name: string) => {
    if (name === 'node:path') return { join: (...parts: string[]) => parts.join('/') };
    if (name === './lib/security-headers') return { SECURITY_HEADERS };
    throw new Error(`Unexpected import ${name}`);
  };
  new Function('require', 'module', 'exports', '__dirname', output)(require, module, module.exports, '.');
  const config = module.exports.default;
  assert.ok(config);
  assert.equal(config.poweredByHeader, false);
  const rules = await config.headers!();
  assert.deepEqual(rules, [{ source: '/:path*', headers: [...SECURITY_HEADERS] }]);
});
