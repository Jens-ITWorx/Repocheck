// Observations of executed assertions only. The external executor grants authority.
import rawAssert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { constants, openSync, readFileSync, fstatSync, closeSync, writeFileSync, lstatSync } from 'node:fs';

const OUTPUT = '/run/itworx/qualification/output';
const CONTEXT = '/run/itworx/qualification/context.json';
const STEPS = new Set(['browser', 'oidc', 'demo', 'dogfood-release']);

export function createAssertionCounter() {
  const checks = [];
  function observed(method, operation, receiver, args) {
    const index = checks.length;
    if (index >= 100000) throw new Error('Native assertion budget exceeded.');
    const event = { name: `assert.${method}:${index + 1}`, outcome: 'pending' };
    checks.push(event);
    try {
      const result = Reflect.apply(operation, receiver, args);
      if (result && typeof result.then === 'function') {
        return result.then(
          value => { event.outcome = 'passed'; return value; },
          error => { event.outcome = 'failed'; throw error; },
        );
      }
      event.outcome = 'passed';
      return result;
    } catch (error) {
      event.outcome = 'failed';
      throw error;
    }
  }
  const methods = new Map();
  const assert = new Proxy(rawAssert, {
    apply(target, receiver, args) { return observed('ok', target, receiver, args); },
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver);
      if (key === 'strict') return assert;
      if (typeof value !== 'function' || key === 'AssertionError') return value;
      if (!methods.has(key)) methods.set(key, (...args) => observed(String(key), value, target, args));
      return methods.get(key);
    },
  });
  return {
    assert,
    snapshot() {
      if (checks.some(event => event.outcome === 'pending')) throw new Error('Native assertion still pending.');
      return {
        passed: checks.filter(event => event.outcome === 'passed').length,
        failed: checks.filter(event => event.outcome === 'failed').length,
        skipped: 0,
        checks: checks.map(event => ({ ...event })),
      };
    },
  };
}

const counter = createAssertionCounter();
export const assert = counter.assert;

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  if (typeof value === 'string' && !/^[\x20-\x7e]*$/.test(value)) throw new Error('Non-ASCII native context.');
  return JSON.stringify(value);
}

export function nativeBrowserContext(step) {
  if (!Object.hasOwn(process.env, 'REPOCHECK_QUALIFICATION_PROVIDER') ||
      process.env.REPOCHECK_QUALIFICATION_PROVIDER === 'itworx.native-source-qualification/v1') return;
  if (process.platform !== 'linux' || !STEPS.has(step) ||
      process.env.REPOCHECK_QUALIFICATION_PROVIDER !== 'itworx.native-source-qualification/v2' ||
      Object.hasOwn(process.env, 'GITEA_ACTIONS')) throw new Error('Invalid native browser context.');
  const directory = lstatSync(OUTPUT);
  if (!directory.isDirectory() || directory.isSymbolicLink() || directory.uid !== 10001 ||
      (directory.mode & 0o777) !== 0o700) throw new Error('Invalid native report directory.');
  const fd = openSync(CONTEXT, constants.O_RDONLY | constants.O_NOFOLLOW);
  let context;
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== 0 || (info.mode & 0o777) !== 0o444 ||
        info.size < 1 || info.size > 16384) throw new Error('Invalid native context file.');
    context = JSON.parse(readFileSync(fd, { encoding: 'utf8' }));
  } finally { closeSync(fd); }
  if (context.schemaVersion !== 'itworx.native-source-qualification/v2') throw new Error('Invalid native provider.');
  return context;
}

export { canonical as canonicalNativeJson };

export function writeNativeBrowserChecks(step) {
  const context = nativeBrowserContext(step);
  if (!context) return;
  const report = {
    schemaVersion: 'vulnweave.native-browser-checks/v2', step,
    qualificationId: context.qualificationId,
    sourceRevision: context.sourceRevision, sourceTree: context.sourceTree,
    contextSha256: createHash('sha256').update(canonical(context)).digest('hex'),
    ...counter.snapshot(),
  };
  writeFileSync(`${OUTPUT}/${step}.browser-checks.json`, canonical(report), { flag: 'wx', mode: 0o600 });
}
