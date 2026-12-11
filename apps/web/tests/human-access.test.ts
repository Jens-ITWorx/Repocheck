import assert from 'node:assert/strict';
import { test } from 'node:test';
import { HUMAN_ACCESS_ROLES, humanAccessChange, humanAccessListPath, humanAccessMemberHref, humanAccessPath, humanAccessProjectChange, matchesHumanAccessChange, readHumanAccess, readHumanAccessMember, readHumanAccessProjects, readHumanAccessSelection, type HumanAccessMember } from '../lib/human-access.ts';

const id = (n: number) => `a1234567-b123-4123-8123-${n.toString(16).padStart(12, '0')}`;
const ORG = id(1);
const base: HumanAccessMember = { userId: id(2), displayName: 'Demo member', role: 'developer', disabledAt: null, revision: 4, projectIds: [id(3), id(4)] };
const overview = (items: unknown[] = [base], nextOffset: number | null = null) => ({ schemaVersion: 'human-access-overview-v1', organisationId: ORG, items, nextOffset });

test('human access readers bind tenant and admit only privacy-bounded membership metadata', () => {
  const result = readHumanAccess(overview(), ORG); assert.ok(result); assert.deepEqual(result.items[0], base);
  assert.equal(readHumanAccess(overview(), id(99)), null);
  for (const change of [
    { userId: id(2) + '\n' }, { displayName: 'x'.repeat(201) }, { revision: 0 }, { revision: Number.MAX_SAFE_INTEGER + 1 },
    { revision: '4' }, { role: 'superadmin' }, { disabledAt: '2026-02-30T12:00:00.000000Z' },
    { disabledAt: '2026-11-08T12:00:00Z' }, { projectIds: [id(4), id(3)] }, { projectIds: [id(3), id(3)] },
    { projectIds: Array.from({ length: 65 }, (_, n) => id(n + 100)) }, { email: 'private@example.invalid' },
    { issuer: 'private-issuer' }, { token: 'private' },
  ]) assert.equal(readHumanAccess(overview([{ ...base, ...change }]), ORG), null);
  assert.equal(readHumanAccess(overview([base, base]), ORG), null);
  assert.equal(readHumanAccess({ ...overview(), claims: {} }, ORG), null);
  assert.ok(readHumanAccess(overview([{ ...base, displayName: '😀'.repeat(200), disabledAt: '2026-11-08T12:00:00.000001Z' }]), ORG));
  for (const role of HUMAN_ACCESS_ROLES) assert.ok(readHumanAccess(overview([{ ...base, role }]), ORG));
});

test('member and project lists use separate bounded pages and progressing exact offsets', () => {
  const rows = Array.from({ length: 25 }, (_, n) => ({ ...base, userId: id(n + 100) }));
  assert.equal(readHumanAccess(overview(rows, 25), ORG)?.nextOffset, 25);
  assert.equal(readHumanAccess(overview(rows, 25), ORG, 25), null);
  assert.equal(readHumanAccess(overview([base], 25), ORG), null);
  assert.equal(readHumanAccess(overview([...rows, base]), ORG), null);
  const page = { schemaVersion: 'human-access-project-list-v1', organisationId: ORG, items: [{ projectId: id(3), name: 'Project A' }], nextOffset: null };
  assert.ok(readHumanAccessProjects(page, ORG));
  assert.equal(readHumanAccessProjects(page, id(99)), null);
  assert.equal(readHumanAccessProjects({ ...page, items: [...page.items, ...page.items] }, ORG), null);
  assert.equal(readHumanAccessProjects({ ...page, items: [{ ...page.items[0], tenantId: id(99) }] }, ORG), null);
  assert.equal(humanAccessListPath('members', 25), '/api/v1/admin/human-access?limit=25&offset=25');
  assert.equal(humanAccessListPath('projects', 50), '/api/v1/admin/human-access/projects?limit=25&offset=50');
  assert.equal(humanAccessListPath('projects', 0, 'Platform %_'), '/api/v1/admin/human-access/projects?limit=25&offset=0&search=Platform+%25_');
  assert.ok(readHumanAccessProjects({ ...page, search: 'Project' }, ORG, 0, 'Project'));
  assert.equal(readHumanAccessProjects({ ...page, search: 'Other' }, ORG, 0, 'Project'), null);
  assert.equal(readHumanAccessProjects(page, ORG, 0, 'Project'), null);
  assert.equal(humanAccessListPath('members', 0, 'Team %_'), '/api/v1/admin/human-access?limit=25&offset=0&search=Team+%25_');
  assert.ok(readHumanAccess({ ...overview(rows, 25), search: 'Demo' }, ORG, 0, 'Demo'));
  assert.equal(readHumanAccess({ ...overview(), search: 'Previous' }, ORG, 0, 'Demo'), null);
  assert.equal(readHumanAccess(overview(), ORG, 0, 'Demo'), null);
  const scoped = { ...overview(), search: 'Demo', projectId: id(3) };
  assert.ok(readHumanAccess(scoped, ORG, 0, 'Demo', id(3)));
  assert.equal(readHumanAccess(scoped, ORG, 0, 'Demo', id(99)), null);
  assert.equal(readHumanAccess({ ...scoped, items: [{ ...base, projectIds: [] }] }, ORG, 0, 'Demo', id(3)), null);
  assert.equal(humanAccessListPath('members', 25, 'Demo', id(3)), `/api/v1/admin/human-access?limit=25&offset=25&search=Demo&projectId=${id(3)}`);
  assert.throws(() => humanAccessListPath('members', 0, 'Demo\nMember'));
  for (const invalid of [-1, 100001, NaN, 1.2]) assert.throws(() => humanAccessListPath('members', invalid));
  assert.throws(() => humanAccessPath(id(2) + '\n')); assert.throws(() => humanAccessPath('../credentials'));
});

test('exact member selection binds tenant and user and rejects duplicate selectors', () => {
  const href = humanAccessMemberHref(base.userId);
  assert.ok(href);
  const params = new URL(href, 'http://web.local').searchParams;
  assert.equal(readHumanAccessSelection(params), base.userId);
  assert.equal(readHumanAccessSelection(new URLSearchParams()), undefined);
  params.append('memberId', base.userId);
  assert.equal(readHumanAccessSelection(params), null);
  assert.equal(humanAccessMemberHref(base.userId + '\n'), null);
  const scopedHref = new URL(humanAccessMemberHref(base.userId, id(3))!, 'http://web.local');
  assert.equal(readHumanAccessSelection(scopedHref.searchParams, 'projectId'), id(3));
  scopedHref.searchParams.append('projectId', id(99));
  assert.equal(readHumanAccessSelection(scopedHref.searchParams, 'projectId'), null);
  const response = { schemaVersion: 'human-access-member-v1', organisationId: ORG, member: base };
  assert.deepEqual(readHumanAccessMember(response, ORG, base.userId), base);
  assert.equal(readHumanAccessMember(response, id(5), base.userId), null);
  assert.equal(readHumanAccessMember(response, ORG, id(5)), null);
});

test('reviewed CAS requests preserve assignments outside a visible page and never silently increment revisions', () => {
  const request = humanAccessChange(base, 'project_owner', [...base.projectIds, id(5)]); assert.ok(request);
  assert.deepEqual(request, { schemaVersion: 'human-access-change-v1', expectedRevision: 4, role: 'project_owner', projectIds: [id(3), id(4), id(5)] });
  assert.deepEqual(humanAccessChange(base, 'project_owner', [id(5), id(4), id(3)]), request);
  assert.deepEqual(base.projectIds, [id(3), id(4)]);
  assert.equal(humanAccessChange(base, base.role, [...base.projectIds].reverse()), null);
  assert.equal(humanAccessChange(base, 'administrator', [id(3), id(3)]), null);
  assert.equal(humanAccessChange(base, 'administrator', Array.from({ length: 65 }, (_, n) => id(n + 100))), null);
  assert.equal(humanAccessChange(base, 'administrator', [id(3) + '\n']), null);
  assert.equal(humanAccessChange({ ...base, revision: Number.MAX_SAFE_INTEGER }, 'administrator', []), null);
  assert.equal(humanAccessChange(base, 'superadmin', []), null);
  assert.ok(new TextEncoder().encode(JSON.stringify(request)).byteLength <= 8192);
  assert.equal(request.expectedRevision, base.revision);
});

test('project-only drafts preserve the current role, revision and every unrelated assignment', () => {
  const added = humanAccessProjectChange(base, id(5), 'add');
  const removed = humanAccessProjectChange(base, id(3), 'remove');
  assert.deepEqual(added, humanAccessChange(base, base.role, [id(3), id(4), id(5)]));
  assert.deepEqual(removed, humanAccessChange(base, base.role, [id(4)]));
  assert.equal(removed?.expectedRevision, base.revision);
  assert.deepEqual(base.projectIds, [id(3), id(4)]);
  assert.equal(humanAccessProjectChange(base, id(3), 'add'), null);
  assert.equal(humanAccessProjectChange(base, id(5), 'remove'), null);
  assert.equal(humanAccessProjectChange(base, id(3) + '\n', 'remove'), null);
});

test('update acknowledgements bind target, revision, role and complete assignment set without binding unrelated global user state', () => {
  const request = humanAccessChange(base, 'viewer', [id(4)]); assert.ok(request);
  const updated = { ...base, revision: 5, role: 'viewer', projectIds: [id(4)] };
  const response = { schemaVersion: 'human-access-member-v1', organisationId: ORG, member: updated };
  assert.ok(matchesHumanAccessChange(response, ORG, base, request));
  assert.ok(matchesHumanAccessChange({ ...response, member: { ...updated, displayName: 'Renamed by IdP', disabledAt: '2026-11-08T12:00:00.000001Z' } }, ORG, base, request));
  for (const change of [{ userId: id(99) }, { revision: 4 }, { revision: 6 }, { role: 'administrator' }, { projectIds: [] }, { projectIds: [id(3), id(4)] }]) {
    assert.equal(matchesHumanAccessChange({ ...response, member: { ...updated, ...change } }, ORG, base, request), null);
  }
  assert.equal(matchesHumanAccessChange({ ...response, organisationId: id(99) }, ORG, base, request), null);
  assert.equal(matchesHumanAccessChange(response, ORG, base, { ...request, expectedRevision: 5 }), null);
  assert.equal(matchesHumanAccessChange({ ...response, token: 'forbidden' }, ORG, base, request), null);
});
