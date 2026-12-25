'use client';

import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useRef, useState, type FormEvent } from 'react';
import { ApiError } from '../../lib/api';
import { HUMAN_ACCESS_ROLES, humanAccessChange, humanAccessListPath, humanAccessMemberHref, humanAccessPath, humanAccessProjectChange, humanAccessProjectHref, isHumanAccessSearch, isHumanAccessRole, matchesHumanAccessChange, readHumanAccess, readHumanAccessMember, readHumanAccessProjects, readHumanAccessSelection, type HumanAccessChange, type HumanAccessMember, type HumanAccessRole } from '../../lib/human-access';
import { formatTimestamp, humanize } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, ShortId } from '../ui';

interface Draft { base: HumanAccessMember; role: HumanAccessRole; projectIds: string[]; labels: Record<string, string>; assignment?: { projectId: string; action: 'add' | 'remove' } }
function invalid() { return new ApiError('The local membership response could not be verified. Refresh and review the current membership before another edit.', 502, 'INVALID_HUMAN_ACCESS_RESPONSE'); }
export function HumanAccessSettings() {
  const { connection, sessionVersion } = useConnection();
  const params = useSearchParams();
  const selected = readHumanAccessSelection(params);
  const projectId = readHumanAccessSelection(params, 'projectId');
  if (!connection || connection.actor.actor_type !== 'user' || connection.actor.role !== 'administrator') return null;
  if (projectId === null || selected === null) return <p role="alert">Use one valid UUID for each membership and project selection. <Link href="/settings?section=human-access">Back to all members</Link>.</p>;
  return <AccessWorkspace key={JSON.stringify([sessionVersion, connection.organisation.id, connection.actor.actor_id, connection.actor.role, connection.organisation.mode, selected, projectId])} organisationId={connection.organisation.id} selected={selected} projectId={projectId} />;
}
function AccessWorkspace({ organisationId, selected, projectId }: { organisationId: string; selected?: string; projectId?: string }) {
  const { connection, send, refreshIdentity } = useConnection();
  const editable = connection?.organisation.mode === 'real';
  const [choosingAssignee, setChoosingAssignee] = useState(false);
  const [memberOffsets, setMemberOffsets] = useState([0]);
  const [memberSearch, setMemberSearch] = useState<string>();
  const [memberSearchError, setMemberSearchError] = useState(false);
  const memberSearchInput = useRef<HTMLInputElement>(null);
  const [projectOffsets, setProjectOffsets] = useState([0]);
  const [projectSearch, setProjectSearch] = useState<string>();
  const [projectSearchError, setProjectSearchError] = useState(false);
  const projectSearchInput = useRef<HTMLInputElement>(null);
  const memberOffset = memberOffsets[memberOffsets.length - 1];
  const projectOffset = projectOffsets[projectOffsets.length - 1];
  const listedProject = choosingAssignee ? undefined : projectId;
  const membersQuery = useApiQuery<unknown>(selected ? humanAccessPath(selected) : humanAccessListPath('members', memberOffset, memberSearch, listedProject));
  const projectsQuery = useApiQuery<unknown>(humanAccessListPath('projects', projectOffset, projectSearch));
  const selectedMember = selected && membersQuery.data !== null ? readHumanAccessMember(membersQuery.data, organisationId, selected) : null;
  const members = membersQuery.data === null || membersQuery.loading || membersQuery.error ? null : selected === undefined
    ? readHumanAccess(membersQuery.data, organisationId, memberOffset, memberSearch, listedProject)
    : selectedMember ? { items: [selectedMember], nextOffset: null } : null;
  const projects = projectsQuery.data === null || projectsQuery.loading || projectsQuery.error ? null : readHumanAccessProjects(projectsQuery.data, organisationId, projectOffset, projectSearch);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [reviewed, setReviewed] = useState<HumanAccessChange | null>(null);
  const [blocked, setBlocked] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const searchMembers = (value: string) => {
    const search = value.trim() || undefined;
    if (search !== undefined && !isHumanAccessSearch(search)) { setMemberSearchError(true); return; }
    if (memberSearchInput.current) memberSearchInput.current.value = search ?? '';
    setMemberSearchError(false);
    setMemberOffsets([0]);
    setMemberSearch(search);
  };
  const changeAssigneeView = (choose: boolean) => {
    if (!projectId || !editable || pending || draft || blocked) return;
    searchMembers('');
    setChoosingAssignee(choose);
    memberSearchInput.current?.focus();
  };
  const refresh = () => { setDraft(null); setReviewed(null); setBlocked(false); setError(null); setMessage(null); membersQuery.reload(); projectsQuery.reload(); };
  const choose = (member: HumanAccessMember, action?: 'add' | 'remove') => {
    if (!editable || pending || blocked) return;
    const assignment = action && projectId ? { projectId, action } : undefined;
    const change = assignment ? humanAccessProjectChange(member, assignment.projectId, assignment.action) : null;
    if (action && (!change || draft)) return;
    const labels = Object.fromEntries((projects?.items ?? []).filter(p => member.projectIds.includes(p.projectId)).map(p => [p.projectId, p.name]));
    setDraft({ base: member, role: member.role, projectIds: change?.projectIds ?? [...member.projectIds], labels, assignment }); setReviewed(null); setError(null); setMessage(null);
  };
  const toggle = (projectId: string, name: string) => {
    if (!draft || reviewed || pending || blocked) return;
    const selected = draft.projectIds.includes(projectId);
    if (!selected && draft.projectIds.length >= 64) return;
    const ids = selected ? draft.projectIds.filter(id => id !== projectId) : [...draft.projectIds, projectId].sort();
    const labels = { ...draft.labels }; if (selected) delete labels[projectId]; else labels[projectId] = name;
    setDraft({ ...draft, projectIds: ids, labels }); setError(null);
  };
  const rememberLabels = () => setDraft(current => current ? { ...current, labels: { ...current.labels, ...Object.fromEntries((projects?.items ?? []).filter(p => current.projectIds.includes(p.projectId)).map(p => [p.projectId, p.name])) } } : current);
  const applyProjectSearch = (search?: string) => {
    const next = search?.trim() || undefined;
    if (next !== undefined && !isHumanAccessSearch(next)) { setProjectSearchError(true); return; }
    if (projectSearchInput.current) projectSearchInput.current.value = next ?? '';
    setProjectSearchError(false);
    rememberLabels();
    setProjectOffsets([0]);
    setProjectSearch(next);
  };
  const searchProjects = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    applyProjectSearch(String(new FormData(event.currentTarget).get('projectSearch') ?? ''));
  };
  const review = () => {
    if (!draft || !editable || pending || blocked) return;
    const body = humanAccessChange(draft.base, draft.role, draft.projectIds);
    if (!body) { setError(new ApiError('Choose a different local role or project assignment set, with at most 64 projects.', 400, 'HUMAN_ACCESS_INVALID_CHANGE')); return; }
    setReviewed(body); setError(null); setMessage(null);
  };
  const save = () => {
    if (!draft || !reviewed || !editable || !connection || pending || blocked) return;
    const base = draft.base; const body = reviewed;
    const selfRoleChanged = base.userId === connection.actor.actor_id && body.role !== connection.actor.role;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>(humanAccessPath(base.userId), body, signal);
      const member = matchesHumanAccessChange(raw, organisationId, base, body);
      if (!member) throw invalid();
      if (selfRoleChanged) await refreshIdentity();
      return member;
    }, {
      onSuccess: member => {
        if (draft.assignment) { setMemberOffsets([0]); setChoosingAssignee(false); }
        setDraft(null); setReviewed(null); membersQuery.reload(); setMessage(`Local access updated for ${member.displayName}.`);
      },
      onError: cause => { setError(cause); if (cause.status === 409 || cause.status === 0 || cause.code === 'INVALID_HUMAN_ACCESS_RESPONSE') setBlocked(true); },
    });
  };
  const changed = draft ? humanAccessChange(draft.base, draft.role, draft.projectIds) !== null : false;
  return <section className="section" aria-labelledby="human-access-title" aria-busy={pending}>
    <h2 id="human-access-title">Human access</h2>
    <p>Manage existing local memberships and explicit project assignments. This does not create identities, change identity-provider claims, disable a global user or issue credentials. Effective access remains capped by the identity provider and is rechecked on every request.</p>
    <p>The last enabled local administrator cannot be demoted. Another enabled local administrator does not prove that person currently has identity-provider access.</p>
    {!editable && <p>Demo access is read only.</p>}
    {projectId && selected === undefined && <div className="stack">
      <p>{choosingAssignee ? 'Choose an existing member to assign to' : 'Explicit assignments to'} <Link href={`/projects/${projectId}`} prefetch={false}>project <ShortId value={projectId} /></Link>.</p>
      <div className="button-row">{choosingAssignee
        ? <button type="button" className="button button--quiet" disabled={pending || draft !== null || blocked} onClick={() => changeAssigneeView(false)}>Back to project assignments</button>
        : <><Link href="/settings?section=human-access" prefetch={false}>Clear project filter</Link>{editable && <button type="button" className="button button--quiet" disabled={!members || draft !== null || pending || blocked} onClick={() => changeAssigneeView(true)}>Choose member to assign</button>}</>}
      </div>
    </div>}
    {selected === undefined && <form className="filter-bar" onSubmit={event => {
      event.preventDefault();
      searchMembers(String(new FormData(event.currentTarget).get('memberSearch') ?? ''));
    }}>
      <label className="field"><span>Member display name</span><input ref={memberSearchInput} name="memberSearch" type="search" maxLength={160} aria-invalid={memberSearchError} disabled={pending} /></label>
      <button type="submit" className="button button--quiet" disabled={pending}>Search members</button>
      {memberSearch && <button type="button" className="button button--quiet" disabled={pending} onClick={() => { searchMembers(''); memberSearchInput.current?.focus(); }}>Clear member search</button>}
    </form>}
    {memberSearchError && <p role="alert">Enter up to 80 characters without control characters.</p>}
    <AsyncState loading={membersQuery.loading} error={membersQuery.error ?? (!membersQuery.loading && membersQuery.data !== null && !members ? invalid() : null)} empty={members?.items.length === 0} emptyMessage={memberSearch ? 'No local members match this display name.' : listedProject ? 'No explicit assignments to this project.' : 'No local memberships were returned.'} onRetry={membersQuery.reload} />
    {selected !== undefined && <p><Link href={projectId && humanAccessProjectHref(projectId) || '/settings?section=human-access'} prefetch={false}>{projectId ? 'Back to project assignments' : 'Back to all members'}</Link></p>}
    {selectedMember && !membersQuery.loading && !membersQuery.error && <p><Link href={`/audit?${new URLSearchParams({ action: 'human_access.membership_changed', targetId: selectedMember.userId })}`} prefetch={false}>Audit history for this membership</Link></p>}
    {members && <><div className="table-wrap"><table><caption>{selected ? 'Selected organisation member' : listedProject ? 'Explicit project assignments' : 'Existing organisation members'}</caption><thead><tr><th>Member</th><th>Local role</th><th>Global account</th><th>Assigned projects</th><th>Revision</th><th>Action</th></tr></thead><tbody>{members.items.map(member => {
      const href = selected === undefined && !choosingAssignee ? humanAccessMemberHref(member.userId, projectId) : null;
      const assignmentState = choosingAssignee && projectId && (member.projectIds.includes(projectId) ? 'Already assigned' : member.projectIds.length >= 64 ? 'Assignment limit reached' : null);
      const actionsDisabled = !editable || pending || membersQuery.loading || blocked;
      return <tr key={member.userId}><td>{member.displayName}<br />{href ? <Link href={href} prefetch={false} title="Open this membership"><ShortId value={member.userId} /></Link> : <ShortId value={member.userId} />}</td><td>{humanize(member.role)}</td><td>{member.disabledAt ? `Disabled at ${formatTimestamp(member.disabledAt)}` : 'Enabled'}</td><td>{member.projectIds.length}</td><td><div className="button-row">
        {assignmentState || <button type="button" className="button button--quiet" disabled={actionsDisabled || Boolean(draft?.assignment)} onClick={() => choose(member, choosingAssignee ? 'add' : undefined)}>{choosingAssignee ? 'Start assignment draft' : 'Edit local access'}</button>}
        {editable && listedProject && selected === undefined && <button type="button" className="button button--quiet" disabled={actionsDisabled || draft !== null} onClick={() => choose(member, 'remove')}>Start removal draft</button>}
      </div></td></tr>;
    })}</tbody></table></div>{selected === undefined && <div className="button-row"><button type="button" className="button button--quiet" disabled={pending || membersQuery.loading || memberOffsets.length === 1} onClick={() => setMemberOffsets(current => current.slice(0, -1))}>Previous members</button><button type="button" className="button button--quiet" disabled={pending || membersQuery.loading || members.nextOffset === null} onClick={() => { if (members.nextOffset !== null) setMemberOffsets(current => [...current, members.nextOffset!]); }}>Next members</button></div>}</>}
    {draft && <div className="card"><h3>Local access for {draft.base.displayName}</h3><p>Member <ShortId value={draft.base.userId} /> · expected revision {draft.base.revision}. {draft.base.disabledAt && 'The global account remains disabled regardless of this local edit.'}</p>
      {draft.assignment ? <p>{draft.assignment.action === 'add' ? 'Add' : 'Remove'} project <ShortId value={draft.assignment.projectId} /> and keep the current {humanize(draft.role)} role and all other assignments.</p> : <fieldset disabled={pending || reviewed !== null || blocked}><legend>Role and explicit project assignments</legend><label className="field"><span>Local role</span><select className="control-input" value={draft.role} onChange={event => { if (isHumanAccessRole(event.target.value)) setDraft({ ...draft, role: event.target.value }); }}><option value="viewer">Viewer</option>{HUMAN_ACCESS_ROLES.filter(role => role !== 'viewer').map(role => <option value={role} key={role}>{humanize(role)}</option>)}</select></label>
      <p>Project assignments scope developer and project-owner Finding operations. They do not add organisation-wide or machine authority, lesson promotion, Lab execution or release overrides.</p>
      <form className="filter-bar" onSubmit={searchProjects}>
        <label className="field"><span>Project name</span><input ref={projectSearchInput} name="projectSearch" type="search" defaultValue={projectSearch} maxLength={160} /></label>
        <button type="submit" className="button button--quiet">Search assignment projects</button>
        {projectSearch && <button type="button" className="button button--quiet" onClick={() => { applyProjectSearch(); projectSearchInput.current?.focus(); }}>Clear project search</button>}
      </form>
      {projectSearchError && <p role="alert">Enter up to 80 characters without control characters.</p>}
      <AsyncState loading={projectsQuery.loading} error={projectsQuery.error ?? (!projectsQuery.loading && projectsQuery.data !== null && !projects ? invalid() : null)} empty={projects?.items.length === 0} emptyMessage={projectSearch ? 'No assignment projects match this name.' : 'No projects were returned on this page.'} onRetry={projectsQuery.reload} />
      {projects && <><ul className="stack">{projects.items.map(project => <li key={project.projectId}><label><input type="checkbox" checked={draft.projectIds.includes(project.projectId)} disabled={projectsQuery.loading || !draft.projectIds.includes(project.projectId) && draft.projectIds.length >= 64} onChange={() => toggle(project.projectId, project.name)} /> {project.name} · <ShortId value={project.projectId} /></label></li>)}</ul><div className="button-row"><button type="button" className="button button--quiet" disabled={projectsQuery.loading || projectOffsets.length === 1} onClick={() => { rememberLabels(); setProjectOffsets(current => current.slice(0, -1)); }}>Previous assignment projects</button><button type="button" className="button button--quiet" disabled={projectsQuery.loading || projects.nextOffset === null} onClick={() => { if (projects.nextOffset !== null) { rememberLabels(); setProjectOffsets(current => [...current, projects.nextOffset!]); } }}>Next assignment projects</button></div></>}
      <h4>Selected projects ({draft.projectIds.length}/64)</h4><p>Assignments outside the visible page remain selected. Remove one explicitly here or on its project page.</p>{draft.projectIds.length === 0 ? <p>No explicit projects selected.</p> : <ul>{draft.projectIds.map(id => <li key={id}>{projects?.items.find(p => p.projectId === id)?.name ?? draft.labels[id] ?? id} · <ShortId value={id} /> <button type="button" className="button button--quiet" onClick={() => toggle(id, draft.labels[id] ?? id)}>Remove assignment</button></li>)}</ul>}
      </fieldset>}
      {!reviewed && <div className="button-row"><button type="button" className="button button--quiet" disabled={!changed || pending || blocked} onClick={review}>Review local access change</button><button type="button" className="button button--quiet" disabled={pending || blocked} onClick={() => { setDraft(null); setError(null); }}>Cancel draft</button></div>}
      {reviewed && <div className="stack"><h4>Reviewed membership change</h4><p>Set local role to {humanize(reviewed.role)} and retain exactly {reviewed.projectIds.length} project assignments at revision {reviewed.expectedRevision}. This atomic request will not overwrite a newer revision.</p><ul>{reviewed.projectIds.map(id => <li key={id}><ShortId value={id} /></li>)}</ul>{draft.base.userId === connection?.actor.actor_id && reviewed.role !== 'administrator' && <p>Your own local role will change. Your browser identity refreshes immediately after the server acknowledges it; access to this administrator screen may end.</p>}<button type="button" className="button button--primary" disabled={pending || blocked} onClick={save}>Apply reviewed local access</button><button type="button" className="button button--quiet" disabled={pending || blocked} onClick={() => setReviewed(null)}>Edit reviewed selection</button></div>}
    </div>}
    {blocked && <p role="alert">The revision conflicted or the save outcome could not be verified. Refresh local access, inspect the current membership and review a new selection. The previous request cannot overwrite it.</p>}
    {error?.code === 'INVALID_HUMAN_ACCESS_RESPONSE' ? <p role="alert">The local membership response could not be verified.</p> : <AsyncState loading={false} error={error} />}
    {message && <p role="status">{message}</p>}<button type="button" className="button button--quiet" disabled={pending} onClick={refresh}>Refresh local access</button>
  </section>;
}
