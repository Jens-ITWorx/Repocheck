'use client';

import { useState, type FormEvent } from 'react';
import { ApiError } from '../../lib/api';
import { canRegisterInventory, isRegistrationInventoryPage, PROJECT_REGISTRATION_PATH, REPOSITORY_REGISTRATION_PATH, projectRegistration, repositoryRegistration, readRegisteredProject, readRegisteredRepository, type ProjectRegistration, type RepositoryRegistration, type RegisteredRepository } from '../../lib/inventory-registration';
import type { ProjectDTO } from '../../lib/types';
import { useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';

function invalid() { return new ApiError('Creation may have completed, but its response could not be verified. Refresh inventory before another attempt.', 502, 'INVALID_INVENTORY_REGISTRATION'); }

function requireInventoryPage(value: unknown, organisationId: string, projectId?: string) {
  if (!isRegistrationInventoryPage(value, organisationId, projectId)) {
    throw new ApiError('The inventory response could not be verified.', 502, 'INVALID_INVENTORY_PAGE');
  }
}

export function CreateProjectForm({ onCreated, onRefresh }: { onCreated: (project: ProjectDTO) => void; onRefresh: () => void }) {
  const { connection, sessionVersion } = useConnection();
  if (!connection || !canRegisterInventory(connection)) return null;
  return <ProjectRegistrationForm key={`${sessionVersion}:${connection.organisation.id}:${connection.actor.actor_id}:${connection.actor.role}:${connection.organisation.mode}`} organisationId={connection.organisation.id} onCreated={onCreated} onRefresh={onRefresh} />;
}

function ProjectRegistrationForm({ organisationId, onCreated, onRefresh }: { organisationId: string; onCreated: (project: ProjectDTO) => void; onRefresh: () => void }) {
  const { send, request } = useConnection();
  const [slug, setSlug] = useState(''), [name, setName] = useState('');
  const [review, setReview] = useState<ProjectRegistration | null>(null);
  const [error, setError] = useState<string | null>(null), [uncertain, setUncertain] = useState(false);
  const { pending, run } = useApiOperation();
  const body = projectRegistration(slug, name);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || uncertain) return;
    setError(null);
    if (!review) { if (body) setReview(body); return; }
    await run(async signal => {
      const result = readRegisteredProject(await send<unknown>(PROJECT_REGISTRATION_PATH, review, signal), organisationId, review);
      if (!result) throw invalid();
      return result;
    }, { onSuccess: project => { setReview(null); setName(''); setSlug(''); onCreated(project); }, onError: failure => { setError(failure.message); setUncertain(failure.status === 0 || failure.status >= 500 || failure.status === 409); } });
  }
  async function refresh() {
    if (pending) return;
    await run(async signal => requireInventoryPage(await request<unknown>('/api/v1/projects?limit=50', signal), organisationId), {
      onSuccess: () => { setReview(null); setUncertain(false); setError(null); onRefresh(); },
      onError: () => setError('Project inventory could not be refreshed. Try refreshing again before creating a project.'),
    });
  }
  return <details className="inventory-registration"><summary>Create project</summary><p>Register an empty project in this organisation. Repository registration and scan evidence remain separate steps.</p>
    <form className="settings-form" onSubmit={submit} aria-busy={pending}>
      <label className="field"><span>Project name</span><input className="control-input" required maxLength={200} value={name} disabled={pending || review !== null || uncertain} onChange={event => setName(event.target.value)} /></label>
      <label className="field"><span>Project slug</span><input className="control-input" required maxLength={80} pattern="[a-z0-9][a-z0-9-]*" autoComplete="off" value={slug} disabled={pending || review !== null || uncertain} onChange={event => setSlug(event.target.value)} /><span className="muted">Use lowercase letters, digits and hyphens.</span></label>
      {review && <dl className="key-values"><div><dt>Project</dt><dd>{review.name}</dd></div><div><dt>Slug</dt><dd>{review.slug}</dd></div></dl>}
      <div><button className="button button--primary" type="submit" disabled={pending || uncertain || body === null}>{pending ? 'Creating…' : review ? 'Create project' : 'Review project'}</button>{review && <button className="button button--quiet" type="button" disabled={pending || uncertain} onClick={() => setReview(null)}>Edit details</button>}</div>
      {error && <p role="alert">{error}</p>}{uncertain && <button className="button button--quiet" type="button" disabled={pending} onClick={() => void refresh()}>{pending ? 'Refreshing inventory…' : 'Refresh inventory before retrying'}</button>}
    </form></details>;
}

export function CreateRepositoryForm({ projectId, projectOrganisationId, onCreated, onRefresh }: { projectId: string; projectOrganisationId: string; onCreated: (repository: RegisteredRepository) => void; onRefresh: () => void }) {
  const { connection, sessionVersion } = useConnection();
  if (!connection || !canRegisterInventory(connection) || projectOrganisationId !== connection.organisation.id) return null;
  return <RepositoryRegistrationForm key={`${sessionVersion}:${connection.organisation.id}:${connection.actor.actor_id}:${connection.actor.role}:${connection.organisation.mode}:${projectId}`} organisationId={connection.organisation.id} projectId={projectId} onCreated={onCreated} onRefresh={onRefresh} />;
}

function RepositoryRegistrationForm({ organisationId, projectId, onCreated, onRefresh }: { organisationId: string; projectId: string; onCreated: (repository: RegisteredRepository) => void; onRefresh: () => void }) {
  const { send, request } = useConnection();
  const [canonicalKey, setCanonicalKey] = useState(''), [displayUri, setDisplayUri] = useState('');
  const [review, setReview] = useState<RepositoryRegistration | null>(null);
  const [error, setError] = useState<string | null>(null), [notice, setNotice] = useState<string | null>(null), [uncertain, setUncertain] = useState(false);
  const { pending, run } = useApiOperation();
  const body = repositoryRegistration(projectId, canonicalKey, displayUri);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || uncertain) return;
    setError(null); setNotice(null);
    if (!review) { if (body) setReview(body); return; }
    await run(async signal => {
      const result = readRegisteredRepository(await send<unknown>(REPOSITORY_REGISTRATION_PATH, review, signal), organisationId, review);
      if (!result) throw invalid();
      return result;
    }, { onSuccess: repository => { setReview(null); setCanonicalKey(''); setDisplayUri(''); setNotice(`Registered repository ${repository.repositoryId}. No source was fetched or scanned.`); onCreated(repository); }, onError: failure => { setError(failure.message); setUncertain(failure.status === 0 || failure.status >= 500 || failure.status === 409); } });
  }
  async function refresh() {
    if (pending) return;
    const query = new URLSearchParams({ projectId, limit: '8' });
    await run(async signal => requireInventoryPage(await request<unknown>(`/api/v1/repositories?${query}`, signal), organisationId, projectId), {
      onSuccess: () => { setReview(null); setUncertain(false); setError(null); setNotice(null); onRefresh(); },
      onError: () => setError('Repository inventory could not be refreshed. Try refreshing again before registering a repository.'),
    });
  }
  return <details className="inventory-registration"><summary>Add repository</summary><p>Register repository metadata for this project. This does not fetch source, connect a provider or establish a verified revision.</p>
    <form className="settings-form" onSubmit={submit} aria-busy={pending}>
      <label className="field"><span>Repository identifier</span><input className="control-input" required maxLength={512} value={canonicalKey} disabled={pending || review !== null || uncertain} onChange={event => setCanonicalKey(event.target.value)} /><span className="muted">A stable owner/repository identifier or Git URL, without credentials, query parameters or a fragment.</span></label>
      <label className="field"><span>Display URL (optional)</span><input className="control-input" type="url" maxLength={1024} value={displayUri} disabled={pending || review !== null || uncertain} onChange={event => setDisplayUri(event.target.value)} /><span className="muted">An HTTP or HTTPS repository URL without credentials, query parameters or a fragment.</span></label>
      {review && <dl className="key-values"><div><dt>Repository</dt><dd>{review.canonicalKey}</dd></div><div><dt>Display URL</dt><dd>{review.displayUri ?? 'None'}</dd></div></dl>}
      <div><button className="button button--primary" type="submit" disabled={pending || uncertain || body === null}>{pending ? 'Registering…' : review ? 'Register repository' : 'Review repository'}</button>{review && <button className="button button--quiet" type="button" disabled={pending || uncertain} onClick={() => setReview(null)}>Edit details</button>}</div>
      {error && <p role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}{uncertain && <button className="button button--quiet" type="button" disabled={pending} onClick={() => void refresh()}>{pending ? 'Refreshing inventory…' : 'Refresh inventory before retrying'}</button>}
    </form></details>;
}
