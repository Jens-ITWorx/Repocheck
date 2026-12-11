'use client';

import Link from 'next/link';
import { useMemo, useState } from 'react';
import { ApiError } from '../../lib/api';
import { canRegisterInventory } from '../../lib/inventory-registration';
import { eligibleRepositoryVerifier, matchesTrackingReply, matchesVerifierGrantReply, matchesVerifierRevokeReply, readRepositoryBranches, readRepositoryVerifiers, repositoryBranchesPath, repositoryTrackingBody, repositoryTrackingPath, repositoryVerifierBody, repositoryVerifierGrantPath, repositoryVerifierRevokePath, repositoryVerifiersPath, type RepositoryBinding, type RepositoryBranch, type RepositoryVerifier } from '../../lib/repository-admin';
import { accessOverviewPath, readAccessPage, serviceIdentityHref, type ServiceIdentity } from '../../lib/settings';
import { formatTimestamp } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, Pagination, ShortId } from '../ui';

type Review = { kind: 'tracking'; branch: RepositoryBranch; desired: boolean } | { kind: 'grant'; identity: ServiceIdentity } | { kind: 'revoke'; grant: RepositoryVerifier };
function invalid() { return new ApiError('The repository administration response could not be verified. Refresh before another action.', 502, 'INVALID_REPOSITORY_ADMIN_RESPONSE'); }

export function RepositoryAdminControls({ binding, onChanged }: { binding: RepositoryBinding; onChanged: () => void }) {
  const { connection, sessionVersion } = useConnection();
  if (!connection || !canRegisterInventory(connection) || connection.organisation.id !== binding.organisationId) return null;
  return <RepositoryWorkspace key={`${sessionVersion}:${connection.organisation.id}:${connection.actor.actor_id}:${connection.actor.role}:${connection.organisation.mode}:${binding.projectId}:${binding.repositoryId}`} binding={binding} onChanged={onChanged} />;
}

function RepositoryWorkspace({ binding, onChanged }: { binding: RepositoryBinding; onChanged: () => void }) {
  const { send } = useConnection();
  const [cursor, setCursor] = useState<string | null>(null), [offset, setOffset] = useState(0), [serviceId, setServiceId] = useState('');
  const [identityCursor, setIdentityCursor] = useState<string | null>(null);
  const branchesQuery = useApiQuery<unknown>(repositoryBranchesPath(binding.repositoryId, cursor));
  const grantsQuery = useApiQuery<unknown>(repositoryVerifiersPath(binding.repositoryId, offset));
  const identitiesQuery = useApiQuery<unknown>(accessOverviewPath(identityCursor));
  const branches = useMemo(() => branchesQuery.data === null ? null : readRepositoryBranches(branchesQuery.data, binding), [branchesQuery.data, binding]);
  const grants = useMemo(() => grantsQuery.data === null ? null : readRepositoryVerifiers(grantsQuery.data, binding, offset), [grantsQuery.data, binding, offset]);
  const access = useMemo(() => readAccessPage(identitiesQuery.data, identityCursor), [identitiesQuery.data, identityCursor]);
  const [review, setReview] = useState<Review | null>(null), [error, setError] = useState<ApiError | null>(null), [notice, setNotice] = useState<string | null>(null), [uncertain, setUncertain] = useState(false);
  const { pending, run } = useApiOperation();
  const locked = pending || review !== null || uncertain;
  const branchReady = Boolean(branches && !branchesQuery.loading && !branchesQuery.error);
  const grantReady = Boolean(grants && !grantsQuery.loading && !grantsQuery.error);
  const accessReady = Boolean(access && !identitiesQuery.loading && !identitiesQuery.error);
  const choices = access?.identities.filter(identity => eligibleRepositoryVerifier(identity) && !grants?.items.some(grant => grant.serviceIdentityId === identity.identityId)) ?? [];
  const identityName = (id: string) => access?.identities.find(identity => identity.identityId === id)?.name;
  function refresh() { if (pending) return; setReview(null); setServiceId(''); setError(null); setNotice(null); setUncertain(false); branchesQuery.reload(); grantsQuery.reload(); identitiesQuery.reload(); }
  function showIdentityPage(next: string | null) { setServiceId(''); setIdentityCursor(next); }
  function choose(next: Review) { if (locked) return; setError(null); setNotice(null); setReview(next); }
  const reviewReady = review?.kind === 'tracking' ? branchReady && branches!.items.some(branch => branch.branchId === review.branch.branchId && (!review.desired || branch.head !== null))
    : review?.kind === 'grant' ? grantReady && accessReady && choices.some(identity => identity.identityId === review.identity.identityId)
    : review?.kind === 'revoke' ? grantReady && grants!.items.some(grant => grant.verifierGrantId === review.grant.verifierGrantId && grant.revokedAt === null) : false;
  async function apply() {
    if (!review || !reviewReady || pending || uncertain) return;
    const action = review;
    await run(async signal => {
      if (action.kind === 'tracking') {
        const raw = await send<unknown>(repositoryTrackingPath(binding.repositoryId, action.branch.branchId)!, repositoryTrackingBody(action.desired), signal);
        if (!matchesTrackingReply(raw, binding.repositoryId, action.branch, action.desired)) throw invalid();
      } else if (action.kind === 'grant') {
        const body = repositoryVerifierBody(action.identity.identityId);
        if (!body) throw invalid();
        const raw = await send<unknown>(repositoryVerifierGrantPath(binding.repositoryId)!, body, signal);
        if (!matchesVerifierGrantReply(raw, binding.repositoryId, action.identity.identityId)) throw invalid();
      } else {
        const raw = await send<unknown>(repositoryVerifierRevokePath(binding.repositoryId, action.grant.verifierGrantId)!, {}, signal);
        if (!matchesVerifierRevokeReply(raw, binding.repositoryId, action.grant)) throw invalid();
      }
    }, { onSuccess: () => { setReview(null); setServiceId(''); setNotice(action.kind === 'tracking' ? 'Branch tracking updated. Existing findings and risk are reassessed by the server.' : action.kind === 'grant' ? 'The selected service is authorized to report inventory for this repository.' : 'Verifier authorization revoked. Accepted historical inventory remains retained.'); branchesQuery.reload(); grantsQuery.reload(); identitiesQuery.reload(); onChanged(); }, onError: failure => { setError(failure); setUncertain(failure.status === 0 || failure.status >= 500 || failure.status === 409); } });
  }
  return <div className="stack">
    <p className="muted"><ShortId value={binding.repositoryId} /> · Manage tracked branches and verifier access.</p>
    <button className="button button--quiet" type="button" disabled={pending} onClick={refresh}>Refresh repository administration</button>
    {error && <p role="alert">{error.message}</p>}{notice && <p role="status">{notice}</p>}{uncertain && <p role="status">The action may have completed. Refresh before another mutation; requests are not automatically retried.</p>}
    {review && <section className="section" aria-labelledby="repository-review-title"><h4 id="repository-review-title">Review repository change</h4>
      {review.kind === 'tracking' ? <p>{review.desired ? 'Include' : 'Exclude'} <strong>{review.branch.canonicalRef}</strong> in tracked-branch posture. This does not change its verified revision or supply scan evidence.</p> : review.kind === 'grant' ? <p>Authorize <strong>{review.identity.name}</strong> to report verified repository inventory for this repository only. Existing token scopes still apply; no token or agent authority is created.</p> : <p>Revoke <strong>{identityName(review.grant.serviceIdentityId) ?? review.grant.serviceIdentityId}</strong> for this repository. Historical accepted revisions and branch heads remain retained.</p>}
      <button className="button button--primary" type="button" disabled={!reviewReady || pending || uncertain} onClick={() => void apply()}>{pending ? 'Applying…' : 'Confirm repository change'}</button> <button className="button button--quiet" type="button" disabled={pending || uncertain} onClick={() => setReview(null)}>Cancel review</button>
      {!reviewReady && <p role="status">Refresh and review the current repository records before applying.</p>}
    </section>}
    <section className="section"><h4>Registered branches</h4><AsyncState loading={branchesQuery.loading} error={branchesQuery.error ?? (branchesQuery.data !== null && !branches ? invalid() : null)} onRetry={branchesQuery.reload} />
      {branches && <>{branches.items.length > 0 ? <div className="table-wrap"><table className="data-table"><thead><tr><th>Branch</th><th>Retained head</th><th>Tracked</th><th>Action</th></tr></thead><tbody>{branches.items.map(branch => <tr key={branch.branchId}><th scope="row">{branch.canonicalRef}</th><td>{branch.head ? <><code>{branch.head.commitSha}</code><br />{branch.head.objectFormat} · generation {branch.headGeneration}<br />{formatTimestamp(branch.head.verifiedAt)}</> : 'Awaiting a verified branch head'}</td><td>{branch.isTracked ? 'Included' : 'Excluded'}</td><td><button type="button" className="button button--quiet" disabled={locked || !branchReady || !branch.isTracked && branch.head === null} onClick={() => choose({ kind: 'tracking', branch, desired: !branch.isTracked })}>{branch.isTracked ? 'Exclude branch' : 'Track branch'}</button></td></tr>)}</tbody></table></div>
        : <p className="muted">{cursor ? 'No branches on this page.' : 'No branches have been reported. An authorized verifier can report branch inventory.'}</p>}
        <Pagination nextCursor={branches.nextCursor} onNext={() => { setReview(null); setCursor(branches.nextCursor); }} onReset={cursor ? () => { setReview(null); setCursor(null); } : undefined} loading={locked || branchesQuery.loading} />
      </>}
    </section>
    <section className="section"><h4>Repository inventory verifiers</h4><AsyncState loading={grantsQuery.loading} error={grantsQuery.error ?? (grantsQuery.data !== null && !grants ? invalid() : null)} onRetry={grantsQuery.reload} />
      {grants && <>{grants.items.length > 0 ? <div className="table-wrap"><table className="data-table"><thead><tr><th>Service identity</th><th>Granted</th><th>Revocation</th><th>Action</th></tr></thead><tbody>{grants.items.map(grant => <tr key={grant.verifierGrantId}><td><Link href={serviceIdentityHref(grant.serviceIdentityId)!} prefetch={false}>{identityName(grant.serviceIdentityId) ?? <ShortId value={grant.serviceIdentityId} />}</Link></td><td>{formatTimestamp(grant.createdAt)}</td><td>{grant.revokedAt ? formatTimestamp(grant.revokedAt) : 'Active grant'}</td><td>{grant.revokedAt === null && <button type="button" className="button button--quiet" disabled={locked || !grantReady} onClick={() => choose({ kind: 'revoke', grant })}>Revoke verifier</button>}</td></tr>)}</tbody></table></div>
        : <p className="muted">{offset ? 'No verifier grants on this page.' : 'No verifier has been authorized for this repository.'}</p>}
        {(offset > 0 || grants.nextOffset !== null) && <div className="finding-hero__actions" role="group" aria-label="Verifier grant pages"><button className="button button--quiet" type="button" disabled={locked || grantsQuery.loading || offset === 0} onClick={() => setOffset(value => Math.max(0, value - 25))}>Previous verifier grants</button> <button className="button button--quiet" type="button" disabled={locked || grantsQuery.loading || grants.nextOffset === null || grants.nextOffset > 100000} onClick={() => { if (grants.nextOffset !== null) setOffset(grants.nextOffset); }}>Next verifier grants</button></div>}
      </>}
      <AsyncState loading={identitiesQuery.loading} error={identitiesQuery.error ?? (identitiesQuery.data !== null && !access ? invalid() : null)} onRetry={identitiesQuery.reload} />
      {choices.length > 0 && <><label className="field"><span>Existing service verifier</span><select className="control-input" disabled={locked || !accessReady || !grantReady} value={serviceId} onChange={event => setServiceId(event.target.value)}><option value="">Choose a service identity</option>{choices.map(identity => <option key={identity.identityId} value={identity.identityId}>{identity.name} ({identity.kind})</option>)}</select></label>
      <button type="button" className="button button--quiet" disabled={locked || !accessReady || !grantReady || !choices.some(identity => identity.identityId === serviceId)} onClick={() => { const identity = choices.find(value => value.identityId === serviceId); if (identity) choose({ kind: 'grant', identity }); }}>Review verifier authorization</button></>}
      {(access?.nextCursor || identityCursor) && <div role="group" aria-label="Service verifier identity pages">
        <Pagination nextCursor={access?.nextCursor ?? null} onNext={() => showIdentityPage(access?.nextCursor ?? null)}
          onReset={identityCursor ? () => showIdentityPage(null) : undefined} loading={locked || identitiesQuery.loading} />
      </div>}
      {accessReady && !choices.length && <p>No eligible service identity on this page. A non-agent identity needs an active token with inventory write scope.</p>}
      <p><Link href="/settings?section=access">Manage service identities</Link>. Token scopes and repository verifier authorization are separate controls.</p>
    </section>
  </div>;
}
