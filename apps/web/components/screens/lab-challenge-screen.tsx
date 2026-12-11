"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { ApiError } from "../../lib/api";
import { isLabId, readLabChallenge, verifyLabChallenge, type LabChallenge } from "../../lib/agent-lab";
import { canActivate } from "../../lib/policy";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId } from "../ui";

function invalid() { return new ApiError("The challenge manifest or source metadata could not be verified. Refresh before continuing.", 502, "INVALID_LAB_RESPONSE"); }
export function LabChallengeScreen({ challengeVersionId }: { challengeVersionId: string }) {
  const { sessionVersion } = useConnection();
  return <ChallengeWorkspace key={`${sessionVersion}\u0000${challengeVersionId}`} challengeVersionId={challengeVersionId} />;
}
function ChallengeWorkspace({ challengeVersionId }: { challengeVersionId: string }) {
  const { connection, send } = useConnection();
  const admin = canActivate(connection?.actor.role, connection?.actor.actor_type);
  const validId = isLabId(challengeVersionId);
  const query = useApiQuery<unknown>(validId ? `/api/v1/lab/challenges/${challengeVersionId}` : null);
  const parsed = useMemo(() => query.data === null || !connection ? null : readLabChallenge(query.data, connection.organisation.id, challengeVersionId), [query.data, connection, challengeVersionId]);
  const [verification, setVerification] = useState<{ raw: unknown; challenge: LabChallenge | null } | null>(null);
  useEffect(() => {
    let current = true;
    if (parsed) void verifyLabChallenge(parsed).then(ok => { if (current) setVerification({ raw: query.data, challenge: ok ? parsed : null }); }).catch(() => { if (current) setVerification({ raw: query.data, challenge: null }); });
    return () => { current = false; };
  }, [parsed, query.data]);
  const checking = parsed !== null && verification?.raw !== query.data;
  const challenge = verification && verification.raw === query.data ? verification.challenge : null;
  const [review, setReview] = useState(false), [error, setError] = useState<ApiError | null>(null), [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const withdraw = () => {
    if (!admin || !review || !challenge || challenge.withdrawnAt !== null || pending) return;
    const current = challenge;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>(`/api/v1/lab/challenges/${current.challengeVersionId}/withdraw`, { schemaVersion: 'lab-challenge-withdraw-v1' }, signal);
      const value = readLabChallenge(raw, current.organisationId, current.challengeVersionId);
      if (!value || value.withdrawnAt === null || value.manifestDigest !== current.manifestDigest || value.registeredAt !== current.registeredAt || value.registeredBy.actorId !== current.registeredBy.actorId || !await verifyLabChallenge(value)) throw invalid();
      return value;
    }, { onSuccess: () => { setReview(false); setMessage("Challenge version withdrawn. Its immutable manifest and source metadata remain readable. No execution was started."); }, onError: setError, onSettled: query.reload });
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="Agent Lab · immutable challenge version" title={challenge?.manifest.title ?? "Lab challenge"} description="Retained manifest and source file hashes, with separate functional and security case contracts." actions={<button type="button" className="button button--quiet" disabled={pending || query.loading || checking} onClick={query.reload}>Refresh challenge version</button>} />
    <p><Link href="/lab/challenges">Back to challenge catalogue</Link></p>
    {!validId && <p role="alert">This challenge identifier is invalid. No challenge request was made.</p>}
    <AsyncState loading={query.loading || checking} error={query.error ?? (!query.loading && !checking && query.data !== null && (!parsed || !challenge) ? invalid() : null)} onRetry={query.reload} />
    {challenge && <>
      <section className="section" aria-labelledby="lab-challenge-identity-title"><div className="section-heading"><h2 id="lab-challenge-identity-title">Retained challenge</h2></div>
        <dl className="key-values"><div><dt>Version identity</dt><dd>{challenge.manifest.challengeKey} · version {challenge.manifest.version}<div><ShortId value={challenge.challengeVersionId} /></div></dd></div><div><dt>Organisation</dt><dd><ShortId value={challenge.organisationId} /></dd></div><div><dt>Manifest SHA-256</dt><dd><code className="code">{challenge.manifestDigest}</code></dd></div><div><dt>Starting tree SHA-256</dt><dd><code className="code">{challenge.manifest.startingTreeDigest}</code></dd></div><div><dt>Registered</dt><dd>{formatTimestamp(challenge.registeredAt)} · human administrator <ShortId value={challenge.registeredBy.actorId} /></dd></div><div><dt>Withdrawal</dt><dd>{challenge.withdrawnAt ? `Withdrawn ${formatTimestamp(challenge.withdrawnAt)}; retained for history` : "Not withdrawn"}</dd></div></dl>
        <p>Challenge registration does not authorize execution or establish that any case has run. Current execution availability requires a separately qualified Lab profile.</p>
        <p><Link href={`/lab/runs?challengeVersionId=${challenge.challengeVersionId}`}>Open provided-candidate runs for this challenge</Link></p>
        {admin && challenge.withdrawnAt === null && (review ? <div className="card"><p>Withdraw this challenge version while keeping its immutable manifest and evidence readable?</p><button type="button" className="button button--primary" disabled={pending} onClick={withdraw}>Confirm withdraw challenge version</button>{" "}<button type="button" className="button button--quiet" disabled={pending} onClick={() => setReview(false)}>Keep challenge version</button></div> : <button type="button" className="button button--quiet" disabled={pending || query.loading} onClick={() => setReview(true)}>Withdraw challenge version</button>)}
        <AsyncState loading={false} error={error} />{message && <p role="status">{message}</p>}
      </section>
      <section className="section" aria-labelledby="lab-public-task-title"><div className="section-heading"><h2 id="lab-public-task-title">Public task contract</h2></div><p style={{ whiteSpace: 'pre-wrap' }}>{challenge.manifest.task}</p><p>Allowed candidate output: {challenge.manifest.allowedOutputPaths.join(', ')}. Submit a provided candidate from the run workspace when a qualified execution profile is available.</p>
        <details><summary>Fixed resource and artifact contract</summary><dl className="key-values">{Object.entries(challenge.manifest.limits).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl><p>Expected artifacts: {challenge.manifest.expectedArtifacts.join(', ')}. These are required artifact names, not evidence that artifacts exist.</p></details>
      </section>
      <section className="section" aria-labelledby="lab-case-contract-title"><div className="section-heading"><h2 id="lab-case-contract-title">Functional and security case contracts</h2></div><p>Scoring contract: {challenge.manifest.scoringVersion}. Counts remain separate and unexecuted; they are not a general security or production-readiness certificate.</p>
        <div className="table-wrap"><table className="data-table"><caption>Public suite identity and case IDs. No hidden assertions or case results are returned.</caption><thead><tr><th scope="col">Suite</th><th scope="col">Version / digest</th><th scope="col">Cases</th><th scope="col">Result</th></tr></thead><tbody>{[challenge.manifest.functionalSuite, challenge.manifest.securitySuite].map(suite => <tr key={suite.suiteId}><th scope="row">{suite.suiteId}</th><td>Version {suite.version}<div><code className="code">{suite.digest}</code></div></td><td>{suite.caseIds.length}<ul>{suite.caseIds.map(id => <li key={id}><code>{id}</code></li>)}</ul></td><td>Not executed · no score</td></tr>)}</tbody></table></div>
      </section>
      <section className="section" aria-labelledby="lab-source-metadata-title"><div className="section-heading"><h2 id="lab-source-metadata-title">Source metadata</h2></div><p>{challenge.manifest.sourceFileCount} files · {challenge.manifest.sourceBytes} UTF-8 content bytes. This response contains source file metadata, without raw source.</p>
        <dl className="key-values"><div><dt>Retained source evidence</dt><dd><ShortId value={challenge.manifest.sourceEvidenceRef.evidenceId} /> · {challenge.manifest.sourceEvidenceRef.evidenceClass} · {challenge.manifest.sourceEvidenceRef.sizeBytes} canonical bytes<div><code className="code">{challenge.manifest.sourceEvidenceRef.sha256}</code></div></dd></div></dl>
        <div className="table-wrap"><table className="data-table"><caption>Every retained source file path, UTF-8 byte count and SHA-256.</caption><thead><tr><th scope="col">Path</th><th scope="col">Bytes</th><th scope="col">SHA-256</th></tr></thead><tbody>{challenge.manifest.sourceFiles.map(file => <tr key={file.path}><th scope="row"><code>{file.path}</code></th><td>{file.bytes}</td><td><code className="code">{file.sha256}</code></td></tr>)}</tbody></table></div>
      </section>
    </>}
  </div>;
}
