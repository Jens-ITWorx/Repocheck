"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { issuePassportBody, passportDetailPage, passportListPath, readPassport, readPassports, verifyPassportManifest } from "../../lib/passports";
import { canEvaluate } from "../../lib/policy";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState } from "../ui";

export function IssuePassport({ evaluationId, artifactDigest }: { evaluationId: string; artifactDigest: string }) {
  const { connection, send } = useConnection();
  const router = useRouter();
  const [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const lookup = useApiQuery<unknown>(passportListPath(artifactDigest, 0, evaluationId));
  const list = readPassports(lookup.data, artifactDigest, evaluationId);
  const issued = list?.items[0];
  const lookupError = lookup.error ?? (!lookup.loading && lookup.data !== null && !list
    ? new ApiError("The Passport lookup did not match this release decision.", 502, "INVALID_PASSPORT_RESPONSE")
    : null);
  const allowed = canEvaluate(connection?.actor.role, connection?.actor.actor_type);
  const issue = () => {
    if (!allowed || pending || lookup.loading || lookupError || list?.items.length !== 0) return;
    setError(null);
    void run(async signal => {
      const raw = await send<unknown>("/api/v1/passports", issuePassportBody(evaluationId), signal);
      const data = readPassport(raw, undefined, connection?.organisation.id);
      if (!data || data.evaluationId !== evaluationId || data.artifactDigest !== artifactDigest || !await verifyPassportManifest(data)) {
        throw new ApiError("The passport did not match this retained release decision.", 502, "INVALID_PASSPORT_RESPONSE");
      }
      return data;
    }, {
      onSuccess: data => router.push(passportDetailPage(data)), onError: setError, onSettled: lookup.reload,
    });
  };
  return <section className="section" aria-labelledby="issue-passport-title" aria-busy={pending || lookup.loading}>
    <div className="section-heading"><h2 id="issue-passport-title">Security Passport</h2></div>
    <AsyncState loading={lookup.loading} error={lookupError} onRetry={lookup.reload} />
    {issued && !lookupError && <Link className="button button--quiet" href={passportDetailPage(issued)}>Open issued Security Passport</Link>}
    {list?.items.length === 0 && !lookupError && <>
      <p>No Passport has been issued for this release decision.</p>
      {allowed ? <button type="button" className="button button--primary" disabled={pending || lookup.loading} onClick={issue}>{pending ? "Issuing…" : "Issue Security Passport"}</button>
        : <p className="muted">Security analysts and administrators can issue passports from retained decisions.</p>}
    </>}
    {!issued && <AsyncState loading={false} error={error} onRetry={issue} />}
  </section>;
}
