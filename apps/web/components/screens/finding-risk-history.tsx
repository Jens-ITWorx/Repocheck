"use client";

import Link from "next/link";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { readRiskHistory, riskEvaluationPage, riskHistoryPath } from "../../lib/risk-evaluation";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery } from "../connection-provider";
import { AsyncState, RiskBadge, ShortId } from "../ui";

export function FindingRiskHistory({ findingId, organisationId, origin }: {
  findingId: string; organisationId: string; origin: Pick<URLSearchParams, "getAll">;
}) {
  const [offset, setOffset] = useState(0);
  const query = useApiQuery<unknown>(riskHistoryPath(findingId, offset));
  const data = readRiskHistory(query.data, findingId, organisationId, offset);
  const error = query.error ?? (query.data !== null && !data
    ? new ApiError("The risk history could not be verified for this finding.", 502, "INVALID_RISK_RESPONSE")
    : null);
  const nextOffset = data?.nextOffset ?? null;
  return <div className="stack">
    <AsyncState loading={query.loading} error={error} onRetry={query.reload}
      empty={data?.items.length === 0} emptyMessage="No retained risk evaluations on this page." />
    {data && data.items.length > 0 && <ul className="stack" aria-label="Retained risk evaluations">
      {data.items.map(item => {
        const href = riskEvaluationPage(findingId, item.evaluationId, null, origin);
        const label = <>{formatTimestamp(item.evaluatedAt)} · <ShortId value={item.evaluationId} /></>;
        return <li key={item.evaluationId}>
          {href ? <Link href={href}>{label}</Link> : label}{" · "}<code>{item.modelVersion}</code>{" · "}<RiskBadge score={item.score} band={item.band} />
        </li>;
      })}
    </ul>}
    <div className="inline-links">
      {offset > 0 && <button type="button" className="button button--quiet" disabled={query.loading} onClick={() => setOffset(0)}>Newest evaluations</button>}
      {nextOffset !== null && <button type="button" className="button button--quiet" disabled={query.loading} onClick={() => setOffset(nextOffset)}>Older evaluations</button>}
    </div>
  </div>;
}
