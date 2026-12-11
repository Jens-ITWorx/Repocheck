"use client";

import { useState } from "react";
import { ApiError } from "../../lib/api";
import type { FindingIntelligenceBinding } from "../../lib/intelligence";
import { readCapturedIntelligence, type RiskContextProviderDTO } from "../../lib/risk-context-sources";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery } from "../connection-provider";
import { AsyncState } from "../ui";

export function RiskIntelligenceSnapshot({ findingId, organisationId, cveId, source }: FindingIntelligenceBinding & {
  cveId: string;
  source: RiskContextProviderDTO;
}) {
  const [open, setOpen] = useState(false);
  const path = `/api/v1/findings/${encodeURIComponent(findingId)}/intelligence?${new URLSearchParams({ snapshotId: source.snapshotId })}`;
  const query = useApiQuery<unknown>(open ? path : null);
  const data = readCapturedIntelligence(query.data, { findingId, organisationId }, cveId, source);
  const error = query.error ?? (query.data !== null && !data
    ? new ApiError("The retained snapshot did not match the evaluation input.", 502, "INVALID_INTELLIGENCE_RESPONSE")
    : null);
  const provider = source.provider === "cisa-kev" ? "CISA KEV" : "FIRST EPSS";
  return <div className="stack">
    <button type="button" className="button button--quiet" aria-expanded={open} onClick={() => setOpen(value => !value)}>
      {open ? "Hide" : "Read"} retained {provider} snapshot
    </button>
    {open && <>
      <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
      {data && <p role="status">The retained {provider} observation for {cveId} matches this evaluation. Checked {formatTimestamp(data.asOf)}.</p>}
    </>}
  </div>;
}
