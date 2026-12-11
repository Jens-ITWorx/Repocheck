"use client";

import { useState } from "react";
import { ApiError } from "../../lib/api";
import { comparisonEventPath, readComparisonEvent } from "../../lib/scan-comparison";
import type { FindingEventDTO } from "../../lib/types";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery } from "../connection-provider";
import { AsyncState, ShortId } from "../ui";

export function RetainedFindingEvent({ findingId, eventId, scanId, label = "Retained target event", expectedKind }: {
  findingId: string;
  eventId: string;
  scanId: string;
  label?: string;
  expectedKind?: FindingEventDTO["kind"];
}) {
  const [open, setOpen] = useState(false);
  const scope = { findingId, eventId, scanId };
  const event = useApiQuery<unknown>(open ? comparisonEventPath(scope) : null);
  const parsed = readComparisonEvent(event.data, scope);
  const retained = parsed && (!expectedKind || parsed.kind === expectedKind) ? parsed : null;
  const error = event.error ?? (event.data !== null && !retained
    ? new ApiError("The lifecycle event could not be verified for this Finding and scan.", 502, "INVALID_FINDING_EVENT")
    : null);
  return <details onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>{label} <ShortId value={eventId} /></summary>
    {open && <>
      <AsyncState loading={event.loading} error={error} onRetry={event.reload} />
      {retained && <dl className="key-values">
        <div><dt>Event</dt><dd>{humanize(retained.kind)}</dd></div>
        <div><dt>Sequence</dt><dd>{retained.sequence}</dd></div>
        <div><dt>Recorded</dt><dd>{formatTimestamp(retained.createdAt)}</dd></div>
        <div><dt>Assessment</dt><dd><ShortId value={retained.assessmentId} /></dd></div>
      </dl>}
    </>}
  </details>;
}
