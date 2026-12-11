"use client";

import { useId, useState } from "react";
import { ApiError } from "../../lib/api";
import { readWorkAssignees } from "../../lib/finding-work";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, Pagination, ShortId } from "../ui";

export function WorkAssigneePicker({
  findingId, pending, currentAssigneeId, selectedCount, onAssign,
}: {
  findingId: string;
  pending: boolean;
  currentAssigneeId?: string;
  selectedCount?: number;
  onAssign: (userId: string) => void;
}) {
  const { connection } = useConnection();
  const searchId = useId();
  const [name, setName] = useState("");
  const [lookup, setLookup] = useState<{ search: string; after: string | null }>({ search: "", after: null });
  const params = new URLSearchParams({ q: lookup.search });
  if (lookup.after !== null) params.set("after", lookup.after);
  const candidates = useApiQuery<unknown>(`/api/v1/findings/${findingId}/work/assignees?${params}`);
  const assignees = readWorkAssignees(candidates.data, connection?.organisation.id ?? "", findingId, lookup.search, lookup.after);
  const error = candidates.error ?? (candidates.data !== null && !assignees
    ? new ApiError("The assignment choices could not be verified.", 502, "INVALID_WORK_ASSIGNEES") : null);
  const action = selectedCount === undefined ? "Assign" : `Assign ${selectedCount} selected`;

  return <div className="stack">
    <form className="stack" onSubmit={event => {
      event.preventDefault();
      if (pending) return;
      const search = name.trim();
      if (lookup.after === null && lookup.search === search) candidates.reload();
      else setLookup({ search, after: null });
    }}>
      <div className="field"><label htmlFor={searchId}>Member name</label>
        <input id={searchId} className="control-input" value={name} maxLength={80}
          disabled={pending} onChange={event => setName(event.target.value)} /></div>
      <button type="submit" className="button button--quiet" disabled={pending}>Find members</button>
    </form>
    <AsyncState loading={candidates.loading} error={error} onRetry={candidates.reload}
      empty={assignees?.items.length === 0} emptyMessage="No active members on this page." />
    {assignees && assignees.items.length > 0 && <ul className="stack" aria-label="Matching members">
      {assignees.items.map(member => <li key={member.userId} className="inline-links">
        <span>{member.displayName || "Member"} · <ShortId value={member.userId} /></span>
        <button type="button" className="button button--quiet" disabled={pending || member.userId === currentAssigneeId}
          aria-label={`${action} to ${member.displayName || "member"} (${member.userId})`}
          onClick={() => onAssign(member.userId)}>{action}</button>
      </li>)}
    </ul>}
    <Pagination nextCursor={assignees?.nextAfter ?? null}
      onNext={() => setLookup({ ...lookup, after: assignees?.nextAfter ?? null })}
      onReset={lookup.after !== null ? () => setLookup({ ...lookup, after: null }) : undefined}
      loading={candidates.loading || pending} />
  </div>;
}
