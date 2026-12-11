import Link from "next/link";
import type { ReactNode } from "react";
import {
  KIND_LABELS, STATUS_LABELS, VEX_LABELS, findingExceptionPath,
  type ExceptionPerson, type FindingExceptionRecord,
} from "../../lib/finding-exceptions";
import { formatTimestamp } from "../../lib/view-models";
import { ShortId } from "../ui";

export function exceptionPersonName(person: ExceptionPerson | null, actorId: string | null): string {
  if (!person) return "nobody";
  if (person.userId === actorId) return "you";
  return person.displayName ?? (person.member ? "a member" : "a former member");
}

export function FindingExceptionRecordCard({ item, actorId, actions }: {
  item: FindingExceptionRecord;
  actorId: string | null;
  actions?: ReactNode;
}) {
  const name = (person: ExceptionPerson | null) => exceptionPersonName(person, actorId);
  const actorName = (id: string) => {
    const who = [item.requestedBy, item.decidedBy, item.revokedBy, item.owner].find((person) => person?.userId === id);
    return who ? name(who) : "a member";
  };

  return <article className="panel">
    <div className="section-heading"><h3>{KIND_LABELS[item.kind]}</h3><span className="state-badge" data-exception-status={item.effectiveStatus}>{STATUS_LABELS[item.effectiveStatus]}</span></div>
    <p>{item.justification}</p>
    <dl className="key-values">
      {item.vexJustification && <div><dt>Not affected because</dt><dd>{VEX_LABELS[item.vexJustification]}</dd></div>}
      {item.compensatingControls && <div><dt>Compensating controls</dt><dd>{item.compensatingControls}</dd></div>}
      <div><dt>Owner</dt><dd>{name(item.owner)}</dd></div>
      <div><dt>Requested</dt><dd>{name(item.requestedBy)} · {formatTimestamp(item.requestedAt)}</dd></div>
      {item.decidedBy && <div><dt>Decided by</dt><dd>{name(item.decidedBy)}</dd></div>}
      {item.revokedBy && <div><dt>Revoked by</dt><dd>{name(item.revokedBy)}</dd></div>}
      <div><dt>Expires</dt><dd>{formatTimestamp(item.expiresAt)}</dd></div>
      {item.reviewOn && <div><dt>Review on</dt><dd>{item.reviewOn}</dd></div>}
      {item.evidenceIds.length > 0 && <div><dt>Linked evidence</dt><dd className="inline-links">
        {item.evidenceIds.map(id => <Link key={id} href={`/evidence/${id}`}><ShortId value={id} /></Link>)}
      </dd></div>}
      {item.renewsExceptionId && <div><dt>Renews</dt><dd><Link href={findingExceptionPath(item.findingId, item.renewsExceptionId)}>Earlier exception <ShortId value={item.renewsExceptionId} /></Link></dd></div>}
    </dl>
    <ul className="muted">{item.history.map((event) => <li key={event.sequence}>
      {event.kind} · {actorName(event.actorId)} · {formatTimestamp(event.occurredAt)}{event.note ? ` · ${event.note}` : ""}
    </li>)}</ul>
    {actions}
  </article>;
}
