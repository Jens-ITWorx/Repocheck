"use client";

import Link from "next/link";
import { auditRecordHistoryHref } from "../lib/audit";
import { useConnection } from "./connection-provider";

export function AuditRecordLink({ targetId, label = "Audit history" }: { targetId?: string; label?: string }) {
  const { connection } = useConnection();
  const href = auditRecordHistoryHref(targetId, connection?.actor.role, connection?.actor.actor_type);
  return href && <Link className="button button--quiet" href={href} prefetch={false}>{label}</Link>;
}
