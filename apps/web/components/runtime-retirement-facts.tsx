import { AuditRecordLink } from "./audit-record-link";
import { formatTimestamp } from "../lib/view-models";
import type { readRuntimeRetirementRecord } from "../lib/runtime-history";

export function RuntimeRetirementFacts({ record }: { record: NonNullable<ReturnType<typeof readRuntimeRetirementRecord>> }) {
  return <>
    <dl className="key-values">
      <div><dt>Retired at</dt><dd>{formatTimestamp(record.retiredAt)}</dd></div>
      <div><dt>Retention policy</dt><dd><code>{record.policyVersion}</code></dd></div>
      <div><dt>Logical payload bytes retired</dt><dd>{record.logicalBytesRetired.toLocaleString()}</dd></div>
    </dl>
    <AuditRecordLink targetId={record.retirementId} label="Audit history for this retirement" />
  </>;
}
