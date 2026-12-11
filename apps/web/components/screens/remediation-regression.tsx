import Link from "next/link";
import type { Remediation } from "../../lib/finding-remediations";
import { scanComparisonPage } from "../../lib/scan-comparison";
import { ShortId } from "../ui";
import { RetainedFindingEvent } from "./retained-finding-event";

export function RemediationRegression({ findingId, item }: { findingId: string; item: Remediation }) {
  if (!item.regressedSinceVerification) return null;
  const event = item.regressionEvent;
  const scanId = event?.scanId ?? null;
  const comparison = scanComparisonPage(item.verifications.at(-1)?.scanId ?? null, scanId);
  return <>
    <p role="alert">This Finding came back in a later scan after this attempt was verified.</p>
    {event && scanId && <>
      <div className="inline-links">
        <Link href={`/scans/${scanId}`} prefetch={false}>First regression scan <ShortId value={scanId} /></Link>
        {comparison && <Link href={comparison} prefetch={false}>Compare verification and regression scans</Link>}
      </div>
      <RetainedFindingEvent findingId={findingId} eventId={event.eventId} scanId={scanId}
        label="First retained regression event" expectedKind="regressed" />
    </>}
  </>;
}
