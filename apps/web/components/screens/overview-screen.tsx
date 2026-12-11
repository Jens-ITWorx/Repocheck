"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { readPostureWindow } from "../../lib/posture";
import type { Page, FindingDTO, ScanDTO } from "../../lib/types";
import { useApiQuery } from "../connection-provider";
import { DemoRuntimeCard } from "../demo-runtime-card";
import { DemoStoryGuide } from "../demo-story-guide";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { AsyncState, RiskBadge, ShortId, StateBadge } from "../ui";
import { ActionQueuePreview } from "./action-queue-screen";
import { OverviewCockpit } from "./overview-cockpit";
import "./overview.css";

function FindingQueue({ band }: { band: "immediate" | "severe" }) {
  const title = `${humanize(band)} active findings`;
  const filters = new URLSearchParams({ state: "active", riskBand: band });
  const { data, loading, error, reload } = useApiQuery<Page<FindingDTO>>(`/api/v1/findings?${filters}&limit=5`);
  return (
    <section className={`overview-queue overview-queue--${band}`} aria-labelledby={`queue-${band}`}>
      <div className="section-heading">
        <h3 id={`queue-${band}`}>{title}</h3>
        <Link href={`/findings?${filters}`} aria-label={`Open all ${band} active findings`}>Open Findings <span aria-hidden="true">→</span></Link>
      </div>
      <AsyncState loading={loading} error={error} empty={data?.items.length === 0} emptyMessage="No active findings in this queue." onRetry={reload} />
      {data && data.items.length > 0 && (
        <ul className="overview-queue__items" aria-label={`First ${data.items.length} ${band} active findings`}>
          {data.items.map((finding) => (
            <li key={finding.findingId}>
              <div className="overview-queue__identity">
                <Link href={`/findings/${finding.findingId}`}>{finding.title}</Link>
                <RiskBadge band={finding.currentRisk.band} score={finding.currentRisk.score} />
              </div>
              <p className="overview-queue__component"><code>{finding.ruleId}</code> · {finding.componentIdentity ?? "No component identity"}</p>
              <div className="overview-queue__details">
                <span>Scanner severity <StateBadge state={finding.scannerSeverity} /></span>
                <span>Last seen <time dateTime={finding.lastSeenAt}>{formatTimestamp(finding.lastSeenAt)}</time></span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function OverviewScreen() {
  const windowDays = readPostureWindow(useSearchParams().get("window"));
  const failedScans = useApiQuery<Page<ScanDTO>>("/api/v1/scans?state=failed&limit=8");

  return (
    <div className="workspace-page overview-page">
      <OverviewCockpit windowDays={windowDays} />
      <DemoStoryGuide />
      <DemoRuntimeCard />

      <section className="section" aria-labelledby="requires-action-title">
        <div className="section-heading"><h2 id="requires-action-title">Requires action</h2></div>
        <div className="overview-queues">
          <FindingQueue band="immediate" />
          <FindingQueue band="severe" />
        </div>
      </section>

      <ActionQueuePreview />

      <section className="section" aria-labelledby="failed-scans-title">
        <div className="section-heading"><h2 id="failed-scans-title">Recent failed scans</h2><Link href="/scans?state=failed">Scan history</Link></div>
        <AsyncState loading={failedScans.loading} error={failedScans.error} empty={failedScans.data?.items.length === 0} emptyMessage="No failed scans are present in this page." onRetry={failedScans.reload} />
        {failedScans.data && failedScans.data.items.length > 0 && (
          <div className="table-wrap"><table className="data-table">
            <caption className="muted">Most recent failed scan records</caption>
            <thead><tr><th scope="col">Scan</th><th scope="col">State / stage</th><th scope="col">Created</th><th scope="col">Evidence</th></tr></thead>
            <tbody>{failedScans.data.items.map((scan) => (
              <tr key={scan.scanId}>
                <th scope="row"><Link href={`/scans/${scan.scanId}`}><ShortId value={scan.scanId} /></Link></th>
                <td><StateBadge state={scan.state} />{scan.stage && <span className="muted"> · {humanize(scan.stage)}</span>}</td>
                <td>{formatTimestamp(scan.createdAt)}</td>
                <td><Link href={`/evidence/${scan.evidenceId}`}>Retained metadata</Link></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </section>
    </div>
  );
}
