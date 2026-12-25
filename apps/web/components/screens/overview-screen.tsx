"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { readPostureWindow } from "../../lib/posture";
import type { Page, FindingDTO } from "../../lib/types";
import { useApiQuery } from "../connection-provider";
import { DemoRuntimeCard } from "../demo-runtime-card";
import { DemoStoryGuide } from "../demo-story-guide";
import { FirstRunChecklist } from "../getting-started";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { AsyncState, RiskBadge, StateBadge } from "../ui";
import { ActionQueuePreview } from "./action-queue-screen";
import { OverviewCockpit } from "./overview-cockpit";
import { OverviewSignals } from "./overview-signals";
import "./overview.css";

function FindingQueue({ band }: { band: "immediate" | "severe" }) {
  const title = `${humanize(band)} active findings`;
  const filters = new URLSearchParams({ state: "active", riskBand: band });
  const { data, loading, error, reload } = useApiQuery<Page<FindingDTO>>(`/api/v1/findings?${filters}&limit=5`);
  return (
    <section className={`overview-queue overview-queue--${band}`} aria-labelledby={`queue-${band}`}>
      <div className="section-heading">
        <h3 id={`queue-${band}`}>{title}</h3>
        <Link href={`/findings?${filters}`} aria-label={`Open all ${band} active findings`}>Open findings <span aria-hidden="true">→</span></Link>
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

  return (
    <div className="workspace-page overview-page">
      <FirstRunChecklist />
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

      <OverviewSignals windowDays={windowDays} />
    </div>
  );
}
