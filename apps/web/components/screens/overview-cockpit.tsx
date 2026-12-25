"use client";

import Link from "next/link";
import { useCallback, useMemo, useState } from "react";

import { findFocusedNode, nexusFocus } from "@repocheck/nexus/selection";
import type { NexusEntityRef, NexusScene } from "@repocheck/nexus/types";
import { buildNexusScene, nexusPagePath, nexusProjectPagePath, singleProjectPage } from "../../lib/nexus-data";
import { freshnessDescription, riskMixText, sortPostureProjects } from "../../lib/posture";
import { actionQueuePage } from "../../lib/sla";
import type {
  FindingDTO, Page, PostureProjectDTO, PostureWindowDays, ProjectDTO, RepositoryDTO, RiskBand, SecurityPostureDTO,
} from "../../lib/types";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useNexusLayout } from "../nexus/use-layout";
import { NexusViewport } from "../nexus/viewport";
import { AsyncState } from "../ui";
import { useViewPreferences } from "../nexus/use-view-preferences";
import { QueueCount, TrendTable, WindowLinks, usePosture } from "./posture-panel";

/* Bands in visual order of urgency; colours come only from semantic tokens. */
const BANDS: readonly { band: RiskBand; label: string }[] = [
  { band: "immediate", label: "Immediate" },
  { band: "severe", label: "Severe" },
  { band: "high", label: "High" },
  { band: "moderate", label: "Moderate" },
  { band: "low", label: "Low" },
  { band: "not_evaluated", label: "Not evaluated" },
];

const BAND_COLOUR: Record<RiskBand, string> = {
  immediate: "var(--vw-risk-immediate)",
  severe: "var(--vw-risk-severe)",
  high: "var(--vw-risk-high)",
  moderate: "var(--vw-risk-moderate)",
  low: "var(--vw-risk-low)",
  not_evaluated: "var(--vw-text-muted)",
};

/* ------------------------------------------------------------ risk ring */

function RiskRing({ data }: { data: SecurityPostureDTO }) {
  const bands = data.totals.byRiskBand;
  const total = data.totals.activeFindings;
  const radius = 74;
  const circumference = 2 * Math.PI * radius;
  const segments = useMemo(() => {
    if (!bands || !total) return [];
    const gap = BANDS.filter(({ band }) => bands[band] > 0).length > 1 ? 4 : 0;
    let offset = 0;
    return BANDS.filter(({ band }) => bands[band] > 0).map(({ band, label }) => {
      const length = (bands[band] / total) * circumference;
      const segment = { band, label, count: bands[band], dash: Math.max(0.5, length - gap), offset };
      offset += length;
      return segment;
    });
  }, [bands, circumference, total]);
  const digits = total?.toLocaleString().length ?? 1;
  return <figure className="risk-ring" aria-labelledby="risk-ring-caption">
    <svg viewBox="0 0 200 200" role="img" aria-hidden="true" focusable="false">
      <defs>
        <filter id="risk-ring-glow" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="4" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>
      <circle cx="100" cy="100" r="92" className="risk-ring__orbit" />
      <circle cx="100" cy="100" r={radius} className="risk-ring__track" />
      {segments.map((segment) => <circle key={segment.band} cx="100" cy="100" r={radius}
        className={`risk-ring__segment risk-ring__segment--${segment.band}`}
        stroke={BAND_COLOUR[segment.band]} strokeDasharray={`${segment.dash} ${circumference}`}
        strokeDashoffset={-segment.offset} transform="rotate(-90 100 100)"
        filter={segment.band === "immediate" || segment.band === "severe" ? "url(#risk-ring-glow)" : undefined} />)}
      <circle cx="100" cy="100" r="56" className="risk-ring__core" />
    </svg>
    <div className="risk-ring__centre">
      <strong className="numeric" style={{ fontSize: `min(36px, ${72 / Math.max(4, digits)}cqi)` }}><QueueCount label="Active findings" value={total} href={actionQueuePage(null, "", "", data)} unknown="—" /></strong>
      <span>active</span>
    </div>
    <figcaption id="risk-ring-caption" className="visually-hidden">
      {total === null ? "Active finding counts are withheld because the portfolio is too large to aggregate."
        : `${total} active findings: ${BANDS.map(({ band, label }) => `${bands?.[band] ?? 0} ${label}`).join(", ")}.`}
    </figcaption>
  </figure>;
}

function BandLegend({ data }: { data: SecurityPostureDTO }) {
  const bands = data.totals.byRiskBand;
  if (!bands) return null;
  return <ul className="band-legend" aria-label="Active findings by risk band">
    {BANDS.map(({ band, label }) => <li key={band}>
      <span className="band-legend__swatch" style={{ background: BAND_COLOUR[band] }} aria-hidden="true" />
      <span>{label}</span><strong className="numeric">
        <QueueCount label={label} value={bands[band]} href={actionQueuePage(null, "", band, data)} />
      </strong>
    </li>)}
  </ul>;
}

/* --------------------------------------------------------- mini universe */

/**
 * Animated view. Without a project it shows the first page of the whole
 * organisation; with one it loads only that project's repositories and findings
 * and reuses the project record the page already holds.
 */
export function MiniUniverse({ focus = null, caption = "Enter Nexus", project = null, featured = false }: {
  focus?: NexusEntityRef | null; caption?: string; project?: ProjectDTO | null; featured?: boolean;
} = {}) {
  const { connection } = useConnection();
  const organisation = connection!.organisation;
  const projectId = project?.projectId ?? null;
  const projectPages = useApiQuery<Page<ProjectDTO>>(projectId ? null : nexusPagePath("projects", null));
  const repositories = useApiQuery<Page<RepositoryDTO>>(projectId ? nexusProjectPagePath("repositories", projectId) : nexusPagePath("repositories", null));
  const findings = useApiQuery<Page<FindingDTO>>(projectId ? nexusProjectPagePath("findings", projectId) : nexusPagePath("findings", null));
  const projects = useMemo(() => ({ data: project ? singleProjectPage(project) : projectPages.data }), [project, projectPages.data]);
  const [failed, setFailed] = useState(false);
  const [paused, setPaused] = useState(false);
  const onFailure = useCallback(() => setFailed(true), []);
  const noop = useCallback(() => undefined, []);
  const preferences = useViewPreferences();
  const scene = useMemo((): NexusScene | null => {
    if (!projects.data || !repositories.data || !findings.data) return null;
    try {
      return buildNexusScene(organisation, { projects: projects.data, repositories: repositories.data, findings: findings.data },
        null, null, new Date().toISOString());
    } catch {
      return null;
    }
  }, [findings.data, organisation, projects.data, repositories.data]);
  const { layout, failed: layoutFailed } = useNexusLayout(scene);
  let focusKey: string | null = null;
  try {
    focusKey = focus ? nexusFocus(focus) : null;
  } catch {
    focusKey = null; // An invalid route identifier never reaches Nexus.
  }
  const selectedId = scene && focusKey ? findFocusedNode(scene, focusKey)?.id ?? null : null;
  const href = focusKey ? `/nexus?focus=${encodeURIComponent(focusKey)}` : "/nexus";
  // The preview loads one page per domain; a focus outside it is resolved by Nexus itself, not claimed here.
  const shownCaption = focusKey && scene && !selectedId ? "Open in Nexus" : caption;
  const ready = scene && layout && !failed && !layoutFailed;
  const loading = projectPages.loading || repositories.loading || findings.loading || Boolean(scene && !layout && !layoutFailed);
  const visual = ready
    ? <NexusViewport scene={scene} layout={layout} selectedId={selectedId} onSelect={noop} onFailure={onFailure}
        {...preferences} interactive={false} ambient={!paused} />
    : <div className="nexus-stage__placeholder" aria-hidden="true"><span className="nexus-stage__core" /></div>;

  if (featured) return <section className="overview-universe" aria-labelledby="overview-title">
    <div className="overview-universe__visual" data-unavailable={!ready && !loading || undefined}>{visual}</div>
    <div className="overview-universe__header">
      <h1 id="overview-title">Security Universe</h1>
      <div className="overview-universe__actions">
        <Link href={href} className="button overview-universe__explore">Explore Nexus <span aria-hidden="true">→</span></Link>
        {ready && !preferences.reducedMotion && <button className="button overview-universe__motion" type="button"
          onClick={() => setPaused((current) => !current)}>{paused ? "Resume animation" : "Pause animation"}</button>}
      </div>
    </div>
    {!ready && <p className="overview-universe__status" role="status">{loading
      ? "Loading the security universe…"
      : "The spatial view is unavailable. Explore Nexus for the structured view."}</p>}
  </section>;

  return <Link href={href} className="mini-universe" aria-label={focusKey && focus ? `${shownCaption}: open this ${focus.type} in Nexus` : "Enter Nexus, the spatial view of this organisation"}>
    <div className="mini-universe__canvas" aria-hidden="true">{visual}</div>
    <div className="mini-universe__caption">
      <span className="eyebrow">Security Universe</span>
      <strong>{shownCaption} <span aria-hidden="true">→</span></strong>
    </div>
  </Link>;
}

/* ------------------------------------------------------------ trend chart */

const SERIES = [
  { key: "new", label: "New", colour: "var(--vw-flow-telemetry)" },
  { key: "resolved", label: "Resolved", colour: "var(--vw-state-verified)" },
  { key: "regressed", label: "Regressed", colour: "var(--vw-risk-severe)" },
] as const;

function smoothPath(points: readonly [number, number][]): string {
  if (points.length === 0) return "";
  let path = `M ${points[0]![0]} ${points[0]![1]}`;
  for (let index = 1; index < points.length; index += 1) {
    const [x0, y0] = points[index - 1]!;
    const [x1, y1] = points[index]!;
    const mid = (x0 + x1) / 2;
    path += ` C ${mid} ${y0}, ${mid} ${y1}, ${x1} ${y1}`;
  }
  return path;
}

function TrendChart({ data }: { data: SecurityPostureDTO }) {
  const width = 640;
  const height = 210;
  const peak = Math.max(1, ...data.trend.flatMap((point) => [point.new, point.resolved, point.regressed]));
  const top = Math.max(2, Math.ceil(peak * 1.15));
  const pad = { left: Math.max(44, String(top).length * 14 + 14), right: 12, top: 16, bottom: 32 };
  const x = (index: number) => pad.left + (index / Math.max(1, data.trend.length - 1)) * (width - pad.left - pad.right);
  const y = (value: number) => pad.top + (1 - value / top) * (height - pad.top - pad.bottom);
  const ticks = [0, Math.round(top / 2), top];
  const labels = [0, Math.floor((data.trend.length - 1) / 2), data.trend.length - 1];
  const [hover, setHover] = useState<number | null>(null);
  const point = hover === null ? null : data.trend[hover] ?? null;

  return <div className="trend-chart">
    <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Daily new, resolved and regressed findings over ${data.windowDays} days`}
      onMouseLeave={() => setHover(null)}
      onMouseMove={(event) => {
        const box = event.currentTarget.getBoundingClientRect();
        const relative = ((event.clientX - box.left) / box.width) * width;
        const index = Math.round(((relative - pad.left) / (width - pad.left - pad.right)) * (data.trend.length - 1));
        setHover(Math.min(data.trend.length - 1, Math.max(0, index)));
      }}>
      <defs>
        {SERIES.map((series) => <linearGradient key={series.key} id={`trend-fill-${series.key}`} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor={series.colour} stopOpacity="0.32" />
          <stop offset="100%" stopColor={series.colour} stopOpacity="0" />
        </linearGradient>)}
      </defs>
      {ticks.map((tick) => <g key={tick}>
        <line x1={pad.left} x2={width - pad.right} y1={y(tick)} y2={y(tick)} className="trend-chart__grid" />
        <text x={pad.left - 8} y={y(tick) + 4} className="trend-chart__axis" textAnchor="end">{tick.toLocaleString()}</text>
      </g>)}
      {labels.map((index) => data.trend[index] && <text key={index} x={x(index)} y={height - 6} className="trend-chart__axis"
        textAnchor={index === 0 ? "start" : index === data.trend.length - 1 ? "end" : "middle"}>{new Date(data.trend[index]!.date).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" })}</text>)}
      {SERIES.map((series) => {
        const points = data.trend.map((item, index): [number, number] => [x(index), y(item[series.key])]);
        const line = smoothPath(points);
        const area = `${line} L ${x(data.trend.length - 1)} ${y(0)} L ${x(0)} ${y(0)} Z`;
        return <g key={series.key}>
          <path d={area} fill={`url(#trend-fill-${series.key})`} />
          <path d={line} fill="none" stroke={series.colour} strokeWidth="2" className="trend-chart__line" />
        </g>;
      })}
      {hover !== null && <line x1={x(hover)} x2={x(hover)} y1={pad.top} y2={height - pad.bottom} className="trend-chart__cursor" />}
      {hover !== null && point && SERIES.map((series) => <circle key={series.key} cx={x(hover)} cy={y(point[series.key])} r="3.5"
        fill={series.colour} className="trend-chart__dot" />)}
    </svg>
    <div className="trend-chart__readout">
      <strong>{point ? `${point.date} UTC` : `${data.windowDays} days`}</strong>
      {SERIES.map((series) => <span key={series.key}>
        <i style={{ background: series.colour }} aria-hidden="true" />
        {series.label} {(point ?? data.totals.changes)[series.key].toLocaleString()}
      </span>)}
    </div>
  </div>;
}

/* ---------------------------------------------------------- project list */

function RiskMix({ row }: { row: PostureProjectDTO }) {
  if (!row.byRiskBand || !row.activeFindings) return <span className="muted">{row.activeFindings === 0 ? "None active" : "Unknown"}</span>;
  const total = row.activeFindings;
  const text = riskMixText(row.byRiskBand);
  // The bar is decorative; the text beside it carries the mix for every reader.
  return <span className="risk-mix-cell">
    <span className="risk-mix" aria-hidden="true">
      {BANDS.filter(({ band }) => row.byRiskBand![band] > 0).map(({ band, label }) =>
        <span key={band} title={`${row.byRiskBand![band]} ${label}`} style={{ flexGrow: row.byRiskBand![band] / total, background: BAND_COLOUR[band] }} />)}
    </span>
    <span className="risk-mix__text muted">{text}</span>
  </span>;
}

function ProjectRiskList({ data }: { data: SecurityPostureDTO }) {
  const rows = sortPostureProjects(data.projects);
  if (rows.length === 0) return <AsyncState loading={false} error={null} empty emptyMessage="No projects are available in this organisation." />;
  return <div className="table-wrap"><table className="data-table project-risk-table">
    <caption className="muted">Projects ordered by overdue, immediate, due and severe findings, then recent changes</caption>
    <thead><tr><th scope="col">Project</th><th scope="col">Risk mix</th><th scope="col">Active</th><th scope="col">Immediate</th>
      <th scope="col">Severe</th><th scope="col">Overdue</th><th scope="col">New / regressed</th><th scope="col">Last completed scan</th></tr></thead>
    <tbody>{rows.map((row) => <tr key={row.projectId}>
      <th scope="row"><Link href={`/projects/${row.projectId}?window=${data.windowDays}`}>{row.name}</Link><span className="muted"> · {row.slug}</span></th>
      <td><RiskMix row={row} /></td>
      <td className="numeric"><QueueCount label={`Active findings in ${row.name}`} value={row.activeFindings} href={actionQueuePage(row.projectId, "", "", data)} unknown="—" /></td>
      <td className="numeric"><QueueCount label={`Immediate risk in ${row.name}`} value={row.byRiskBand?.immediate ?? null} href={actionQueuePage(row.projectId, "", "immediate", data)} unknown="—" /></td>
      <td className="numeric"><QueueCount label={`Severe risk in ${row.name}`} value={row.byRiskBand?.severe ?? null} href={actionQueuePage(row.projectId, "", "severe", data)} unknown="—" /></td>
      <td className="numeric"><QueueCount label={`Overdue findings in ${row.name}`} value={row.slaStatus?.overdue ?? null} href={actionQueuePage(row.projectId, "overdue", "", data)} unknown="—" /></td>
      <td className="numeric">{row.changes.new} / {row.changes.regressed}</td>
      <td>{row.latestCompletedScanAt ? formatTimestamp(row.latestCompletedScanAt) : <span className="muted">None</span>}
        <span className={`freshness-chip freshness-chip--${row.freshness}`} title={freshnessDescription(row, data.staleAfterDays)}>
          {row.freshness === "current" ? "Fresh" : row.freshness === "stale" ? "Stale" : "Never"}</span></td>
    </tr>)}</tbody>
  </table></div>;
}

/* ---------------------------------------------------------------- cockpit */

export function OverviewCockpit({ windowDays }: { windowDays: PostureWindowDays }) {
  const { query, data, error } = usePosture(windowDays);
  const stale = data ? data.projects.filter((row) => row.freshness !== "current").length : 0;

  return <>
    <MiniUniverse featured />
    <section className="overview-attention" aria-labelledby="overview-attention-title">
      <header>
        <h2 id="overview-attention-title">Needs attention</h2>
        <Link href={actionQueuePage(null, "", "", { projectId: null, windowDays })}>Open action queue <span aria-hidden="true">→</span></Link>
      </header>
      {!data && <p className="muted">{query.loading ? "Checking current findings…" : "Current counts unavailable."}</p>}
      {data && <dl className="overview-attention__counts">
        <div><dt>Immediate</dt><dd><QueueCount label="Immediate findings" value={data.totals.byRiskBand?.immediate ?? null} href={actionQueuePage(null, "", "immediate", data)} /></dd></div>
        <div><dt>Severe</dt><dd><QueueCount label="Severe findings" value={data.totals.byRiskBand?.severe ?? null} href={actionQueuePage(null, "", "severe", data)} /></dd></div>
        <div><dt>Overdue</dt><dd><QueueCount label="Overdue findings" value={data.totals.slaStatus?.overdue ?? null} href={actionQueuePage(null, "overdue", "", data)} /></dd></div>
      </dl>}
    </section>
    <section className="overview-portfolio" aria-labelledby="portfolio-risk-title">
      <header className="overview-heading">
        <h2 id="portfolio-risk-title">Portfolio risk</h2>
        <WindowLinks current={windowDays} hrefFor={(days) => `/?window=${days}`} />
      </header>
      <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
      {data && <>
        <div className="panel cockpit-panel">
          <h3>Active findings</h3>
          {data.status === "complete" ? <div className="overview-breakdown">
            <RiskRing data={data} />
            <BandLegend data={data} />
          </div> : <p className="overview-withheld" role="status">
            Risk and SLA counts are withheld because this portfolio exceeds the aggregation limit. Browse individual <Link href="/findings?state=active">active findings</Link> or review the <Link href="/actions">action queue</Link>.
          </p>}
          <dl className="hero-stats">
            <div><dt>Projects</dt><dd className="numeric"><Link aria-label={`${data.totals.projects} projects`} href="/projects">{data.totals.projects.toLocaleString()}</Link></dd></div>
            <div><dt>Overdue</dt><dd className="numeric"><QueueCount label="Overdue" value={data.totals.slaStatus?.overdue ?? null} href={actionQueuePage(null, "overdue", "", data)} unknown="—" /></dd></div>
            <div><dt>No project</dt><dd className="numeric">{data.totals.unassignedActiveFindings?.toLocaleString() ?? "—"}</dd></div>
          </dl>
        </div>
        <div className="panel cockpit-panel">
          <h3>Finding changes</h3>
          <p className="muted">Distinct findings since {formatTimestamp(data.windowStart)} · daily counts in UTC</p>
          <TrendChart data={data} />
          <TrendTable data={data} />
        </div>
      </>}
    </section>

    {data && <>
      <section className="section" aria-labelledby="project-risk-title">
        <div className="section-heading"><h2 id="project-risk-title">Project risk</h2><Link href="/projects">All projects</Link></div>
        <p className="muted">Assessed {formatTimestamp(data.assessedAt)}. Each active finding counts once. Queue links open a new assessment.
          {stale > 0 && ` ${stale} ${data.projectsTruncated ? "of the displayed projects" : "projects"} have no recent completed scan. Their counts may be out of date.`}</p>
        <ProjectRiskList data={data} />
        {data.projectsTruncated && <p className="muted">
          Showing {data.projects.length} of {data.totals.projects} projects. Totals include every project. Continue in <Link href="/projects">Projects</Link>.
        </p>}
      </section>
    </>}
  </>;
}
