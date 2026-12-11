"use client";

import type { FindingDetailDTO, FindingEventDTO } from "../../lib/types";
import {
  RISK_BAND_FLOORS,
  RISK_SCORE_CAP,
  type RiskComposition,
} from "../../lib/risk-composition";
import { formatTimestamp, humanize } from "../../lib/view-models";

const BAND_LABEL: Record<string, string> = {
  low: "Low",
  moderate: "Moderate",
  high: "High",
  severe: "Severe",
  immediate: "Immediate",
};

const FACTOR_COLOR: Record<string, string> = {
  severity: "var(--vw-risk-high)",
  known_exploited: "var(--vw-risk-immediate)",
  exploit_probability: "var(--vw-risk-severe)",
  runtime_exposure: "var(--vw-flow-telemetry)",
  asset_criticality: "var(--vw-flow-intelligence)",
  fix_available: "var(--vw-risk-moderate)",
};

const GAUGE_START = -120;
const GAUGE_SWEEP = 240;

function polar(cx: number, cy: number, r: number, degrees: number) {
  const radians = ((degrees - 90) * Math.PI) / 180;
  return { x: cx + r * Math.cos(radians), y: cy + r * Math.sin(radians) };
}

function arcPath(r: number, from: number, to: number) {
  const a = polar(100, 100, r, GAUGE_START + (from / RISK_SCORE_CAP) * GAUGE_SWEEP);
  const b = polar(100, 100, r, GAUGE_START + (to / RISK_SCORE_CAP) * GAUGE_SWEEP);
  const large = ((to - from) / RISK_SCORE_CAP) * GAUGE_SWEEP > 180 ? 1 : 0;
  return `M ${a.x.toFixed(2)} ${a.y.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${b.x.toFixed(2)} ${b.y.toFixed(2)}`;
}

/** Stored score on a banded dial. The band shown is the API's, never derived here. */
export function ScoreGauge({ score, band }: { score: number | null; band: string | null }) {
  const evaluated = typeof score === "number" && Number.isFinite(score) && band !== null;
  const clamped = evaluated ? Math.max(0, Math.min(RISK_SCORE_CAP, score)) : 0;
  const bandKey = evaluated ? band.toLowerCase() : null;
  const needle = polar(100, 100, 62, GAUGE_START + (clamped / RISK_SCORE_CAP) * GAUGE_SWEEP);
  const label = evaluated ? `Current risk score ${score} of ${RISK_SCORE_CAP}, ${BAND_LABEL[bandKey ?? ""] ?? band} band` : "Current risk not evaluated";
  return (
    <figure className="score-gauge" data-band={bandKey ?? "none"} role="img" aria-label={label}>
      <svg viewBox="0 0 200 172" aria-hidden="true">
        {RISK_BAND_FLOORS.map((floor, index) => {
          const to = RISK_BAND_FLOORS[index + 1]?.from ?? RISK_SCORE_CAP;
          return (
            <path
              key={floor.band}
              className="score-gauge__zone"
              d={arcPath(80, floor.from + 0.6, to - 0.6)}
              style={{ stroke: `var(--vw-risk-${floor.band})` }}
              data-active={bandKey === floor.band ? "true" : undefined}
            />
          );
        })}
        {evaluated && clamped > 0 && (
          <path className="score-gauge__value" d={arcPath(66, 0, Math.max(clamped, 0.8))} style={{ stroke: `var(--vw-risk-${bandKey})` }} />
        )}
        {evaluated && (
          <circle className="score-gauge__needle" cx={needle.x} cy={needle.y} r="5" style={{ fill: `var(--vw-risk-${bandKey})` }} />
        )}
      </svg>
      <figcaption className="score-gauge__readout">
        <strong>{evaluated ? score : "—"}</strong>
        <span>{evaluated ? `Current risk · ${BAND_LABEL[bandKey ?? ""] ?? band}` : "Current risk not evaluated"}</span>
      </figcaption>
    </figure>
  );
}

/** One bar on the 0–100 scale: each segment is a retained contribution. */
export function ScoreComposition({ composition, score, band }: { composition: RiskComposition; score: number; band: string | null }) {
  // Highlight the API's stored band; the floors only lay out the scale.
  const scoredBand = band?.toLowerCase() ?? null;
  let offset = 0;
  return (
    <div className="score-composition">
      <div className="score-composition__scale" aria-hidden="true">
        {RISK_BAND_FLOORS.map((floor, index) => {
          const to = RISK_BAND_FLOORS[index + 1]?.from ?? RISK_SCORE_CAP;
          return (
            <span
              key={floor.band}
              className="score-composition__zone"
              data-active={scoredBand === floor.band ? "true" : undefined}
              style={{ left: `${floor.from}%`, width: `${to - floor.from}%`, color: `var(--vw-risk-${floor.band})` }}
            >
              {BAND_LABEL[floor.band]}
            </span>
          );
        })}
      </div>
      <div className="score-composition__bar" aria-hidden="true">
        {composition.factors.filter((factor) => factor.points > 0).map((factor) => {
          const width = Math.min(factor.points, RISK_SCORE_CAP - offset);
          const segment = (
            <span
              key={factor.key}
              className="score-composition__segment"
              style={{ left: `${offset}%`, width: `${Math.max(width, 0)}%`, background: FACTOR_COLOR[factor.key] ?? "var(--vw-text-muted)" }}
              title={`${factor.label}: +${factor.points}`}
            />
          );
          offset += width;
          return segment;
        })}
        <span className="score-composition__marker" style={{ left: `${Math.min(score, RISK_SCORE_CAP)}%` }} />
      </div>
      <ol className="factor-list">
        {composition.factors.map((factor) => (
          <li key={factor.key} className="factor" data-unknown={factor.unknown ? "true" : undefined}>
            <span className="factor__swatch" style={{ background: FACTOR_COLOR[factor.key] ?? "var(--vw-text-muted)" }} aria-hidden="true" />
            <span className="factor__label">
              {factor.label}
              <span className="factor__input">
                {factor.unknown ? "Unknown — contributes nothing until a trusted source supplies it" : factor.input}
                {factor.synthetic && <em className="factor__synthetic"> · synthetic</em>}
              </span>
            </span>
            <strong className="factor__points">{factor.unknown ? "?" : `+${factor.points}`}</strong>
          </li>
        ))}
      </ol>
      <p className="muted score-composition__note">
        {composition.capped
          ? `Contributions add up to ${composition.rawTotal}; the stored score is capped at ${RISK_SCORE_CAP}.`
          : composition.rawTotal === score
            ? `Contributions add up to the stored score of ${score}.`
            : `Retained contributions add up to ${composition.rawTotal}; the stored score is ${score}.`}
        {composition.unknownCount > 0 && ` ${composition.unknownCount} factor${composition.unknownCount === 1 ? " is" : "s are"} unknown, so the real risk may be higher.`}
      </p>
    </div>
  );
}

/** Installed version on the left, the scanner-reported fixed versions on the right. */
export function FixPath({ finding }: { finding: FindingDetailDTO }) {
  const fixed = finding.fixedVersions;
  return (
    <div className="fix-path" aria-label="Fix path">
      <div className="fix-path__node">
        <span className="fix-path__label">Component</span>
        <code>{finding.componentIdentity ?? "No component identity"}</code>
      </div>
      <div className="fix-path__node fix-path__node--now">
        <span className="fix-path__label">Installed</span>
        <code>{finding.installedVersion ?? "Not supplied"}</code>
      </div>
      <span className="fix-path__arrow" data-available={fixed.length > 0 ? "true" : "false"} aria-hidden="true" />
      <div className="fix-path__node" data-fix={fixed.length > 0 ? "available" : "none"}>
        <span className="fix-path__label">Fixed in</span>
        <code>{fixed.length ? fixed.join(", ") : "No fix reported"}</code>
      </div>
    </div>
  );
}

const EVENT_TONE: Record<string, string> = {
  new: "telemetry",
  changed: "intelligence",
  resolved: "verified",
  regressed: "severe",
  unchanged: "muted",
  historical: "muted",
};

export function eventTone(kind: FindingEventDTO["kind"] | string): string {
  return EVENT_TONE[kind] ?? "muted";
}

/** First seen → last seen → latest transition, as a compact horizontal track. */
export function LifecycleTrack({ finding }: { finding: FindingDetailDTO }) {
  const transition = finding.latestTransition;
  const steps = [
    { key: "first", label: "First seen", value: formatTimestamp(finding.firstSeenAt), tone: "telemetry" },
    { key: "last", label: "Last seen", value: formatTimestamp(finding.lastSeenAt), tone: "intelligence" },
    transition
      ? { key: "transition", label: humanize(transition.kind), value: formatTimestamp(transition.createdAt), tone: eventTone(transition.kind) }
      : { key: "transition", label: "Latest transition", value: "None recorded", tone: "muted" },
  ];
  if (finding.resolvedAt) steps.push({ key: "resolved", label: "Resolved", value: formatTimestamp(finding.resolvedAt), tone: "verified" });
  return (
    <ol className="lifecycle-track">
      {steps.map((step) => (
        <li key={step.key} data-tone={step.tone}>
          <span className="lifecycle-track__dot" aria-hidden="true" />
          <span className="lifecycle-track__label">{step.label}</span>
          <span className="lifecycle-track__value">{step.value}</span>
        </li>
      ))}
    </ol>
  );
}
