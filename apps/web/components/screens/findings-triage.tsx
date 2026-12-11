"use client";

import Link from "next/link";

import type { FindingDTO } from "../../lib/types";
import { applyFindingFilters } from "../../lib/view-models";

const BANDS = [
  { band: "immediate", label: "Immediate" },
  { band: "severe", label: "Severe" },
  { band: "high", label: "High" },
  { band: "moderate", label: "Moderate" },
  { band: "low", label: "Low" },
  { band: "not_evaluated", label: "Not evaluated" },
] as const;

type BandKey = (typeof BANDS)[number]["band"];

export function rowBand(finding: FindingDTO): BandKey {
  return finding.currentRisk.status === "evaluated" && finding.currentRisk.band ? finding.currentRisk.band : "not_evaluated";
}

/**
 * Risk mix of the rows on this page only. Each band links to the server-side
 * risk filter, so the counts never pretend to describe the whole inventory.
 */
export function RiskBandStrip({ rows, rawSearch, activeBand }: { rows: readonly FindingDTO[]; rawSearch: string; activeBand: string }) {
  const counts = new Map<BandKey, number>();
  for (const row of rows) counts.set(rowBand(row), (counts.get(rowBand(row)) ?? 0) + 1);
  return (
    <nav className="band-strip" aria-label="Filter by current risk">
      <ul className="band-strip__chips">
        {BANDS.map(({ band, label }) => {
          const count = counts.get(band) ?? 0;
          const active = activeBand === band;
          if (count === 0 && !active) return null;
          const href = `/findings?${applyFindingFilters(rawSearch, { riskBand: active ? "" : band })}`;
          return (
            <li key={band}>
              <Link href={href} className="band-chip" data-band={band} data-active={active ? "true" : undefined}
                aria-current={active ? "true" : undefined} aria-label={`${label}, ${count} on this page. ${active ? "Clear this risk filter" : "Filter by this risk"}`}>
                <span className="band-chip__dot" aria-hidden="true" />
                {label}
                <strong>{count}</strong>
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

/** Score on the 0–100 scale as a thin meter; the badge beside it stays the authority. */
export function ScoreMeter({ finding }: { finding: FindingDTO }) {
  const score = finding.currentRisk.score;
  if (finding.currentRisk.status !== "evaluated" || typeof score !== "number") return null;
  return (
    <span className="score-meter" data-band={rowBand(finding)} aria-hidden="true">
      <span style={{ width: `${Math.max(2, Math.min(100, score))}%` }} />
    </span>
  );
}

export function FindingTypeGlyph({ type }: { type: FindingDTO["type"] }) {
  const shape = type === "secret"
    ? <><circle cx="6" cy="8" r="3" /><path d="M9 8h5M12 8v2.5M14 8v2" /></>
    : type === "misconfiguration"
      ? <><circle cx="8" cy="8" r="2.4" /><path d="M8 1.8v2.2M8 12v2.2M1.8 8h2.2M12 8h2.2M3.6 3.6l1.6 1.6M10.8 10.8l1.6 1.6M3.6 12.4l1.6-1.6M10.8 5.2l1.6-1.6" /></>
      : type === "license"
        ? <><path d="M4 1.8h5.5L12.5 5v9.2H4z" /><path d="M9.5 1.8V5h3M6 8.5h4.5M6 11h4.5" /></>
        : <><path d="M8 2.2c2.6 0 4 2 4 4.6v3c0 2.4-1.8 4-4 4s-4-1.6-4-4v-3c0-2.6 1.4-4.6 4-4.6z" /><path d="M2 7h2M12 7h2M2 11h2M12 11h2M8 6v7" /></>;
  return (
    <svg className="type-glyph" data-type={type} viewBox="0 0 16 16" aria-hidden="true" focusable="false">
      {shape}
    </svg>
  );
}
