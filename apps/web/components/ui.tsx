import { useId, type ReactNode } from "react";

import type { ApiError } from "../lib/api";

/** Decorative orbit shared with the Security Universe; carries no state. */
function PageEmblem() {
  const coreId = `page-emblem-${useId().replace(/:/g, "")}`;
  return (
    <svg className="page-header__emblem" viewBox="0 0 240 240" aria-hidden="true" focusable="false">
      <defs>
        <radialGradient id={coreId} cx="40%" cy="38%" r="65%">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0.95" />
          <stop offset="55%" stopColor="currentColor" stopOpacity="0.35" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
        </radialGradient>
      </defs>
      <g className="page-header__emblem-rings">
        <ellipse cx="120" cy="120" rx="112" ry="40" />
        <ellipse cx="120" cy="120" rx="80" ry="28" />
        <ellipse cx="120" cy="120" rx="48" ry="17" />
      </g>
      <circle cx="120" cy="120" r="26" fill={`url(#${coreId})`} />
      <g className="page-header__emblem-moon">
        <circle cx="200" cy="120" r="4" />
      </g>
    </svg>
  );
}

export function PageHeader({
  compact = false,
  eyebrow,
  title,
  description,
  actions,
}: {
  compact?: boolean;
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <header className={compact ? "page-header page-header--compact" : "page-header"}>
      {!compact && <PageEmblem />}
      <div className="page-header__copy">
        {eyebrow ? <p className="eyebrow">{eyebrow}</p> : null}
        <h1>{title}</h1>
        {description ? <p className="page-header__description">{description}</p> : null}
      </div>
      {actions ? <div className="page-header__actions">{actions}</div> : null}
    </header>
  );
}

const riskBandLabels: Record<string, string> = {
  immediate: "Immediate",
  severe: "Severe",
  critical: "Severe",
  high: "High",
  moderate: "Moderate",
  medium: "Moderate",
  low: "Low",
  "not-evaluated": "Not evaluated",
};

function riskBandKey(band: string | null | undefined) {
  const normalized = band?.trim().toLowerCase().replace(/[ _]+/g, "-");
  if (!normalized) return "unknown";
  if (normalized === "critical") return "severe";
  if (normalized === "medium") return "moderate";
  return riskBandLabels[normalized] ? normalized : "unknown";
}

function formatScore(score: number) {
  return Number.isInteger(score) ? String(score) : score.toFixed(1);
}

export function RiskBadge({
  band,
  score,
}: {
  band?: string | null;
  score?: number | null;
}) {
  const key = riskBandKey(band);
  const label = riskBandLabels[key] ?? "Unknown risk";
  const hasScore = typeof score === "number" && Number.isFinite(score);
  const text = hasScore ? `${label} · ${formatScore(score)}` : label;
  const accessibleText = hasScore
    ? `${label} risk, score ${formatScore(score)}`
    : label;

  return (
    <span
      className={`risk-badge risk-badge--${key}`}
      data-risk-band={key}
      aria-label={accessibleText}
    >
      <span className="risk-badge__marker" aria-hidden="true" />
      {text}
    </span>
  );
}

const knownStates: Record<string, { label: string; tone: string }> = {
  active: { label: "Active", tone: "warning" },
  open: { label: "Open", tone: "warning" },
  new: { label: "New", tone: "telemetry" },
  regressed: { label: "Regressed", tone: "severe" },
  resolved: { label: "Resolved", tone: "verified" },
  verified: { label: "Verified", tone: "verified" },
  accepted: { label: "Accepted", tone: "telemetry" },
  queued: { label: "Queued", tone: "telemetry" },
  processing: { label: "Processing", tone: "telemetry" },
  running: { label: "Running", tone: "telemetry" },
  completed: { label: "Completed", tone: "verified" },
  succeeded: { label: "Succeeded", tone: "verified" },
  failed: { label: "Failed", tone: "severe" },
  rejected: { label: "Rejected", tone: "severe" },
  stale: { label: "Stale", tone: "stale" },
  historical: { label: "Historical", tone: "offline" },
  cancelled: { label: "Cancelled", tone: "offline" },
  pass: { label: "Pass", tone: "verified" },
  warn: { label: "Warn", tone: "warning" },
  block: { label: "Block", tone: "severe" },
  off: { label: "Off", tone: "offline" },
  pending: { label: "Pending", tone: "telemetry" },
  success: { label: "Success", tone: "verified" },
  warning: { label: "Warning", tone: "warning" },
  failure: { label: "Failure", tone: "severe" },
  error: { label: "Error", tone: "severe" },
  fixed: { label: "Fixed", tone: "verified" },
  "not-fixed": { label: "Not fixed", tone: "severe" },
  inconclusive: { label: "Inconclusive", tone: "warning" },
  unverified: { label: "Unverified", tone: "warning" },
  canceled: { label: "Canceled", tone: "offline" },
  trusted: { label: "Trusted", tone: "verified" },
  untrusted: { label: "Not trusted", tone: "severe" },
  enabled: { label: "Enabled", tone: "verified" },
  disabled: { label: "Disabled", tone: "offline" },
  configured: { label: "Configured", tone: "verified" },
  "not-configured": { label: "Not configured", tone: "offline" },
  revoked: { label: "Revoked", tone: "offline" },
  expired: { label: "Expired", tone: "stale" },
};

function readableState(state: string) {
  const normalized = state.trim().toLowerCase().replace(/[ _]+/g, "-");
  const known = knownStates[normalized];
  if (known) return known;

  const label = normalized
    .split("-")
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
  return { label: label || "Unknown", tone: "neutral" };
}

export function StateBadge({ state }: { state: string }) {
  const readable = readableState(state);

  return (
    <span className="state-badge" data-state-tone={readable.tone}>
      <span className="state-badge__marker" aria-hidden="true" />
      {readable.label}
    </span>
  );
}

function errorDescription(status: number) {
  switch (status) {
    case 401:
      return {
        title: "Your session needs to be reconnected",
        description: "The API did not accept this session. Reconnect with a read-capable identity and try again.",
      };
    case 403:
      return {
        title: "This identity cannot read the requested resource",
        description: "Check the organisation and read permissions, then retry with an identity that has access.",
      };
    case 404:
      return {
        title: "This resource is no longer available",
        description: "It may have been removed or may not belong to the active organisation.",
      };
    case 409:
      return {
        title: "The resource changed while you were viewing it",
        description: "Reload the current page to read the latest state.",
      };
    default:
      if (status >= 500) {
        return {
          title: "The service could not complete this request",
          description: "Try again in a moment. Your current page will remain available while the request recovers.",
        };
      }
      return {
        title: "This request could not be completed",
        description: "Check your connection and try again.",
      };
  }
}

export function AsyncState({
  loading,
  error,
  empty = false,
  emptyMessage = "No records match the current view.",
  emptyTitle,
  emptyAction,
  onRetry,
}: {
  loading: boolean;
  error: ApiError | null;
  empty?: boolean;
  emptyMessage?: string;
  /** Optional heading for a first-use empty state that explains the page. */
  emptyTitle?: string;
  /** Optional next step (links) shown below the empty message. */
  emptyAction?: ReactNode;
  onRetry?: () => void;
}) {
  const errorTitleId = useId();

  if (loading) {
    return (
      <div className="async-state async-state--loading" role="status" aria-live="polite">
        <span className="async-state__pulse" aria-hidden="true" />
        <span>Loading current data…</span>
      </div>
    );
  }

  if (error) {
    const copy = errorDescription(error.status);
    return (
      <div className="async-state async-state--error" role="alert" aria-labelledby={errorTitleId}>
        <div className="async-state__copy">
          <p className="eyebrow">Request could not be completed</p>
          <h2 id={errorTitleId}>{copy.title}</h2>
          <p>{copy.description}</p>
          {error.requestId ? (
            <p className="async-state__request">
              Request reference <code className="code">{error.requestId}</code>
            </p>
          ) : null}
        </div>
        {onRetry ? (
          <button className="button button--quiet" type="button" onClick={onRetry}>
            Try again
          </button>
        ) : null}
      </div>
    );
  }

  if (empty) {
    return (
      <div className="empty-state" role="status">
        <span className="empty-state__anchor" aria-hidden="true" />
        {emptyTitle ? <h3 className="empty-state__title">{emptyTitle}</h3> : null}
        <p>{emptyMessage}</p>
        {emptyAction ? <div className="empty-state__actions">{emptyAction}</div> : null}
      </div>
    );
  }

  return null;
}

export function Pagination({
  nextCursor,
  onNext,
  onReset,
  onPrevious,
  loading = false,
}: {
  nextCursor: string | null;
  onNext: () => void;
  onReset?: () => void;
  /** Shown when the list can page backwards from the current page. */
  onPrevious?: () => void;
  loading?: boolean;
}) {
  if (!nextCursor && !onReset && !onPrevious) return null;

  return (
    <nav className="pagination" aria-label="Pagination">
      {onReset ? (
        <button className="button button--quiet" type="button" onClick={onReset} disabled={loading}>
          First page
        </button>
      ) : null}
      {onPrevious ? (
        <button className="button button--quiet" type="button" onClick={onPrevious} disabled={loading}>
          <span aria-hidden="true">← </span>
          Previous page
        </button>
      ) : null}
      {nextCursor ? (
        <button className="button button--quiet" type="button" onClick={onNext} disabled={loading}>
          {loading ? "Loading next page…" : "Next page"}
          <span aria-hidden="true"> →</span>
        </button>
      ) : null}
    </nav>
  );
}

function abbreviated(value: string) {
  if (value.length <= 18) return value;
  return `${value.slice(0, 8)}…${value.slice(-4)}`;
}

export function ShortId({ value }: { value: string }) {
  return (
    <code className="code short-id" aria-label={`Identifier ${value}`} title={value}>
      {abbreviated(value)}
    </code>
  );
}
