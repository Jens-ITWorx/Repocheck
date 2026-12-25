/**
 * The one display format for instants in the web UI: UTC, locale-independent
 * and always labelled, e.g. `2026-12-11 14:05 UTC`. Server, browser and every
 * screen render the same text, so local and UTC times are never mixed. Show
 * the raw ISO value in a `title`/`dateTime` when the exact instant matters.
 */
export function formatUtc(value: string): string {
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return 'Unknown time';
  const iso = new Date(parsed).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

/** {@link formatUtc} for optional values: a missing time renders as an em dash. */
export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return '—';
  return formatUtc(value);
}
