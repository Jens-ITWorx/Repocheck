"use client";

import { useEffect, useState, type FormEvent } from "react";

import {
  findingExportApiPath,
  findingExportCsv,
  findingExportFilename,
  findingExportSummary,
  readFindingExport,
} from "../../lib/finding-export";
import {
  SAVED_VIEW_LIMIT,
  SAVED_VIEW_NAME_LIMIT,
  browserViewStorage,
  canonicalViewQuery,
  loadSavedViews,
  removeView,
  saveView,
  savedViewsKey,
  type SavedFindingView,
} from "../../lib/saved-views";
import { ApiError } from "../../lib/api";
import { readFindingSearch } from "../../lib/view-models";
import { useConnection } from "../connection-provider";

const SAVE_ERRORS = {
  invalid_name: `Use a name of 1–${SAVED_VIEW_NAME_LIMIT} characters.`,
  limit_reached: `You can keep at most ${SAVED_VIEW_LIMIT} views. Remove one first.`,
  storage_unavailable: "This browser does not allow saving views here.",
} as const;

/** Saved Explorer views and a bounded CSV export of the current filters. */
export function FindingViewsPanel({ rawSearch, onOpen }: { rawSearch: string; onOpen: (query: string) => void }) {
  const { connection, request } = useConnection();
  const organisationId = connection?.organisation.id ?? null;
  const key = connection ? savedViewsKey(connection.organisation.id, connection.actor.actor_id) : null;
  const [views, setViews] = useState<SavedFindingView[]>([]);
  const [viewMessage, setViewMessage] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportMessage, setExportMessage] = useState<string | null>(null);

  useEffect(() => {
    setViews(key ? loadSavedViews(browserViewStorage(), key) : []);
    setViewMessage(null);
  }, [key]);

  const search = readFindingSearch(rawSearch);
  const currentQuery = canonicalViewQuery(rawSearch);

  const save = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!key || search.transition === "") return;
    const form = event.currentTarget;
    const name = String(new FormData(form).get("viewName") ?? "");
    const result = saveView(browserViewStorage(), key, views, name, currentQuery);
    if (!result.ok) {
      setViewMessage(SAVE_ERRORS[result.reason]);
      return;
    }
    setViews(result.views);
    setViewMessage(`Saved “${result.views[0].name}”.`);
    form.reset();
  };

  const remove = (name: string) => {
    if (!key) return;
    const result = removeView(browserViewStorage(), key, views, name);
    if (result.ok) setViews(result.views);
    setViewMessage(result.ok ? `Removed “${name}”.` : SAVE_ERRORS[result.reason]);
  };

  const download = async () => {
    if (!organisationId || exporting) return;
    setExporting(true);
    setExportMessage(null);
    try {
      const path = findingExportApiPath(search, connection?.actor.actor_id);
      if (!path) throw new ApiError('Reconnect to export findings assigned to you.', 401, 'CONNECTION_REQUIRED');
      const value = await request<unknown>(path);
      const exported = readFindingExport(value, organisationId);
      if (!exported || exported.filters.transition !== search.transition) {
        setExportMessage("The export could not be verified. Nothing was downloaded.");
        return;
      }
      const url = URL.createObjectURL(new Blob([findingExportCsv(exported)], { type: "text/csv;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = findingExportFilename(exported);
      link.click();
      URL.revokeObjectURL(url);
      setExportMessage(`Downloaded ${findingExportSummary(exported)}`);
    } catch {
      setExportMessage("The export failed. Try again or narrow the filters.");
    } finally {
      setExporting(false);
    }
  };

  return (
    <section className="section" aria-labelledby="finding-views-title">
      <div className="section-heading"><h2 id="finding-views-title">Saved views and export</h2><span className="muted">Views stay in this browser for your account and organisation</span></div>
      {views.length > 0 ? (
        <ul className="stack" aria-label="Saved views">
          {views.map((view) => (
            <li key={view.name}>
              <button className="button button--quiet" type="button" aria-current={view.query === currentQuery ? "true" : undefined} onClick={() => onOpen(view.query)}>{view.name}</button>{" "}
              <button className="button button--quiet" type="button" aria-label={`Remove saved view ${view.name}`} onClick={() => remove(view.name)}>Remove</button>
            </li>
          ))}
        </ul>
      ) : <p className="muted">No saved views yet. Apply filters, then save them under a name.</p>}
      <form className="filter-bar" onSubmit={save}>
        <label className="field"><span>View name</span><input name="viewName" type="text" maxLength={SAVED_VIEW_NAME_LIMIT} autoComplete="off" placeholder="For example: critical secrets" disabled={!key} /></label>
        <div className="stack">
          <button className="button button--primary" type="submit" disabled={!key || search.transition === ""}>Save current filters</button>
          <button className="button button--quiet" type="button" onClick={download} disabled={!organisationId || exporting}>{exporting ? "Preparing export…" : "Export CSV"}</button>
        </div>
      </form>
      <p className="muted">The export uses the current filters (not the page), up to 1,000 findings, with the same redaction as this list. Spreadsheet formulas in values are neutralised.</p>
      {viewMessage && <p className="muted" role="status">{viewMessage}</p>}
      {exportMessage && <p className="muted" role="status">{exportMessage}</p>}
    </section>
  );
}
