"use client";

import { useState } from "react";

import { findingScopePath, readFindingScopePage, type FindingScopeOption, type FindingScopeResource } from "../lib/finding-scope";
import { useApiQuery } from "./connection-provider";
import { Pagination } from "./ui";

/** Placeholder option for a selection restored from the URL before its name is loaded. */
export function scopeOption(resource: FindingScopeResource, id: string | undefined | null): FindingScopeOption | null {
  return id ? { id, label: `${resource === "projects" ? "Project" : "Repository"} ${id.slice(0, 8)}` } : null;
}

/**
 * Name-based project or repository picker fed by the paged list endpoints.
 * Findings, Scans and the Action queue share it, so users pick by name and
 * never have to paste an identifier. The select submits the identifier under
 * `projectId` or `repositoryId`.
 */
export function ScopeFilter({ resource, organisationId, projectId = "", selection, onSelect, label }: {
  resource: FindingScopeResource;
  organisationId?: string;
  projectId?: string;
  selection: FindingScopeOption | null;
  onSelect: (option: FindingScopeOption | null) => void;
  label?: string;
}) {
  const [cursor, setCursor] = useState<string | null>(null);
  const query = useApiQuery<unknown>(organisationId ? findingScopePath(resource, cursor, projectId) : null);
  const page = organisationId ? readFindingScopePage(query.data, resource, organisationId, cursor, projectId) : null;
  const name = label ?? (resource === "projects" ? "Project" : "Repository");
  const selected = page?.items.some(item => item.id === selection?.id) ? null : selection;
  const failed = query.error || (!query.loading && query.data !== null && !page);
  return <div className="field">
    <label className="field"><span>{name}</span>
      <select name={resource === "projects" ? "projectId" : "repositoryId"} value={selection?.id ?? ""}
        onChange={event => { onSelect(page?.items.find(item => item.id === event.currentTarget.value) ?? null); }}>
        <option value="">All {resource}</option>
        {page?.items.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
        {selected && <option value={selected.id}>{selected.label}</option>}
      </select>
    </label>
    {(page?.nextCursor || cursor !== null) && <div role="group" aria-label={`${name} filter pages`}>
      <Pagination nextCursor={page?.nextCursor ?? null} loading={query.loading}
        onNext={() => { if (page?.nextCursor) setCursor(page.nextCursor); }}
        onReset={cursor !== null ? () => setCursor(null) : undefined} />
    </div>}
    {failed && <button className="button button--quiet" type="button" onClick={query.reload}>Retry {resource}</button>}
  </div>;
}
