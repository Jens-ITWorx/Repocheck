"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { ApiError } from "../../lib/api";
import { artifactReleasePage } from "../../lib/artifact-digest";
import { PASSPORT_PAGE_SIZE, passportCataloguePage, passportDetailPage, passportListPath, readPassportCataloguePage } from "../../lib/passports";
import { normaliseDigest, readReleaseSearch } from "../../lib/releases";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";

export function PassportsScreen() {
  const raw = useSearchParams().toString();
  const { sessionVersion } = useConnection();
  return <PassportList key={`${sessionVersion}\u0000${raw}`} raw={raw} />;
}

function PassportList({ raw }: { raw: string }) {
  const router = useRouter();
  const search = readReleaseSearch(raw);
  const [draft, setDraft] = useState(search.digest ?? "");
  const [formError, setFormError] = useState<string | null>(search.invalidDigest ? "Enter an immutable sha256 artifact digest." : null);
  const query = useApiQuery<unknown>(search.invalidDigest ? null : passportListPath(search.digest, search.offset));
  const data = search.invalidDigest || query.data === null ? null : readPassportCataloguePage(query.data, search.digest, search.offset);
  const nextOffset = data?.nextOffset ?? null;
  const releases = artifactReleasePage(search.digest) ?? "/releases";
  const navigate = (offset: number, digest = search.digest) => router.push(passportCataloguePage(digest, offset));
  return <div className="workspace-page">
    <PageHeader eyebrow="Release evidence" title="Security Passports" description="Immutable metadata manifests from retained release decisions. Missing evidence stays explicit; a passport is not a release approval or a compliance certificate." actions={<Link href={releases} className="button button--quiet">Open release decisions</Link>} />
    <section className="section" aria-labelledby="passport-filter-title">
      <div className="section-heading"><h2 id="passport-filter-title">Artifact filter</h2></div>
      <form className="filter-bar" onSubmit={event => {
        event.preventDefault();
        const value = draft.trim() ? normaliseDigest(draft) : null;
        if (draft.trim() && !value) { setFormError("Enter sha256: followed by 64 hex characters."); return; }
        setFormError(null); navigate(0, value);
      }}>
        <label className="field"><span>Passport artifact digest</span><input className="control-input" value={draft} onChange={event => setDraft(event.target.value)} placeholder="sha256:…" autoComplete="off" /></label>
        <button className="button button--primary" type="submit">Filter passports</button>
        {search.digest && <Link href="/passports" className="button button--quiet">All passports</Link>}
      </form>
      {formError && <p role="alert">{formError}</p>}
    </section>
    <section className="section" aria-labelledby="passport-history-title">
      <div className="section-heading"><h2 id="passport-history-title">Issued passports</h2><button type="button" className="button button--quiet" disabled={query.loading} onClick={query.reload}>Refresh passports</button></div>
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !data ? new ApiError("The passport list could not be verified.", 502, "INVALID_PASSPORT_RESPONSE") : null)} onRetry={query.reload} empty={data?.items.length === 0} emptyMessage="No passports on this page. Open a retained release decision to issue one." />
      {data && <>
        <ul className="stack">{data.items.map(item => <li key={item.passportId}>
          <Link href={passportDetailPage(item, search)}>Passport <ShortId value={item.passportId} /></Link> · <code className="code">{item.artifactDigest}</code>
          <div className="muted">Issued {formatTimestamp(item.createdAt)} · {item.version} · {item.gapCount} explicit gaps · recorded policy <StateBadge state={item.decision} /></div>
        </li>)}</ul>
        {data.atLimit && <p role="status">More Passports are recorded beyond the available pages.</p>}
      </>}
      {!search.invalidDigest && (search.offset > 0 || nextOffset !== null) && <div className="pagination" aria-label="Passport pages">
        {search.offset > 0 && <button type="button" className="button button--quiet" onClick={() => navigate(Math.max(0, search.offset - PASSPORT_PAGE_SIZE))}>Previous passports</button>}
        {nextOffset !== null && <button type="button" className="button button--quiet" disabled={query.loading} onClick={() => navigate(nextOffset)}>Next passports</button>}
      </div>}
    </section>
  </div>;
}
