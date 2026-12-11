"use client";

import Link from "next/link";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import {
  DISMISS_REASONS, FLAG_TEXT, canCurate, createBody, dismissBody, generateBody, isUuid, parseTags, promoteBody, readCandidates, readLesson,
  readRetrieval, searchBody, validKey, type Confidence, type LessonCandidate, type RetrievedLesson, type SemanticStatus,
} from "../../lib/lessons";
import { lessonCataloguePath, readLessonCatalogue, type LessonCatalogueSelection, type LessonCatalogueScope } from "../../lib/lesson-catalogue";
import { humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The lesson response could not be verified.", 502, "INVALID_LESSON_RESPONSE");
}

export function LessonsScreen() {
  const { connection, sessionVersion } = useConnection();
  return <LessonScopeWorkspace key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role])} />;
}

function LessonScopeWorkspace() {
  const [selection, setSelection] = useState<LessonCatalogueSelection>({ scope: 'all', projectId: null });
  const [scope, setScope] = useState<LessonCatalogueScope>('all'), [project, setProject] = useState('');
  const [error, setError] = useState<string | null>(null);
  return <div className="workspace-page">
    <PageHeader eyebrow="Learning" title="Security lessons" description="Reviewed, versioned recommendations for engineers and agents. A lesson is guidance, never policy." />
    <section className="section" aria-label="Lesson scope">
      <form className="filter-bar" onSubmit={event => { event.preventDefault(); if (scope === 'project' && (project.length !== 36 || !isUuid(project))) { setError('Enter an exact project UUID from the project catalogue.'); return; } setError(null); setSelection({ scope, projectId: scope === 'project' ? project : null }); }}>
        <label className="field"><span>Scope</span><select className="control-input" value={scope} onChange={event => setScope(event.target.value as LessonCatalogueScope)}><option value="all">All lessons — catalogue only</option><option value="organisation">Organisation-wide lessons</option><option value="project">Project and organisation lessons</option></select></label>
        {scope === 'project' && <label className="field field--wide"><span>Project UUID</span><input className="control-input" value={project} maxLength={36} autoComplete="off" onChange={event => setProject(event.target.value)} /></label>}
        <button type="submit" className="button button--quiet">Apply scope</button><Link href="/projects">Browse projects</Link>
      </form>
      {error && <p role="alert">{error}</p>}
      <p>Applied scope: {selection.scope === 'all' ? 'all organisation and project lessons; select a narrower scope to search or propose' : selection.scope === 'project' ? `project ${selection.projectId} plus organisation recommendations; new proposals belong to this project` : 'organisation-wide lessons and proposals'}. Changing scope clears drafts and search results.</p>
    </section>
    <LessonsWorkspace key={JSON.stringify(selection)} selection={selection} />
  </div>;
}

function LessonsWorkspace({ selection }: { selection: LessonCatalogueSelection }) {
  const { connection, send } = useConnection();
  const [cursors, setCursors] = useState<string[]>([]);
  const after = cursors.at(-1) ?? null;
  const list = useApiQuery<unknown>(lessonCataloguePath(selection, after));
  const page = connection && list.data !== null && !list.error ? readLessonCatalogue(list.data, connection.organisation.id, selection, after) : null;
  const lessons = page?.items ?? null;
  const reloadCatalogue = () => { setCursors([]); list.reload(); };
  const scoped = selection.scope !== 'all';
  const curate = canCurate(connection?.actor.role, connection?.actor.actor_type);

  const [query, setQuery] = useState("");
  const [question, setQuestion] = useState("");
  const [results, setResults] = useState<RetrievedLesson[] | null>(null);
  const [semantic, setSemantic] = useState<SemanticStatus>("not_requested");
  const [retrievalTruncated, setRetrievalTruncated] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const { pending: searching, run: retrieve } = useApiOperation();
  const search = () => {
    if (searching || !scoped) return;
    const tagList = query.trim() ? parseTags(query) : [];
    if (!tagList) { setSearchError("Tags are lower-case technology names, such as docker or python."); return; }
    if (tagList.length === 0 && !question.trim()) { setSearchError("Describe the problem or enter technology tags."); return; }
    setSearchError(null);
    setResults(null);
    void retrieve(signal => send<unknown>("/api/v1/lessons/search", searchBody(tagList, question, selection.projectId), signal), {
      onSuccess: response => {
        const answer = readRetrieval(response);
        if (!answer) throw invalid();
        setResults(answer.lessons); setSemantic(answer.semantic); setRetrievalTruncated(answer.truncated);
      },
      onError: error => setSearchError(error.message),
    });
  };

  const [form, setForm] = useState({ key: "", title: "", problem: "", instruction: "", tags: "", finding: "", confidence: "medium" as Confidence });
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const { pending, run } = useApiOperation();
  const create = () => {
    if (pending || !scoped) return;
    const appliesTo = parseTags(form.tags);
    const finding = form.finding.trim();
    if (!validKey(form.key.trim()) || !appliesTo || (finding && !isUuid(finding)) || !form.title.trim() || !form.problem.trim() || !form.instruction.trim()) {
      setMessage({ tone: "error", text: "Fill in a key like SEC-CONTAINER-004, title, problem, instruction and tags; evidence must be a Finding UUID." });
      return;
    }
    setMessage(null);
    void run(signal => send<unknown>("/api/v1/lessons", createBody(form.key.trim(), {
        title: form.title, problem: form.problem, instruction: form.instruction, appliesTo, findingId: finding || null, confidence: form.confidence,
      }, selection.projectId), signal), {
      onSuccess: response => {
        const lesson = response !== null && typeof response === 'object' && 'lessonId' in response && typeof response.lessonId === 'string' && response.lessonId.length === 36 && isUuid(response.lessonId) ? readLesson(response, response.lessonId) : null;
        if (!lesson || lesson.projectId !== selection.projectId || lesson.key !== form.key.trim() || lesson.scope !== (selection.projectId === null ? 'organisation' : 'project')) throw invalid();
        setMessage({ tone: "ok", text: "Proposed. Another analyst or administrator must review it before agents see it." });
        setForm({ key: "", title: "", problem: "", instruction: "", tags: "", finding: "", confidence: "medium" });
      },
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: reloadCatalogue,
    });
  };
  const candidateQuery = useApiQuery<unknown>(curate ? "/api/v1/lesson-candidates?status=open" : null);
  const candidates = candidateQuery.data === null ? null : readCandidates(candidateQuery.data);
  const [drafts, setDrafts] = useState<Record<string, { key: string; tags: string; reason: (typeof DISMISS_REASONS)[number] }>>({});
  const draft = (item: LessonCandidate) => drafts[item.candidateId] ?? { key: "", tags: item.suggestion.suggestedTags.join(", "), reason: "not_generalisable" as const };
  const setDraft = (item: LessonCandidate, changes: Partial<ReturnType<typeof draft>>) => setDrafts({ ...drafts, [item.candidateId]: { ...draft(item), ...changes } });
  const decide = (path: string, body: Record<string, unknown>, done: string) => {
    if (pending) return;
    setMessage(null);
    void run(signal => send<unknown>(path, body, signal), {
      onSuccess: () => setMessage({ tone: "ok", text: done }),
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: () => { candidateQuery.reload(); reloadCatalogue(); },
    });
  };
  const promote = (item: LessonCandidate) => {
    const current = draft(item);
    const appliesTo = parseTags(current.tags);
    if (!validKey(current.key.trim()) || !appliesTo) {
      setMessage({ tone: "error", text: "Give the lesson a key like SEC-DEPS-001 and at least one tag." });
      return;
    }
    void decide(`/api/v1/lesson-candidates/${item.candidateId}/promote`, promoteBody(current.key.trim(), appliesTo),
      "Promoted to a proposed lesson. Someone else must review it before it is served.");
  };
  const field = (name: keyof typeof form) => ({ value: form[name], onChange: (event: { target: { value: string } }) => setForm({ ...form, [name]: event.target.value }) });

  return <>
    <section className="section" aria-labelledby="lesson-search-title">
      <div className="section-heading"><h2 id="lesson-search-title">What would a task receive?</h2><span className="muted">Same retrieval agents use; each search is recorded</span></div>
      {!scoped && <p>Select organisation or project scope above to retrieve applicable recommendations.</p>}
      <form className="filter-bar" onSubmit={(event) => { event.preventDefault(); void search(); }}>
        <div className="field field--wide"><label htmlFor="lesson-question">Describe the problem</label>
          <input id="lesson-question" className="control-input" value={question} disabled={searching || !scoped} maxLength={500} onChange={(event) => setQuestion(event.target.value)} placeholder="e.g. our image runs as root" /></div>
        <div className="field"><label htmlFor="lesson-tags">Technology tags</label>
          <input id="lesson-tags" className="control-input" value={query} disabled={searching || !scoped} onChange={(event) => setQuery(event.target.value)} placeholder="docker, python" /></div>
        <button type="submit" className="button button--quiet" disabled={searching || !scoped}>{searching ? "Searching…" : "Search"}</button>
      </form>
      {searchError && <p role="alert">{searchError}</p>}
      {results && semantic === "unavailable" ? <p role="note">Search by meaning is unavailable right now; these results match tags only.</p> : null}
      {results && retrievalTruncated && <p role="status">The bounded retrieval is partial. Other matching lessons may exist; narrow the tags or question.</p>}
      {results && (results.length === 0 ? <p className="muted">No active lesson matches.</p> : <ol className="stack" aria-label="Retrieved lessons">
        {results.map((item) => <li key={item.key}>
          <strong>{item.key}</strong> v{item.version} · {item.title} <span className="muted">· {item.confidence} confidence · {item.evidenceCount} evidence · {item.matchedBy.includes("tags") ? `tags ${item.matchedTags.join(", ")}` : ""}{item.matchedBy.length === 2 ? " and " : ""}{item.matchedBy.includes("meaning") && item.similarity !== null ? `meaning (${Math.round(item.similarity * 100)}% similar)` : ""}</span>
          <p>{item.instruction}</p>
          {item.conflictsWith.length > 0 && <p role="note">Conflicts with {item.conflictsWith.join(", ")}: review both before following either.</p>}
        </li>)}
      </ol>)}
    </section>

    <section className="section" aria-labelledby="lesson-list-title">
      <div className="section-heading"><h2 id="lesson-list-title">Lessons</h2><button type="button" className="button button--quiet" onClick={reloadCatalogue}>Refresh from first page</button></div>
      <AsyncState loading={list.loading} error={list.error ?? (!list.loading && list.data !== null && !lessons ? invalid() : null)} onRetry={list.reload}
        empty={lessons?.length === 0} emptyMessage="No lessons yet." />
      {lessons && lessons.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Lessons">
        <table className="data-table">
          <caption>Curated lessons and their review state</caption>
          <thead><tr><th scope="col">Lesson</th><th scope="col">Applies to</th><th scope="col">State</th></tr></thead>
          <tbody>{lessons.map((item) => <tr key={item.lessonId}>
            <th scope="row"><Link href={`/lessons/${item.lessonId}`}>{item.key}</Link><p className="muted">{item.title}{item.projectId ? <> · project <Link href={`/projects/${item.projectId}`}>{item.projectId}</Link></> : ' · organisation-wide'}</p></th>
            <td>{item.appliesTo.join(", ")}</td>
            <td>{item.activeVersion ? <><StateBadge state="active" /> v{item.activeVersion}</> : <StateBadge state={item.latestStatus} />}
              {item.pendingReview && <p className="muted">v{item.latestVersion} waits for review</p>}</td>
          </tr>)}</tbody>
        </table>
      </div>}
      <nav className="pagination" aria-label="Lesson catalogue pages"><button type="button" className="button button--quiet" disabled={list.loading || !cursors.length} onClick={() => setCursors(previous => previous.slice(0, -1))}>Previous lesson page</button><span>Page {cursors.length + 1} · at most 25 lessons per page</span><button type="button" className="button button--quiet" disabled={list.loading || !page?.nextCursor} onClick={() => { if (page?.nextCursor) setCursors(previous => [...previous, page.nextCursor!]); }}>Next lesson page</button></nav>
    </section>

    {curate && <section className="section" aria-labelledby="lesson-candidates-title">
      <div className="section-heading"><h2 id="lesson-candidates-title">Candidates from proven fixes</h2>
        <button type="button" className="button button--quiet" disabled={pending} onClick={() => void decide("/api/v1/lesson-candidates/generate", generateBody(), "Candidates refreshed from verified fixes.")}>Refresh</button></div>
      <p className="muted">Organisation-wide candidates, independent of the catalogue filter. Suggested where fixes for the same rule were verified by a rescan. Promoting creates an organisation-wide proposal that still needs a second reviewer.</p>
      <AsyncState loading={candidateQuery.loading} error={candidateQuery.error ?? (!candidateQuery.loading && candidateQuery.data !== null && !candidates ? invalid() : null)} onRetry={candidateQuery.reload}
        empty={candidates?.length === 0} emptyMessage="No open candidates. Verified fixes for recurring rules will appear here." />
      {candidates && candidates.length > 0 && <ul className="stack">
        {candidates.map((item) => <li key={item.candidateId}>
          <h3>{item.suggestion.title} <span className="muted">· {item.confidence} confidence</span></h3>
          <p>{item.suggestion.problem}</p>
          <p className="muted">{item.signals.verifiedFixes + item.signals.agentVerifiedFixes} verified fixes · {item.signals.repositories} {item.signals.repositories === 1 ? "repository" : "repositories"} · {item.evidenceCount} evidence references{item.signals.falsePositiveExceptions ? ` · ${item.signals.falsePositiveExceptions} false-positive exceptions` : ""}</p>
          {item.flags.map((flag) => <p key={flag} role="note">{FLAG_TEXT[flag] ?? humanize(flag)}: treat with care.</p>)}
          <form className="filter-bar" onSubmit={(event) => { event.preventDefault(); promote(item); }}>
            <div className="field"><label htmlFor={`cand-key-${item.candidateId}`}>Lesson key</label>
              <input id={`cand-key-${item.candidateId}`} className="control-input" placeholder="SEC-DEPS-001" value={draft(item).key} onChange={(event) => setDraft(item, { key: event.target.value })} /></div>
            <div className="field"><label htmlFor={`cand-tags-${item.candidateId}`}>Applies to</label>
              <input id={`cand-tags-${item.candidateId}`} className="control-input" value={draft(item).tags} onChange={(event) => setDraft(item, { tags: event.target.value })} /></div>
            <button type="submit" className="button button--primary" disabled={pending}>Promote to proposal</button>
          </form>
          <form className="filter-bar" onSubmit={(event) => { event.preventDefault(); void decide(`/api/v1/lesson-candidates/${item.candidateId}/dismiss`, dismissBody(draft(item).reason), "Dismissed; this pattern will not be suggested again."); }}>
            <div className="field"><label htmlFor={`cand-reason-${item.candidateId}`}>Dismiss as</label>
              <select id={`cand-reason-${item.candidateId}`} className="control-input" value={draft(item).reason} onChange={(event) => setDraft(item, { reason: event.target.value as (typeof DISMISS_REASONS)[number] })}>
                {DISMISS_REASONS.map((reason) => <option key={reason} value={reason}>{humanize(reason)}</option>)}
              </select></div>
            <button type="submit" className="button button--quiet" disabled={pending}>Dismiss</button>
          </form>
        </li>)}
      </ul>}
    </section>}

    {curate && scoped && <section className="section" aria-labelledby="lesson-create-title">
      <div className="section-heading"><h2 id="lesson-create-title">Propose a lesson</h2><span className="muted">Needs evidence and a second reviewer to become active</span></div>
      <form className="stack" onSubmit={(event) => { event.preventDefault(); void create(); }}>
        <div className="field"><label htmlFor="lesson-key">Key</label><input id="lesson-key" className="control-input" placeholder="SEC-CONTAINER-004" {...field("key")} /></div>
        <div className="field"><label htmlFor="lesson-title">Title</label><input id="lesson-title" className="control-input" maxLength={120} {...field("title")} /></div>
        <div className="field"><label htmlFor="lesson-problem">Problem</label><textarea id="lesson-problem" className="control-input" maxLength={2000} rows={3} {...field("problem")} /></div>
        <div className="field"><label htmlFor="lesson-instruction">Instruction</label><textarea id="lesson-instruction" className="control-input" maxLength={1000} rows={3} {...field("instruction")} /></div>
        <div className="field"><label htmlFor="lesson-applies">Applies to (tags)</label><input id="lesson-applies" className="control-input" placeholder="docker, python" {...field("tags")} /></div>
        <div className="field"><label htmlFor="lesson-evidence">Evidence: Finding ID</label><input id="lesson-evidence" className="control-input" autoComplete="off" {...field("finding")} /></div>
        <div className="field"><label htmlFor="lesson-confidence">Confidence</label>
          <select id="lesson-confidence" className="control-input" value={form.confidence} onChange={(event) => setForm({ ...form, confidence: event.target.value as Confidence })}>
            <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
          </select></div>
        <button type="submit" className="button button--primary" disabled={pending}>Propose lesson</button>
      </form>
    </section>}
    {message && <p role={message.tone === "error" ? "alert" : "status"}>{message.text}</p>}
  </>;
}
