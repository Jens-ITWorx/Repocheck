"use client";

import { useState } from 'react';
import type { LessonDetail, Confidence } from '../../lib/lessons';
import { LESSON_EVIDENCE_KINDS, latestLessonVersion, lessonVersionBody, lessonVersionDraft } from '../../lib/lesson-version-draft';

export function LessonVersionEditor({ lesson, pending, onPropose }: { lesson: LessonDetail; pending: boolean; onPropose: (body: Record<string, unknown>, expectedVersion: number) => void }) {
  const latest = latestLessonVersion(lesson);
  if (!latest) return null;
  return <VersionDraftEditor key={`${lesson.lessonId}:${latest.version}`} lesson={lesson} latestVersion={latest.version} pending={pending} onPropose={onPropose} />;
}

function VersionDraftEditor({ lesson, latestVersion, pending, onPropose }: { lesson: LessonDetail; latestVersion: number; pending: boolean; onPropose: (body: Record<string, unknown>, expectedVersion: number) => void }) {
  const [baseVersion, setBaseVersion] = useState(latestVersion);
  const [draft, setDraft] = useState(() => lessonVersionDraft(lesson.versions.find(version => version.version === latestVersion)!));
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const reset = (version: number) => { const base = lesson.versions.find(item => item.version === version); if (base) { setBaseVersion(version); setDraft(lessonVersionDraft(base)); setError(null); } };
  const update = (field: 'title' | 'problem' | 'instruction' | 'tags' | 'contradicts', value: string) => setDraft(previous => ({ ...previous, [field]: value }));
  return <section className="section lesson-version-editor" aria-labelledby="lesson-revision-title">
    <div className="section-heading"><h2 id="lesson-revision-title">Propose a new version</h2><button type="button" className="button button--quiet" disabled={pending} aria-expanded={open} onClick={() => setOpen(value => !value)}>{open ? 'Hide proposal editor' : 'Open proposal editor'}</button></div>
    <p>The existing active recommendation stays in use until another curator approves the new version. Earlier versions and their use history remain intact.</p>
    <p>If the lesson changes or submission fails, this draft stays here. Reloading after a version change replaces the draft with the newly recorded version; review or copy your edits first.</p>
    {open && <form className="stack" onSubmit={event => { event.preventDefault(); const body = lessonVersionBody(latestVersion, draft); if (!body) { setError('Complete the bounded content fields, valid technology tags, evidence UUIDs and contradicted lesson keys. Remove unused empty rows.'); return; } setError(null); onPropose(body, latestVersion); }}>
      <fieldset className="stack" disabled={pending}><legend>New version content</legend>
        <label className="field"><span>Copy content from version</span><select className="control-input" value={baseVersion} onChange={event => reset(Number(event.target.value))}>{[...lesson.versions].reverse().map(version => <option key={version.version} value={version.version}>v{version.version} — {version.status}</option>)}</select></label>
        <p>Changing the copied version replaces this draft, including its evidence, exceptions and contradictions. The proposal must still follow the latest recorded version, v{latestVersion}.</p>
        <div className="detail-grid"><label className="field"><span>Title</span><input className="control-input" value={draft.title} maxLength={120} onChange={event => update('title', event.target.value)} /></label>
        <label className="field"><span>Confidence</span><select className="control-input" value={draft.confidence} onChange={event => setDraft(previous => ({ ...previous, confidence: event.target.value as Confidence }))}><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select></label></div>
        <label className="field"><span>Problem</span><textarea aria-label="Problem" className="control-input" value={draft.problem} maxLength={2000} rows={3} onChange={event => update('problem', event.target.value)} /></label>
        <label className="field"><span>Instruction</span><textarea aria-label="Instruction" className="control-input" value={draft.instruction} maxLength={1000} rows={3} onChange={event => update('instruction', event.target.value)} /></label>
        <label className="field"><span>Applies to (technology tags)</span><input className="control-input" value={draft.tags} onChange={event => update('tags', event.target.value)} /></label>
        <div className="detail-grid">
        <fieldset className="stack"><legend>Exceptions ({draft.exceptions.length}/5)</legend>
          {draft.exceptions.map((exception, index) => <div className="filter-bar" key={index}><label className="field field--wide"><span>Exception {index + 1}</span><textarea aria-label={`Exception ${index + 1}`} className="control-input" value={exception} maxLength={300} rows={2} onChange={event => setDraft(previous => ({ ...previous, exceptions: previous.exceptions.map((value, row) => row === index ? event.target.value : value) }))} /></label><button type="button" className="button button--quiet" onClick={() => setDraft(previous => ({ ...previous, exceptions: previous.exceptions.filter((_, row) => row !== index) }))}>Remove exception {index + 1}</button></div>)}
          <button type="button" className="button button--quiet" disabled={draft.exceptions.length >= 5} onClick={() => setDraft(previous => ({ ...previous, exceptions: [...previous.exceptions, ''] }))}>Add exception</button>
        </fieldset>
        <fieldset className="stack"><legend>Evidence references ({draft.evidence.length}/20)</legend>
          {draft.evidence.map((reference, index) => <div className="filter-bar" key={index}><label className="field"><span>Evidence {index + 1} kind</span><select className="control-input" value={reference.kind} onChange={event => setDraft(previous => ({ ...previous, evidence: previous.evidence.map((value, row) => row === index ? { ...value, kind: event.target.value } : value) }))}>{!LESSON_EVIDENCE_KINDS.includes(reference.kind as typeof LESSON_EVIDENCE_KINDS[number]) && <option value={reference.kind}>Unsupported: {reference.kind}</option>}{LESSON_EVIDENCE_KINDS.map(kind => <option key={kind} value={kind}>{kind.replaceAll('_', ' ')}</option>)}</select></label><label className="field field--wide"><span>Evidence {index + 1} UUID</span><input className="control-input" value={reference.id} maxLength={36} autoComplete="off" onChange={event => setDraft(previous => ({ ...previous, evidence: previous.evidence.map((value, row) => row === index ? { ...value, id: event.target.value } : value) }))} /></label><button type="button" className="button button--quiet" onClick={() => setDraft(previous => ({ ...previous, evidence: previous.evidence.filter((_, row) => row !== index) }))}>Remove evidence {index + 1}</button></div>)}
          <button type="button" className="button button--quiet" disabled={draft.evidence.length >= 20} onClick={() => setDraft(previous => ({ ...previous, evidence: [...previous.evidence, { kind: 'finding', id: '' }] }))}>Add evidence</button>
        </fieldset>
        </div><label className="field"><span>Contradicted lesson keys (comma separated, at most 10)</span><input className="control-input" value={draft.contradicts} onChange={event => update('contradicts', event.target.value)} /></label>
        {!draft.evidence.length && <p>A proposal without evidence can be saved, but cannot be approved.</p>}
        <button type="submit" className="button button--primary">{pending ? 'Proposing…' : 'Submit new version for independent review'}</button>
        <button type="button" className="button button--quiet" onClick={() => reset(baseVersion)}>Discard edits and copy selected version</button>
      </fieldset>
      {error && <p role="alert">{error}</p>}
    </form>}
  </section>;
}
