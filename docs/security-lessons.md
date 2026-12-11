# Curated security lessons (L01)

Status: implemented as phase 1 of the [Security Learning Engine](security-learning-engine.md):
manually curated lessons, project/organisation scope, deterministic tag
retrieval and retrieval audit, extended by search by meaning (L02), generated
candidates (L03) and outcome attribution and metrics (L04).
This document is the authority for the lesson lifecycle, the retrieval contract
and the outcome metrics.

## A lesson is not policy

Retrieval always answers `category: "recommended_lesson"` with the notice that
lessons are reviewed recommendations and that required policy only comes from
policy decisions ([Policy evaluation](policy-evaluation.md)). Promoting a lesson
to policy is a separate, future workflow; nothing here changes a policy.

## Model and lifecycle

A lesson has a stable `key` (`SEC-CONTAINER-004` style), a scope (the whole
organisation or one project) and immutable **versions**. A version's content
— title, problem, instruction, `appliesTo` tags, exceptions, evidence
references, contradicted lesson keys, confidence (`low`/`medium`/`high`) — is
bound by a SHA-256 content digest; reads and retrieval verify it and fail
closed (`LESSON_INTEGRITY_ERROR`) on tampering.

```text
proposed --approve--> active --newer version approved--> superseded
    |                    \
    +--reject--> rejected  +--deprecate--> deprecated
```

| Rule | Enforcement |
|---|---|
| Who curates | security analysts and administrators propose, review and deprecate |
| Separation of duties | a version is reviewed by someone other than its author (`LESSON_SELF_REVIEW`; also a database check) |
| Evidence | a version can only become active with at least one evidence reference to a Finding, remediation, scan or policy decision of the same organisation (`LESSON_EVIDENCE_REQUIRED`) |
| One review at a time | a new version cannot be proposed while one is pending; `expectedVersion` guards concurrent edits |
| Contradictions | a version may name lesson keys it contradicts; both sides are flagged when retrieved together |
| Deprecation | the active version becomes `deprecated` with a fixed reason (`practice_changed`, `incorrect`, `temporary_workaround`, `superseded_by_policy`); nothing is deleted |

Audit actions: `lesson.proposed`, `lesson.approved`, `lesson.rejected`,
`lesson.deprecated` (identifiers only, never lesson text).

The lesson detail page lets human curators propose a new immutable version via
the existing `POST /api/v1/lessons/{id}/versions` contract. The editor copies a
selected recorded version, including all evidence kinds, multiline exceptions
and contradicted lesson keys; these fields are editable within their existing
bounds. Copying an older version never lowers the `expectedVersion` concurrency
guard, which always names the latest recorded version. A pending proposal hides
the editor. Earlier active guidance continues until independent approval, unless
it is separately deprecated through the existing operation.

Scope/session/actor changes discard the local editor and late callbacks. Failed
submissions keep the draft and do not reload it automatically; explicit reload
after a version change replaces the draft. Lost or invalid responses may still
have recorded the proposal: reload checks the authoritative history before a
retry. Successful responses must name the exact lesson/project and next proposed
version by the current user. This creates no automatic approval or policy.

`GET /api/v1/lessons/{id}?version=N` reads one retained version and its use
and feedback counts. The `lesson-version-detail-v1` response contains the
lesson's identity and scope, and the selected `version` object. The version
number is a canonical positive integer. A missing version or foreign lesson
returns 404. Omitting `version` keeps the full-history response used by the
curation workspace.

## Human catalogue and project scope

`GET /api/v1/lessons/catalogue` is a separate, versioned paged read:
`lesson-catalogue-page-v1` returns `organisationId`, `scope`, `projectId`,
`items` (including each lesson's actual `projectId`) and `nextCursor`.
`scope=all` is the default; `organisation` selects only organisation-wide
lessons; `project` requires an exact tenant-owned `projectId` and includes that
project's lessons plus organisation-wide recommendations. A project selector is
context, not an additional permission grant. Existing human read roles and
`lessons:read` remain required. Unknown query keys, duplicates, invalid limits or
scope/project combinations are refused.

Pages use `limit=25` by default (1–100), deterministic ASCII key/id ordering and
a bounded opaque continuation bound to organisation, scope, project and limit.
The shared cursor checksum is integrity checking, not authentication. The
immutable timestamp/id anchor is resolved again inside the selected scope;
missing anchors or mismatched cursors fail rather than restart. Only the selected
page's latest/active immutable content is verified and projected. A corrupt
selected lesson fails the page. This is a live catalogue, not a transaction-wide
snapshot across page requests; new earlier keys require a refresh from page one.

The normal web catalogue shows 25 rows with previous/next and refresh controls,
explicit project identity and bounded retrieval notices. Applying organisation
or project scope enables search and proposals in that context; project search
includes organisation recommendations, while a new proposal belongs to the
selected project. All-scope catalogue mode does not issue ambiguous searches or
proposals. Scope/session/actor changes discard drafts and search results and
suppress late callbacks. Candidate suggestions/promotion remain explicitly
organisation-wide, independent of the catalogue filter. Approval still requires
an independent reviewer. No agent scope, learned policy or history changes.

Legacy `GET /api/v1/lessons` retains its existing `{items, truncated}` shape and
200-row bound. MCP and ranked retrieval contracts remain unchanged; neither is
silently broadened into an unbounded list.

## Retrieval

`POST /api/v1/lessons/search` (`lesson-search-v1`): `tags` (1–20, lower-case
technology tags), optional `projectId`, `limit` 1–10 (default 5). Only active
versions are served, from organisation-wide lessons plus the given project's
lessons. A lesson matches when it shares at least one tag; ranking is fixed:
more matching tags, then higher confidence, then project-specific before
organisation-wide, then most recently reviewed, then key.

Each result carries `key`, `version`, `title`, `scope`, `appliesTo`,
`matchedTags`, `instruction`, `exceptions`, `evidenceCount`, `confidence` and
`conflictsWith`. Every retrieval is recorded with its query digest and the exact
versions returned (`lesson_retrievals`, `lesson_uses`); these use-references
survive supersession and deprecation, so it stays visible which guidance a
task received.

Agents use the same retrieval as the MCP tool `security.lessons.search`
([Agent API](agent-mcp.md)).

## Access and fallback

Reads and search: all user roles and services with `lessons:read`; agents with
`agent:read`. `REPOCHECK_LESSON_RETRIEVAL=false` pauses retrieval (`503
LESSON_RETRIEVAL_PAUSED`) while lessons stay readable and editable. The
migration downgrade refuses while lessons exist.

## Search by meaning (L02)

`POST /api/v1/lessons/search` also takes an optional `query`: free text of at
most 500 characters. Tags become optional when a query is given.
- **Embedder:** a local embedder ([services/embedder](../services/embedder/README.md),
  `bge-small-en-v1.5`, 384 dimensions) turns the query and each active lesson
  version into vectors. Text never leaves the deployment.
- **Storage:** the worker stores vectors per version and model
  (`lesson_embeddings`) and re-embeds when the model changes.
- **pgvector:** on PostgreSQL with pgvector, migration 0028 adds a
  `vector(384)` column with an HNSW cosine index; otherwise the API computes
  cosine similarity itself.
- **Ranking:** a lesson's rank is its matching tags plus 2 × similarity, then
  confidence, scope and review time. Without a query the order is exactly the
  L01 tag order.
- **Matching on meaning alone:** a lesson that matched no tag is offered on
  meaning alone only when its similarity is at least 0.60 **and** within 0.05 of
  the best match for that query. bge-small scores even unrelated texts around
  0.6, so an absolute threshold does not separate relevant from unrelated (in
  calibration: relevant ≥ 0.612, unrelated ≤ 0.617).
- **Explanations:** every returned lesson states `matchedBy` (`tags`,
  `meaning` or both) and its `similarity`. The response states
  `semantic.status`: `used`, `unavailable` (embedder unreachable, not
  configured or switched off, so tags only) or `not_requested`.
- **Query text** is never stored; only a digest is folded into the
  retrieval's `query_digest`.
- **Agents:** agent tools (`security.lessons.search`, `security.task.lessons`)
  stay on deterministic tag retrieval.
- **Switch:** `REPOCHECK_SEMANTIC_SEARCH=false` turns search by meaning off.

## Candidate lessons from proven patterns (L03)

Built on the deterministic retrieval above; semantic search (L02) can be added
later without changing this contract.

A **pattern** is one rule (Finding type plus scanner rule id) across the
organisation. Per pattern the generator (`candidates-v1`, hourly in the worker
and on demand via `POST /api/v1/lesson-candidates/generate`) counts Findings,
repositories and projects, fixes **verified by a rescan** (T03 verifications
and A03 `fixed` outcomes), regressions after a verified fix, and approved
`false_positive` and `accepted_risk` exceptions.

| Rule | Effect |
|---|---|
| fewer than 2 verified fixes and only 1 repository | no candidate (not yet a pattern) |
| false-positive exceptions on at least half of the Findings | no candidate: wrong evidence never becomes a lesson |
| a verified fix later regressed | flag `regressed_after_fix`, confidence low |
| accepted-risk exceptions at least as common as fixes | flag `workaround_common`, confidence low (a workaround, not a standard) |
| ≥ 3 verified fixes across ≥ 2 repositories, no flags | confidence high; otherwise medium |

A candidate's title, problem and instruction are templates filled with counts
and the rule id only; scanner text and agent text are never copied into an
instruction. Evidence references are the verified remediations and their
Findings. Suggested applicability tags come from the package ecosystem
(`pkg:pypi` → `python`, …); a human chooses the final tags.

Review (`/api/v1/lesson-candidates/{id}/promote` or `/dismiss`, analysts and
administrators): promotion creates a **proposed** lesson that still needs L01
review by someone else, so nothing becomes active or policy automatically.
Dismissal reasons are `false_positive`, `not_generalisable`,
`temporary_workaround`, `duplicate`, `contradicts_policy`. A promoted or
dismissed pattern is not suggested again; changed signals replace an open
candidate (`superseded`). `REPOCHECK_LESSON_CANDIDATES=false` stops generation;
published lessons stay versioned.

### Feedback

`POST /api/v1/lessons/feedback` (`lesson-feedback-v1`) and the agent MCP tool
`security.lessons.feedback` record `relevant`, `irrelevant`, `ambiguous`,
`conflict` or `false_positive` for one lesson version. Agents (and any caller
naming a retrieval) may only rate a version they received in that retrieval;
each actor rates a version once per retrieval. Feedback is counted on the
version and never edits or deactivates a lesson; acting on it is a curator's
decision.

## Outcomes and attribution (L04)

Every retrieval that served an agent task is attributed to it
(`lesson_task_retrievals`, append-only): `task_preparation` for the lessons in
a prepared context package, `agent_request` for the bounded MCP tool
`security.task.lessons` (the task's own project, ≤ 5 lessons per call, ≤ 5
calls per open task). Migration 0026 backfills earlier tasks from their frozen
context. A retrieval without such a row (a person searching, an agent using
`security.lessons.search`) stays an **unattributed** use. No prompt, agent text
or reasoning is stored anywhere.

`GET /api/v1/lessons/{id}/outcomes` (`lesson-outcomes-v1`, same readers as the
lesson) is recomputed on every read from those events, so it can always be
rebuilt and never drifts:

| Part | Content |
|---|---|
| per version: `uses` | total, task preparation, agent request, unattributed (user, service) |
| per version: `tasks` | tasks served, not started, latest A03 outcome (`fixed`, `notFixed`, `inconclusive`, none), how many verified heads **reintroduced** the lesson's pattern |
| per version: `byAttribution` | the same per provider, model and harness (≤ 20 groups) |
| per version: `feedback` | L03 feedback counts |
| `patterns` | rule patterns of the lesson: from its promoted candidate and from Findings in its evidence |
| `recurrence` | new Findings and regressions of those patterns in two equal windows before and after first activation (≤ 90 days each), by evidence time |
| `tasks` | the 50 most recent attributed tasks with version, purpose, attribution and outcome |
| `prevented` | always `null`: prevention needs a controlled experiment (Agent Lab) |

`GET /api/v1/lessons/{id}/outcomes?version=N` lists tasks that received the
selected version. The `lesson-version-tasks-v1` response gives one row per task,
its Finding, creation time and distinct retrieval purposes. Each page contains
up to 25 rows, newest task first by creation time and UUID. Pass `nextBefore`
as `before` to continue. The anchor must belong to the same organisation, lesson
and version. The retained version screen loads these pages on request and links
to each task's independent verification history.

"Reintroduced" is `true` only when the latest verified outcome's introduced
Findings include the pattern, `false` when the complete list does not, and
`null` when the outcome is inconclusive, missing or its list is capped. Outcome
deltas are checked against their digest (`LESSON_INTEGRITY_ERROR`).

The figures are **descriptive** (`interpretation: "descriptive"`) and always
carry caveats: `not_causal` and `selection_not_randomised` always;
`small_sample` below 10 observations (counts only, no rates);
`attribution_incomplete` for unattributed uses, unstarted tasks or missing or
inconclusive outcomes; `lesson_version_changed` when more than one version was
served; `short_window` under 30 days; `recurrence_not_measurable` when the
lesson has no pattern or was never active.

`GET /api/v1/lessons/{id}/convergence` projects the same facts as a
`learning_convergence` scene ([Nexus scene contract](nexus-scene-contract.md),
schema 1): historical Findings → candidate → lesson versions → later agent
tasks, with `derived_from`, `supersedes`, `supplied_to` and `remediates`
edges, bounded to 40 Findings and 50 tasks (`summary.partial` when cut). The
web lesson page renders it as the structured, accessible projection; the 3D
layout follows with the full Nexus (V02).

`REPOCHECK_LESSON_CONTEXT=false` pauses distribution of lessons into agent
context ([Agent tasks](agent-tasks.md)); metrics stay readable and can be
recomputed from the retained events at any time.
