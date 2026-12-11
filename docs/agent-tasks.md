# Bounded agent remediation tasks (A02)

Status: implemented. This document is the authority for preparing remediation
work for a coding agent. It implements the context package, action
capabilities, failure modes and kill switch of the
[Agent security contract](agent-security-contract.md) on top of the read-only
[Agent API](agent-mcp.md), [lessons](security-lessons.md) and
[Gitea checks](gitea-checks.md).

## Preparing is not permission to fix

A security analyst or administrator prepares a task (`POST
/api/v1/agent-tasks`, `agent-task-prepare-v1`) for:

- exactly one **active repository Finding**;
- exactly one **agent identity** (kind `agent`, not revoked);
- the Finding's repository at the **revision of its last profile-bound scan**;
- an explicit set of **capabilities** from `read_repository`,
  `create_change_branch`, `update_change_branch`, `open_pull_request`,
  `request_validation`; `merge`, `approve_exception`, `modify_policy`,
  `change_permissions` and `manage_credentials` are never grantable;
- a lifetime of 1–168 hours (default 72); expired capabilities grant nothing.

`idempotencyKey` makes preparation safe to retry: the same request returns the
same task, a different request with the same key is refused. A Finding has at
most one open (unexpired, not cancelled) task.

## Context package (`agent-task-context-v1`)

Frozen at preparation and bound by a digest (reads fail closed on tampering):

| Field | Class | Content |
|---|---|---|
| `scope` | — | organisation, project, repository, revision |
| `policies` | POLICY | the active pull request policy version and its rule effects |
| `lessons` | LESSON | up to 5 active lessons for the given tags and the Finding's project (recorded as a lesson retrieval attributed to the task) |
| `lessonDistribution` | — | `included`, `not_requested` (no tags) or `paused` (operator switch); a paused task gets no lessons and no retrieval |
| `history` | HISTORY | earlier T03 remediation attempts for the Finding |
| `evidence` | EVIDENCE | the minimised Finding; scanner text only under `untrusted` |
| `hypotheses` | — | always empty: no unverified AI text is shipped |
| `requiredVerification` | — | `rescan_at_fix_revision`, `policy_check` |
| `actionCapabilities` / `notGranted` / `expiresAt` | — | what the agent may and may not do, and until when |

## Agent side (MCP write tools)

Only identities with scope `agent:remediate` see and can call these; read-only
agents never see them.

| Tool | Effect |
|---|---|
| `security.task.context` | the context package of a task assigned to this identity |
| `security.task.start` | records provider, model, harness and harness version; repeating the same start is a no-op, different attribution is refused |
| `security.task.link` | links a branch name (needs `create_change_branch`) and/or a pull request number (needs `open_pull_request`) |
| `security.task.lessons` | lessons for the task's own project by technology tags (≤ 5 per call, ≤ 5 calls per open task, `TASK_CONTEXT_LIMIT` after that); each call is a retrieval attributed to the task (L04) |

A pull request can only be linked when Repocheck already knows it from the
signed Gitea webhook **for the task's repository**; an invented or foreign
pull request answers `TASK_PULL_REQUEST_UNKNOWN`. Branch names are validated
(no `..`, no leading `-`). Another identity's task looks like a missing one.
Linking never changes a Finding: fix verification stays evidence-driven (T03;
A03 extends it to agent outcomes).

## Cancel and audit

`GET /api/v1/agent-tasks` accepts exact `findingId` and `taskId` together for
one retained task, even outside the latest 50. A missing or mis-scoped task
returns 404. The selected task view reached from lessons or Nexus shows its
verification history and keeps write controls in the general task panel.
The exact read includes `lessonReferences`, the distinct retained lesson and
version pairs per retrieval purpose (`task_preparation` or `agent_request`).
The workspace links directly to the retained version, including after a later
revision. Repeated requests for the same version do not duplicate a reference.

`POST /api/v1/agent-tasks/{id}/cancel` (`expectedVersion`) revokes the
capabilities immediately; linked branches, pull requests and evidence are left
as they are. Every step is an append-only `agent_task_events` row plus an
`agent_task.*` audit event with the acting identity; no prompts or
chain-of-thought are stored.

## Switches

| Switch | Effect |
|---|---|
| `REPOCHECK_AGENT_WRITES=false` | write tools disappear and answer `TOOL_DISABLED`; read tools stay |
| `REPOCHECK_LESSON_CONTEXT=false` | lesson distribution to agents pauses: new tasks are prepared with `lessonDistribution: paused` and `security.task.lessons` answers `TOOL_DISABLED`; lessons and metrics stay readable |
| revoke an agent identity | its tokens and tasks stop working |
| cancel a task | that task's capabilities are revoked |

## Verifying outcomes (A03)

`POST /api/v1/agent-tasks/{id}/outcomes` (`agent-task-verify-v1`, no other
fields: a body with a claimed result is refused) computes one outcome from
retained evidence only, and stores every attempt (`agent_task_outcomes`,
audited as `agent_task.outcome_recorded`):

1. the linked pull request's **current** head (from the Gitea webhook);
2. the newest scan of that exact head in the task's repository: none →
   `head_not_scanned` (this also covers a stale head: an older head's scan never
   answers), failed → `head_scan_failed`;
3. the scan must not be uploaded or produced by the task's agent identity
   (`evidence_not_independent`);
4. the baseline is the completed scan at the task's base revision, same scan
   profile preferred (`baseline_not_scanned` otherwise);
5. the retained scan comparison decides: the task's Finding `resolved` →
   **fixed**, `unchanged`/`changed` → **not_fixed**, anything unproven
   (partial coverage, order, scope) → `comparison_not_authoritative`.

The delta lists resolved and introduced (new or regressed) Findings and the
remaining count, plus the G02 policy check of that head when one exists.
Verifiers are security analysts, administrators and non-agent services with
`policy:evaluate` (for CI); an agent identity can never verify agent work
(`OUTCOME_SELF_VERIFICATION`) and has no MCP tool to submit an outcome. Agents
see only the latest outcome summary on their task. An outcome never merges,
releases or changes a Finding's lifecycle.

The Finding screen exposes the existing human-only
`GET /api/v1/agent-tasks/{id}/outcomes` read on demand. Normal human read roles
can inspect the newest 50 recorded attempts, in descending sequence order. A
sequence greater than one at the end explicitly indicates earlier attempts
outside this bounded response; the UI does not present it as a complete audit
export. One task history and one detailed comparison are expanded at a time.

Each attempt retains its recorded head, outcome/reason, verifier identity/time,
baseline/target scan and policy-check references. Historical heads are never
rebound to today's pull request. Early inconclusive attempts leave comparison
counts unknown, rather than showing zero. A comparison's Finding-reference
lists retain their 100-per-category bound and separate total counts. Current
canonical detail links are labelled separately from the recorded facts. A task
Finding's result does not imply all other Findings or the release are clean.
An attempt that reached comparison can open the historical scan comparison
for its recorded baseline and target, including observed-only comparisons.

History refresh is a read. The browser adds only the exact UUID/outcomes route;
general task/context reads and agent access remain unchanged. Session,
organisation, actor/role and Finding/task changes discard selection and fence
late replies. Existing verification and cancellation operations keep their
original permissions and evidence rules.
