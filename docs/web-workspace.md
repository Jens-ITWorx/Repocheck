# Web workspace

The workspace provides portfolio/project posture, Findings and work queues,
Scans, evidence, supply-chain views, governance, lessons and bounded agent tasks
using the authenticated API. Follow a project to its scans, open the
Findings observed by a scan, then inspect retained evidence and the current risk
explanation. Scan-filtered Findings show current canonical state, not the state
at scan time. Risk, lifecycle and policy availability come from the API; missing
risk and unconfigured controls remain explicit.

The daily changes table on portfolio and project posture can download a CSV of
the selected 7-, 30- or 90-day UTC window. Rows preserve the server assessment
time and the distinct Finding counts per transition and day. A project export
includes its project ID. The CSV contains only these aggregates and does not
request Finding records or raw scan details. CSV downloads are named
`repocheck-*.csv` (posture trend, Findings export, action queue page).

## Display conventions

Every instant in the workspace uses one shared formatter (`lib/time.ts`): UTC,
locale-independent and labelled, for example `2026-12-11 04:58 UTC`. Where it
matters, the exact ISO value is in the element's `dateTime` and tooltip. Due
dates are calendar dates and show as `YYYY-MM-DD`. The Nexus capture and history
views keep exact recorded ISO timestamps (also UTC) because they present frozen
evidence. Risk bands always carry text: badges and band chips are labelled, and
the project risk-mix bar on Overview has a visible count per band beside it.

Project and repository filters on Findings, Scans and the action queue are the
same name-based pickers fed by the paged project and repository lists; nobody
has to paste an identifier. The Scans "Finding ID" filter has no list to pick
from, so it validates the full ID and points to Scan history on the finding.
Scan rows are labelled by repository (else project, else scanner) with the
scanner and the short scan ID beside it; the full ID is in the tooltip. Scan
records do not carry a branch or commit yet, so rows cannot show them.

## Connect

In token mode, use a service token with `findings:read`, `scans:read` and
`evidence:read` for the core browsing workflow, plus each module's required scopes.
Credentials stay in React memory and are sent only to the same-origin proxy.
Reloading the page requires reconnection. Disconnect clears the active connection;
deep links remain usable after reconnecting. The backend checks token validity,
scopes and organisation boundaries for every request.

The web server uses `REPOCHECK_API_BASE_URL` (host default
`http://127.0.0.1:8000`). Compose fixes this to `http://api:8000`.
This is server configuration; the browser does not need the API host address.
The proxy allows only supported read and mutation routes, disables caching and
refuses upstream redirects. In OIDC mode it forwards only the canonical session
cookie; browser mutations also require the session's in-memory CSRF token and
the matching public origin. It never forwards unrelated browser cookies.
Reverse-proxy deployments set `REPOCHECK_PUBLIC_ORIGIN` to the exact browser
origin (already required for OIDC), without a trailing slash. Mutation checks
use this configured authority rather than Next's internal request URL. Direct
connections use the actual Host header, so Next's loopback normalization does
not reject valid local changes. Forwarded host headers never grant origin access.

For local development only, set `REPOCHECK_WEB_ALLOW_DEV_AUTH=true` on the web
server and `REPOCHECK_ENV=development` on the API. The development subject must
match `REPOCHECK_LOCAL_ADMIN_SUBJECT` (default `local-admin`). The web development
gate defaults to false. Production human access can use the existing native OIDC
integration (`REPOCHECK_WEB_AUTH_MODE=oidc`); its Secure HttpOnly session is resumed
on reload and logout must succeed server-side before the UI declares sign-out.
OIDC and development authentication cannot be combined.

## Interaction boundaries

The workspace resets page-local drafts, results and pending operations when the
route resource or connection changes. Query-only pagination keeps its own URL
state; Findings selections and release actions additionally have their own query
boundary. Leaving a screen aborts its operation and suppresses late callbacks.
Cancellation does not undo a mutation already accepted by the API. Writes are
never automatically retried.

An API `401` invalidates the verified connection and cancels outstanding requests;
reconnection is required. A `403` remains a scoped permission error and does not
sign the viewer out. Delayed failures from an old session cannot invalidate a
new connection. The Finding detail refresh action reloads current state, risk,
intelligence, lifecycle, scan history and evidence together.

Settings serialize mutations. Token rotation validates the requested lifetime
without replacing invalid input with a different duration. A newly issued token
must be acknowledged before another token can replace its one-time display.
Policy registration and activation are separate writes: partial success leaves
the registered version available and reports activation failure explicitly.

## Audit investigation

Human administrators can open the [audit log](audit-log.md) from Administration,
the command palette, a service identity, a Finding or a recorded release decision.
Other actors do not receive its navigation entry and cannot request its data.
The API independently enforces the same rule. Exact action/actor/target/request
filters and a UTC start date are bookmarkable. Pagination retains an assessment
time; Refresh starts a newer view. The log exposes only bounded event metadata,
with links to known target routes, and does not expose raw audit payloads.

## First run and help

Overview shows a getting-started checklist while the organisation observably
lacks a project, repository, scan-evidence source or completed scan. Each step
is derived from existing org-scoped list reads (`projects`, `repositories`,
`integrations/gitea/bindings`, `collectors`, `scans`, `scans?state=completed`
and active untriaged `findings`, each with the smallest page). A read the
identity may not perform stays "unknown", never "done", and unknown reads alone
never show the checklist; it disappears once the data exists. `/help` always
shows the same checklist plus a glossary: risk bands (fixed Risk v1 ranges,
checked against the API by a test), severity versus risk, Finding statuses,
exceptions, policies and checks, sources and Collectors, and evidence. Risk
band displays on Findings, Finding detail, Project and the action queue offer a
native `<details>` explanation linking to the glossary. Unfiltered empty
Projects, Scans, Findings and Collectors lists explain what the page will show
and link to the next step.

## Run and verify

Use the repository's pinned Node version and run `npm ci` at the repository root.
Start the API and run `npm run web:dev`. For a host-run API on another port, set
`REPOCHECK_API_BASE_URL` in the web process environment before starting it.
Run `npm run web:test`, `npm run web:typecheck` and `npm run web:build` for the
transport, proxy, view-model and production build checks. Canonical FULL validation
also runs web tests and requires actual PostgreSQL, MinIO and Redis backend tests
without skips before a protected merge.

Filters and cursors in the Findings URL can be bookmarked. Filter changes reset
pagination; cursor validation binds the exact tenant and filters. History and
evidence have explicit pagination. Error views retain a retry action and safe
request identifiers where provided. The interface supports keyboard navigation,
visible focus, narrow screens and reduced motion. Every route has its own
document title, and a client-side route change moves focus to the main landmark
(query-only filter and page changes keep focus where it is). Reloading a view
keeps its current data visible until the replacement arrives.

Every web response carries HSTS (one year, no preload), `nosniff`, a
`strict-origin-when-cross-origin` referrer policy, `X-Frame-Options: DENY`, a
Permissions-Policy that disables camera, microphone and geolocation, and no
`X-Powered-By`. The Content-Security-Policy currently covers only
`frame-ancestors`, `base-uri`, `object-src` and `form-action`; a script, style,
connect and worker policy still needs per-request nonces for the inline theme
and flight scripts and a browser check of the Nexus renderer and its worker.

The focused browser regressions use the same Playwright/Chromium tooling as the
managed browser checks. Run `node apps/web/tests/triage-browser.mjs` for synthetic
selection/cancellation cases. After the production web build, run
`python apps/api/tests/workflow_browser_acceptance.py` for actual Next routes,
the same-origin proxy and an isolated local SQLite API: release persistence and
replay, pagination/back, delayed writes, token management, `401`/`403` and mobile
keyboard interaction. The runner starts only owned loopback processes, strips
deployment/provider credentials from their environment and removes its temporary
database. These are local workflow checks, not PostgreSQL/MinIO/Redis FULL, SSO,
scan ingestion or live release acceptance.
The same proof checks actual token/release audit events, assessment-preserving
pagination, history links and denial of a real read-capable service identity.
