# Workspace shell and settings

Status: implemented. This document is the authority for the workspace
navigation, the Settings hub and the administration API it uses
(`/api/v1/admin/access…`, `/api/v1/admin/platform`).

## Workspace shell

Navigation is one model (`apps/web/lib/navigation.ts`) used by the sidebar, the
command palette and the page context in the top bar:

| Group | Pages |
|---|---|
| — | Overview, Nexus |
| Investigate | Findings, Action queue, Projects, Scans, SBOMs |
| Govern | Policies, Checks, Releases, Provenance |
| Learn and automate | Lessons, Agents |
| Administration | Settings |

- The sidebar collapses to icons on desktop (remembered per browser) and is a
  drawer below 900 px.
- `Ctrl`/`⌘`+`K` opens the command palette, a native modal `<dialog>`. It
  jumps to pages and common actions such as creating a token, editing a
  policy, configuring SLA targets or comparing scans.
- Colour scheme: the page follows the system preference.
  - Settings → Appearance can pin light or dark for this browser. The pinned
    value lives in `localStorage` and is applied by a tiny inline script before
    first paint.
  - CSS maps `<meta name="color-scheme">` to the tokens, so nothing breaks
    without JavaScript.

## Settings hub (`/settings`)

| Section | What | Who changes it |
|---|---|---|
| Platform | operator switches (`REPOCHECK_*`), connection presence, limits, SBOM adapters | operator (environment, redeploy); shown read-only to administrators |
| Access | service identities, scopes, token lifetime, rotation, revocation | administrators |
| Policies | design a pull request policy from the active one, register it and optionally activate it | administrators (everyone may read) |
| SLA | days per risk band and criticality per project | administrators |
| Integrations | Gitea status, connect or disconnect repositories | administrators |
| Notifications | whether a channel is configured, recent deliveries, send a test notification (`/api/v1/notifications`, see [operations](operations-and-deployment.md#outbound-notifications)) | operator configures the channel; administrators read and test |
| Appearance | colour scheme for this browser | every user |

The browser only reaches these changes through the same-origin proxy's fixed
allowlist. Every change is still decided by the API:
- role checks;
- typed, strict bodies;
- audit events.

Policy registration and Gitea bindings were API-only before. They are now also
allowed through the proxy for administrators. The webhook and every other
write stay off the browser.

## Access API

All routes require an administrator user. Errors use the `ACCESS_*` family.

The Access screen requests `GET /api/v1/admin/access?limit=50` and follows
the returned `nextCursor`. An optional `limit` (1–100) and `cursor` select
the paged mode, ordered by creation time and identity ID, newest first.
Continuation is scoped to the organisation and page size. Create and rotate
still use the existing write routes. The overview without pagination parameters
retains the legacy order and 200-row cap.

| Route | Body | Effect |
|---|---|---|
| `GET /api/v1/admin/access` | — | scope catalogue, kinds with their allowed scopes, identities with active token count, soonest expiry, last use, revocation and eligible rotation scopes |
| `GET /api/v1/admin/access/identities/{id}` | — | same metadata for exactly one local identity, without pagination or token material |
| `GET /api/v1/admin/access/identities/{id}/tokens` | — | bounded token history for one local identity |
| `GET /api/v1/admin/access/identities/{id}/token-issuance/{eventId}` | — | token metadata linked to one creation or rotation event |
| `POST /api/v1/admin/access/identities` | `service-identity-create-v1`: `name`, `kind`, `scopes`, `lifetimeDays` (1–365 or `null`) | new identity plus a token shown once; only its hash is stored |
| `POST …/identities/{id}/rotate` | `service-identity-rotate-v1`: `lifetimeDays` | new token with the same scopes; every earlier token expires at once |
| `POST …/identities/{id}/revoke` | `service-identity-revoke-v1` | disables the identity; all its tokens stop working |

Least privilege per kind:

| Kind | Allowed scopes |
|---|---|
| `ci` | `scans:ingest`, `scan-profiles:write`, `scan-runs:write`, `scan-receipts:write`, `sboms:ingest`, `provenance:ingest`, `evidence:write`, `findings:read`, `policy:read`, `policy:evaluate` |
| `collector` | `inventory:write`, `scans:ingest`, `scan-runs:write`, `scan-receipts:write`, `sboms:ingest` |
| `agent` | `agent:read`, `agent:remediate`, `lessons:read` |
| `integration` | read scopes only: `findings:read`, `scans:read`, `evidence:read`, `sboms:read`, `policy:read`, `lessons:read`, `provenance:read` |

Rules:
- The Access list and audit target link to an exact identity, including a
  revoked identity or one outside the first page. Missing and foreign IDs
  return the same 404. Opening the exact view performs a read.
- Token history is loaded explicitly from the exact identity. It lists the
  token ID, issue time, expiry, last recorded use and status at the assessment
  instant. Expiration alone does not identify the cause of expiry. The newest
  issuance comes first. The default page holds 25 records and the API caps pages
  at 100. Continuation binds the tenant, identity and page size. The history is
  admin-only, has no token values or hashes, and cannot issue or change a token.
- Unknown scopes are refused with `ACCESS_INVALID_REQUEST`; scopes outside the
  kind are refused with `ACCESS_SCOPE_NOT_ALLOWED`.
- A rotation never widens access: it keeps only the scopes the kind may hold
  today.
- The access screen checks issuance against the submitted identity, kind,
  scopes and requested expiry mode before revealing a token. Rotation also
  checks the selected identity ID. The overview computes `rotationScopes`
  with the same rules as rotation, including recovery from the latest expired
  issuance when no live tokens remain. The UI shows those scopes when they
  differ from the live scopes and disables rotation when none are eligible.
  Leaving Access or changing sessions clears the one-time reveal and ignores
  late responses.
- Audit events are `service_identity.created`, `.rotated` and `.revoked`.
  New creation and rotation events record the exact issued token UUID in the
  same transaction. Administrators can open the linked token's metadata even
  after expiry or revocation. An event without a retained link returns an empty
  record. The read returns no token value, hash or raw audit payload.
- The older `POST /api/v1/admin/service-identities` stays for existing
  automation. It still allows catalogued scopes from more than one kind, but
  refuses any scope outside the catalogue with 400 `Unknown scope`.
- A service identity cannot grant scan provenance trust or inventory
  verification to itself, whatever scopes it holds; see
  [scan provenance](scan-provenance.md#trust-boundary).

## Platform overview

`GET /api/v1/admin/platform` (`platform-overview-v1`) reports:
- each operator switch: its environment variable, area and on/off value;
- disabled agent tools;
- limits and SBOM adapters;
- for each connection (Gitea URL, webhook secret, status token, public origin,
  evidence store), only **whether** it is configured.

No secret value or URL leaves the server. The web reader refuses any
non-boolean connection value.
