# Human inventory onboarding and repository controls

The ordinary Projects/Project screens expose the existing V2 project and repository
registration actions to human administrators outside demo. Strict request/reply
checks bind tenant, exact project and echoed metadata. They register inventory;
fetching, scanning and verifying a revision remain separate producer operations.
The existing layout provides review, disabled pending controls, safe conflicts and
session-scoped state. After an ambiguous registration failure, the form stays
locked until the first inventory page is read successfully and its organisation
and, for repositories, project scope are checked.

## Observed branches

`GET /api/v1/repositories/{id}/branches` uses existing Findings browse permissions
and its bounded opaque cursor rules. `limit` is 1–50. The
`repository-branches-v1` envelope binds organisation, repository and project.
Rows expose branch ID, canonical ref, tracking state, generation, creation time
and an optional retained head: revision ID, commit SHA, object format and verified
time. Current heads must agree with their retained head event. No verifier proof,
source/ref details, secret or credential is exported.

Human administration may toggle an existing observed branch through
`POST /api/v2/repositories/{repo}/branches/{branch}/tracking` with `{isTracked}`.
The UI requires a retained head before enabling tracking and never creates a
branch, revision or observed-head claim. Service verifier grants remain necessary
for the underlying inventory producer operations.

## Repository inventory verifiers

`GET /api/v1/admin/repositories/{id}/inventory-verifiers` is human-admin-only and
returns `repository-verifiers-v1`: tenant/repository/project binding, grant and
service IDs, creation/revocation times and bounded pagination. `limit` is 1–50,
default 25; `offset` is 0–100000. No token is returned.

The UI selects an existing active non-agent service from the paginated access
catalogue, including identities on later pages. Switching catalogue pages clears
the selection. Each grant links to its exact identity in Access settings. It uses
the existing reviewed V2 grant `{serviceIdentityId}` and grant-ID revoke actions.
The server remains authoritative for actor, tenant, identity and self-grant
prohibitions. Revoked grants remain history and are not silently reactivated.
This grants repository-bound inventory verification, not arbitrary agent access,
scan trust, execution, exception approval or release authority.

The browser transport allows only these exact V2 POST shapes and the two creation
paths. It permits no V2 reads, generic proxy, revision/head creation or verifier
self-provisioning. Existing origin, CSRF/bearer, body/response and session fences
continue to apply.
