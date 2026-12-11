# Human access and explicit project assignments

This additive V01 surface manages existing local organisation memberships. It
does not provision identities, link accounts, change an issuer/subject or IdP
claim, disable/delete a global User or create a browser session. Existing exact
federated provisioning and provider-role ceilings remain authoritative. Every
request still resolves its effective actor through the existing authentication.

Only a current human administrator manages local access. The target must
already have a membership in the same organisation. The administrator edits one
atomic `{role,projectIds}` selection with a bounded expected revision; no implicit
project grants are added for existing developer/project-owner memberships. The
five existing roles retain their meaning. Assignments never introduce a stronger
role, a machine scope or organisation-wide authority. Demo access is read-only.

Organisation locking serializes edits, protects CAS and refuses demotion of the
last enabled local administrator. Disabled global users do not count. This local
invariant cannot establish that another administrator currently has IdP access;
the UI states that limit. Self-demotion is allowed only with another enabled
local administrator and refreshes the browser's actor immediately. No role change
can exceed the provider-role ceiling stored and rechecked by authentication.

## Management API

`GET /api/v1/admin/human-access?limit=&offset=` returns
`human-access-overview-v1`, organisationId, items and nextOffset. Each item has
userId, displayName, role, nullable disabledAt, revision and sorted projectIds.
Lists default to 25, cap at 100 and offset at 100000. No email, issuer, subject,
IdP claims, session/token data or cross-tenant identity is returned.
An optional `search` matches a literal, case-insensitive substring of member
display names in that organisation. The server accepts up to 80 characters
and echoes the exact filter in searched pages. Unfiltered pages keep their
existing shape. Applying or clearing the filter starts at the first page and
preserves any open membership draft.
An optional canonical `projectId` limits the list to explicit assignments to
that tenant-owned project. A missing or foreign project returns the same 404.
Scoped pages echo the project ID and can combine it with name search. A
concurrent removal observed while assembling a page requires refreshing the
list. The project detail opens this view for human administrators. Opening a
member still reads that member's full local access with the current revision.
From a verified project list, an administrator can choose an existing member
to assign or draft the removal of a listed assignment. Either draft preserves
the member's role and all other assignments. The administrator reviews it
before submitting the same revision-checked membership update. Success returns
to the project list with the active name search.

`GET /api/v1/admin/human-access/{userId}` reads the same projection for one
canonical local member and returns `human-access-member-v1`. The current
membership revision and its assignments come from one query. A missing or
foreign member returns the same 404. The People and projects list and
membership audit entries link to this exact view. Edits still require the
existing explicit review and matching revision.

`GET /api/v1/admin/human-access/projects?limit=&offset=` returns
`human-access-project-list-v1`, organisationId, items `{projectId,name}` and
nextOffset for bounded assignment selection.
An optional `search` filters project names by a literal, case-insensitive
substring in that organisation. The server accepts up to 80 characters and
echoes the exact filter in searched pages. An unfiltered page keeps its
existing shape. Applying or clearing a search resets the editor's project
page and preserves the current draft assignments.

`POST /api/v1/admin/human-access/{userId}` accepts exactly
`{schemaVersion:"human-access-change-v1",expectedRevision,role,projectIds}`.
Revisions are positive safe integers; at most 64 unique canonical project UUIDs
are admitted in an 8 KiB strict JSON body. Every project must belong to the same
tenant. Successful changes increment the membership revision once and return
`human-access-member-v1` with organisationId and member. No-change and stale
requests conflict without writes. After a lost acknowledgement, a stale retry
must refresh/review; it never silently replaces a newer edit. Audit records the
old/new role and project-ID sets, target user, actor and revision without private
identity/claim data. Existing memberships start at revision one.

## Finding-scoped permissions

`ProjectMembership` has exact tenant/user/project foreign keys. Scope derives
only from a Finding's current tenant-owned repository and its project. Runtime,
artifact-only or ambiguous Findings with no repository receive no project-role
grant. A scan payload, display label, component relationship or client-supplied
project ID cannot grant access. Security analysts and administrators retain their
existing organisation-wide Finding operations.

The shared check re-reads enabled User/current local role and assignments inside
the same organisation lock as mutations. A changed role while waiting fails
closed; the next authenticated request resolves the new actor. Grant removal
and Finding changes therefore have a defined serialization order.

Assigned developers/project owners may triage and assign Findings, prepare
remediation/record fixes and request/withdraw their exceptions under the existing
state-machine rules. Developers cannot independently verify remediation or
decide exceptions. Assigned project owners may verify or decide under the same
independent-evidence and separation-of-duties rules as existing reviewers.
Developer cancellation is limited to their own nonterminal remediation; project
owners and existing organisation reviewers remain scoped by these checks.
No role can manually resolve Findings, waive unsupported coverage, approve its
own exception or promote an unverified agent claim.

`GET /api/v1/findings/{findingId}/access` returns `finding-access-v1`, organisationId,
findingId and boolean permissions `canTriage`, `canAssign`, `canRequestException`,
`canDecideException`, `canCreateRemediation`, `canRecordFix`,
`canVerifyRemediation`, `canCancelRemediation`. This is current UI metadata, not a
capability token; every mutation repeats its own authoritative check, including
per-item self-approval/ownership rules. Existing Finding readers can read it;
machines receive false human mutation permissions. Bulk triage checks each
selected Finding and preserves its existing bounded per-row results.

Project assignments do not silently enable unrelated lesson promotion, Agent Lab
or release overrides without those surfaces' own typed scope and contracts.
Existing unscoped readers and machine capabilities remain unchanged. Historical
audit, Finding lifecycle, independent outcomes and earlier policy decisions are
not rewritten by a local access edit.
