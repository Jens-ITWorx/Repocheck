# RBAC and Permission Matrix

## Principles

- deny by default;
- organisation scoped;
- project scoping where practical;
- service and agent identities are not human admin substitutes;
- approval rights are distinct from request rights;
- high-impact actions are auditable.

## Human roles

Local administration of existing human memberships and explicit project grants
is defined in [human access](human-access.md). It does not provision federation
or bypass the existing provider-role ceiling. No project grants are inferred for
legacy memberships. The Finding mutation surfaces consume current explicit
scope; unrelated untyped project surfaces remain fail-closed.

### Viewer

Read-only access to permitted security information.

### Developer

Viewer plus operational triage/remediation preparation for assigned projects.

### Security Analyst

Portfolio security operations, exceptions requests/reviews and policy analysis.

### Project Owner

Project-scoped ownership and release/security decisions subject to organisation policy.

### Administrator

Identity, integrations and organisation-wide configuration.

## Service identities

### CI Ingester

May upload scan/evidence for assigned repositories/projects.

### Collector

May upload inventory and execute bounded scan jobs for assigned host(s).

### Read-only Agent

May query findings, lessons, risk and evidence metadata.

### Remediation Agent

Read-only Agent plus creation/update of bounded remediation artifacts where explicitly enabled.

### Integration

Provider-specific narrow permissions.

## Permission matrix

| Capability | Viewer | Developer | Security Analyst | Project Owner | Admin | CI | Collector | RO Agent | Remediation Agent |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| View overview/findings | ✓ | ✓ | ✓ | ✓ | ✓ | - | limited | ✓ | ✓ |
| View raw evidence metadata | ✓ | ✓ | ✓ | ✓ | ✓ | own | own | scoped | scoped |
| Download raw evidence | scoped | scoped | ✓ | scoped | ✓ | - | - | - | - |
| Triage finding | - | project | ✓ | project | ✓ | - | - | - | - |
| Assign finding | - | project | ✓ | project | ✓ | - | - | - | - |
| Create remediation | - | project | ✓ | project | ✓ | - | - | - | scoped |
| Verify remediation | - | - | policy | policy | policy | evidence only | evidence only | - | evidence submit only |
| Request exception | - | project | ✓ | project | ✓ | - | - | - | - |
| Approve exception | - | - | ✓* | ✓* | ✓* | - | - | - | - |
| Change policy | - | - | proposal | scoped proposal | ✓ | - | - | - | - |
| Evaluate policy | ✓ | ✓ | ✓ | ✓ | ✓ | scoped | scoped | ✓ | ✓ |
| Release approve/override | - | - | policy | project/policy | policy | - | - | - | - |
| Ingest scan | - | manual scoped | scoped | scoped | ✓ | ✓ | ✓ | - | - |
| Manage collector | - | - | view | view | ✓ | - | self heartbeat | - | - |
| Manage integrations/secrets | - | - | - | - | ✓ | - | - | - | - |
| Read organisation audit log | - | - | - | - | ✓ | - | - | - | - |
| Promote lesson | - | - | ✓ | project | ✓ | - | - | feedback | feedback |
| Run Agent Lab | - | project | ✓ | project | ✓ | - | - | - | scoped |
| Access demo admin/reset | - | - | - | - | ✓ | - | - | - | - |

`*` may require separation-of-duties policy.

Collector credentials are separate from the general `inventory:write` API-token scope. Only human administrators create enrollment tokens and revoke Collectors; human security analysts and project owners can read contact and inventory metadata. Bootstrap consumes a short-lived host-bound token once. Baseline credentials authenticate only their own heartbeat. Explicit versioned `docker-list-v1` enrollment issues a separate inventory credential bound to the host and credential generation; existing tokens gain no rights. Neither profile grants repository inventory, policies, scan ingestion or browser administration. See [Collector protocol](collector-protocol.md).

## Separation of duties

Organisation may configure:

- exception requester cannot approve same exception;
- remediation author cannot solely verify high-impact remediation;
- release override requires separate approver;
- policy changes require review.

These rules are enforced server-side, not only in UI.

## Scoped resources

Permissions may be constrained by:

- organisation
- project
- repository
- runtime host
- collector
- external assessment

A token never expands scope based on IDs supplied in request payload.

## Sensitive evidence

Raw evidence can contain internal paths or scanner excerpts.

Downloading full raw reports may require stronger permission than viewing normalized findings.

Secret plaintext is never exposed because it is not retained in normal storage.

## Permission checks

Every mutation evaluates:

```text
actor identity
+ organisation membership
+ role/scopes
+ resource scope
+ separation-of-duties rules
+ resource state
```

## UI

UI may hide unavailable actions for clarity, but API authorization is always authoritative.

## Audit

Intelligence provider status is available to human `project_owner`,
`security_analyst` and `administrator` roles within their organisation. Only an
administrator can change an opt-in provider configuration, using the current
revision; machine identities cannot configure or invoke refresh. Demo tenants
remain read-only with dispatch unavailable. The internal worker rechecks the
configuration revision and uses the existing provider lease. Automatic risk
application uses canonical accepted facts and immutable evaluations, with system
audit attribution and no new human/agent scoring authority.

The synthetic demo story index is read-only for human `project_owner`,
`security_analyst` and `administrator` members of the exact dedicated demo
organisation. Its canonical record links do not grant additional access. Seed
author and reviewer identities are separate, credentialless demo users; no
tokens, federated identities or sessions are created for them. Story profiles
are selected only through the existing ownership-checked offline operator CLI.

Periodic estate schedules may be read by the existing human estate reader roles
(`project_owner`, `security_analyst`, `administrator`). Schedule changes require
`administrator`, an organisation-bound Collector and the current schedule
revision. The internal worker may execute only a due, leased job for that
schedule and its pinned policy; it receives no public API role or generic human
identity. Its retained evaluations identify the system job. Collector, service
and agent tokens cannot manage schedules, claim jobs or submit estate outcomes.

Nexus captured history admits the same organisation-bound human security/project
reader roles as its source domains. Creating a current canonical capture requires
`security_analyst` or `administrator`. Collectors, service identities and agents
cannot submit scenes or record captures. The separate own-pin release utility
requires an administrator and does not delete physical objects. Historical reads
recheck current access and never infer access from the capture's recorded actor.

The local B01 challenge catalogue admits organisation-bound human
`project_owner`, `security_analyst` and `administrator` readers, consistent with
the current organisation-wide laboratory scope. Only `administrator` can
register or withdraw an immutable challenge version. Service and agent
credentials are rejected. Registration and withdrawal are audited once;
idempotent retries retain the original actor and timestamps. No role obtains
candidate execution, independent evaluation or accepted-score authority through
these routes.

B02 execution metadata admits the same three human reader roles. Only
`security_analyst` and `administrator` submit or cancel provided-candidate runs.
Only `administrator` registers execution manifests, imports signed native
qualification or revokes it. No human role submits accepted case observations.
The separate qualification-scoped executor credential is accepted solely by
`/api/v1/lab/executor`; it cannot access general workspace APIs or enter through
the browser proxy. The associated integration service identity has no general
API scopes or token. Every new claim/result checks tenant, current trust,
qualification, challenge and fenced attempt authority. Accepted receipt replay
preserves historical authority without granting new execution permission.

Passport evidence snapshots allow only human security analysts and administrators
to trigger bounded raw-evidence verification. Existing Passport readers, including
services explicitly scoped `policy:read`, receive only the redacted immutable
metadata. No new raw object, source or URI export permission is implied.

The stateless [runtime artifact content query](runtime-artifact-links.md) uses
the existing Collector read roles: human security analyst, project owner and
administrator, in their own organisation and exact snapshot/host scope. It grants
no service, CI, agent or Collector credential permission. Browser POST retains
normal session/origin/CSRF checks. Its no-write projection neither issues nor
retains evidence and does not grant signature/build/execution authority.

An administrator can issue an `agent:project-summary` credential for one
project in their organisation. The credential discovers and calls only
`security.project.summary` for that project. The response contains aggregate
counts and latest scan metadata. Rotation retains the project binding and its
sole scope. Project deletion removes the binding and ends MCP access.

Always audit:

- permission/role changes;
- token creation/revocation;
- policy changes;
- exception request/approval;
- release override;
- integration credential changes;
- collector enrollment/disable;
- agent write actions.
