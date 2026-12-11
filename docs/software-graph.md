# Software Graph: impact, shared components and paths (S03)

Status: implemented in S03 on the relational store. This document is the
authority for the bounded graph queries over SBOM inventory described in
[SBOMs, components and occurrences](sbom-components.md). The 3D Blast Radius
scene (S06) will consume these queries; it is not part of S03.

## Rule: declared is not reachable

Every graph answer carries `"evidence": "declared_in_sbom"` and
`"reachability": "not_assessed"`. A component appearing on a subject or on a
path means an SBOM lists it. It is never presented as reachable, executed or
exploitable; that needs runtime or code evidence Repocheck does not have yet.
The web client refuses any graph answer without these two labels.

## Queries

All queries use **current** SBOM readings only (superseded readings stay
history) and are organisation-scoped; another tenant's ids answer `404`.

| Route | Answers | Bounds |
|---|---|---|
| `GET /api/v1/components/{id}/impact` with optional `projectId` and `sbomId` | which subjects (artifact digest or repository commit, with repository and project) declare this exact component | 500 matching subjects, `truncated` |
| `GET /api/v1/components/search[?q=&offset=&limit=]` | components ranked by the number of subjects that declare them; optional case-insensitive substring of name or PURL (wildcards are literal) | `limit` 1–100, `q` 2–128 characters |
| `GET /api/v1/sboms/{id}/paths?to=<bom-ref>[&maxDepth=&limit=]` | declared dependency paths to one component, shortest first | depth 1–32 (default 16), 1–50 paths (default 10), 50,000 search steps |

### Impact

Subjects come from current readings; each shows its repository and project
when the subject is a repository commit. Artifact digests have no project link
yet and are counted as `unscopedSubjects`. `builds` and `deployments` remain
`null`: retained provenance is a build claim, and Collector inventory does not
establish a verified artifact-to-runtime binding.

Each subject additionally contains `buildProvenance`, a bounded metadata-only
projection of retained provenance registrations for that **exact artifact digest**.
The existing provenance read permission also applies: existing human provenance
reader roles may see it; a service needs both `sboms:read` and `provenance:read`.
Without the latter permission its state is `not_authorized`, its items are empty,
and no provenance query or coverage assessment is performed. Older web clients
may ignore this additive field; current readers accept its absence from older
servers as unknown.

The projection states are `retained` when it returns claims and `unknown` when
it cannot return any. Both carry `evidence: provenance_claims`,
`signatureTrust: not_assessed` and `execution: not_assessed`. A claim contains only
`provenanceId`, `evidenceId`, `artifactDigest`, `statementDigest`, `subjectBinding`,
`registeredAt`, `buildStartedAt` and `buildFinishedAt`. UTC times use six fractional
digits and `Z`; build times may be null. Builder names, invocation IDs, material
URIs, source contents, object keys and raw statements are never included.
`statement_subject` and the weaker `uploader_declared` binding remain distinct.
These links do not refresh signature trust or prove that a build actually ran.

One metadata-column query loads at most the newest 500 matching tenant-owned
registrations, ordered by registration time then ID. Each subject returns at
most 20 claims, and the whole response at most 500 claim entries, including
repeated artifact occurrences. `truncated` is conservative if the shared query,
subject or response budget was reached; unknown with truncation is not proof
that no claim exists. Repository-commit subjects remain unknown because no
artifact identity is inferred from a repository or material URI.

The normal component page links retained claims to their existing provenance
detail pages and displays unknown, restricted and partial coverage states.
Opening a component from an SBOM reading keeps that reading in the impact URL.
Project and SBOM filters can be used together, cleared independently, and
carried into Blast Radius. Both screens check that the API reply belongs to the
selected scope before displaying declarations. Impact uses current readings,
so a superseded reading can be opened as history from the selected SBOM link
even when its scoped impact is empty.
Runtime deployment links require a separate verified manifest-to-config producer.
Observed Docker RepoDigests, config IDs and tags cannot supply that authority;
no such join is introduced by this enrichment.

An additional [explicit runtime artifact query](runtime-artifact-links.md) can
verify caller-supplied content-digest paths from an artifact manifest/index to
one config in an exact complete inventory snapshot and list matching current
artifact SBOM metadata. This is separate from the default graph enrichment and
Nexus projections. It is not a retained binding, automatic runtime join,
platform assessment, signature decision or current-presence proof.
Its optional exact tenant-owned `componentId` filter narrows the SBOM page using
declared component occurrences; it does not infer dependency reachability.
The runtime-artifact screen exposes those exact page-bounded links in its own
content graph and structured tables, with direct canonical SBOM/component paths.
The normal component graph remains declared inventory and requires explicit
manifest review before the runtime content view can show a relationship.
Artifact rows in component impact and Blast Radius, including the graph
inspector, link to the provenance catalogue for their exact digest. Their
runtime action carries both the artifact digest and component UUID into the
Collector picker. Repository revisions offer neither artifact action. These
links select what to investigate; the runtime query still requires a selected
inventory observation, original manifest bytes and explicit proof submission.

### Paths

The local S06 consumer at `/nexus/blast/component` accepts a canonical component
UUID and optional project/SBOM selection. It displays all returned declared
occurrences, artifact/revision subject identities, registration timestamps and
canonical component/SBOM/project links. An SBOM selection filters the bounded
query before the result limit, so an older current SBOM remains selectable.
The server echoes `sbomFilter` on scoped responses, including an empty result.
Project and SBOM constraints apply together. A missing or foreign SBOM ID
answers 404. A superseded SBOM in the tenant returns an empty scoped result.
New Time Machine captures apply the same selection. Retained captures preserve
their original facts and coverage. Dependency paths are
requested for one selected occurrence, with depth sixteen and ten paths; all
truncation remains explicit. The spatial projection shows only declared
SBOM/component and actual project ownership relationships. It never links a
runtime Docker config to an artifact or SBOM on a tag or digest guess.

- Start points: the SBOM's root (`metadata.component` or SPDX `DESCRIBES`);
  without a root, components nothing else depends on (`startsFrom:
  entry_points`).
- A path never repeats a component, so cycles terminate.
- The search stops at the path limit, the depth limit or the step budget and
  reports which (`truncationReason`: `limit`, `depth`, `budget`).
- No path means the document declares none (missing edges are common, e.g.
  Syft's root declares no dependencies). It does not mean the component is
  unused.

## Performance

The queries run in PostgreSQL/SQLite using the existing indexes
(`component_occurrences (organisation_id, component_id)`, the unique
`(organisation_id, sbom_id, bom_ref)` and `component_dependencies
(organisation_id, sbom_id)`). Path search loads one SBOM's bounded graph
(≤ 100,000 edges by the ingest limits) and walks it in memory under the step
budget. Tests cover a 1,000-node chain, a 3,000-wide fan-out and a 67,600-edge
dense graph; each stops at its bound within seconds. There is no separate
graph store; one would need measured evidence first.

## Access and fallback

Reads follow SBOM read access (all user roles, services with `sboms:read`).
`REPOCHECK_SBOM_GRAPH=false` turns impact and paths off (`503
SBOM_GRAPH_DISABLED`); SBOM lists, component lists, component search and
usage stay available.
