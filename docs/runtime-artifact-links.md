# Runtime artifact content links

The opt-in read query `POST /api/v1/collectors/{collectorId}/inventory/snapshots/{snapshotId}/artifact-links/query`
adds a content-digest link between one complete verified inventory's Docker config
identity and an exact artifact SBOM subject. Existing runtime, graph, policy and
capture schemas remain unchanged, including their `artifactBinding: unavailable`.
No content link is inferred from a tag, RepoDigest, registry URL or signature claim.

## Request and proof

The exact JSON envelope is `{schemaVersion:"runtime-artifact-link-query-v1",
artifactDigest,configDigest,manifests,limit,offset}` with optional `componentId`
(canonical UUID or null, default null). `manifests` is an ordered
array of 1–4 original UTF-8 JSON documents as strings, from the requested artifact
root to a leaf image manifest. A document is at most 1 MiB; total raw document
bytes at most 4 MiB, with an 8 MiB + 16 KiB request-envelope ceiling. Pagination
is 1–25 entries, offset 0–100,000. Digests are lowercase sha256 identities.
Clients that need the result to confirm the requested page can send
`runtime-artifact-link-query-v2` with the same proof and selectors.

When supplied, `componentId` must identify a tenant-owned component; only SBOMs
declaring that exact component are returned. The response echoes this selected ID
or null. This introduces no dependency path, reachability or exploitability claim.

`runtime-artifact-link-query-v3` supports a selected SBOM reading. It requires
one canonical `sbomId` and offset zero. It applies the same tenant, current-reading,
artifact subject and optional component filters, then restricts the result to that
exact ID. The v3 result echoes `sbomId`, `offset` and `limit` and has zero or one
SBOM with no continuation. A missing, foreign, superseded or mismatched reading
has the same empty result. A successful manifest path with no matching reading
does not establish a declaration edge. Queries v1 and v2 keep their existing
shapes.

The root's exact raw byte hash must equal `artifactDigest`. Every intermediate
index must contain exactly one descriptor for the next document's raw digest,
with matching byte size and media type. All documents must be unique, schema 2,
strict bounded JSON without duplicate keys, non-finite values or excessive depth.
Depth is at most sixteen and the whole path at most 50,000 JSON keys/values.
Only OCI image manifest/index v1 and Docker schema-2 image manifest/list media
types are supported. The leaf config descriptor must use its corresponding OCI
or Docker image-config media type and equal `configDigest`. Layer/index
descriptors are structurally checked; inline descriptor data is not supported.
Descriptor URLs, annotations and platform metadata are never fetched or projected.

The verifier proves content-hash relationships for the supplied path. It does
not download or verify config/layer bytes, establish a platform, inspect a
registry, prove that the image is currently running or establish trusted build,
source, execution, signature or SBOM accuracy. A valid selected index path is not
a claim about every architecture in that index. Normative source formats are the
[OCI image manifest](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md)
and [OCI image index](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-index.md).

## Read semantics

Only existing human Collector read roles may query. Normal current human session
resolution, tenant/host ownership and POST CSRF checks remain authoritative.
Agents, CI, integrations and Collector credentials gain no scope. The referenced
complete snapshot must pass its existing raw/event/receipt integrity checks and
contain the exact config identity. Missing, foreign, incomplete, corrupted or
retired snapshots do not become a guessed or current replacement.

`runtime-artifact-link-result-v1` returns organisation, Collector and snapshot
identity, original snapshot digest/observation/receipt times, artifact/config
digests, the verified ordered digest/media-type/size path, the number of observed
workloads referencing that config and a page of current tenant-owned artifact
SBOM projections with that exact root subject. Each SBOM entry contains only its
ID/evidence ID, format/adapter, component count and registration time; names,
paths, provenance bodies and proof JSON are not echoed. `nextOffset` is explicit.
The v2 query returns `runtime-artifact-link-result-v2` with the applied `offset`
and `limit`, including for empty and final pages. The browser requires both to
match before displaying the SBOM table or graph. The API accepts v1 queries
with their existing response shape. Unfiltered offline proof files use v1.
When updating the services separately, deploy the API before the new web build.
An empty page means no matching current projection at query time, not absence of
software, vulnerabilities, risk or historical evidence. Offset pages are not an
atomic multi-request snapshot.

Authority is `verified_content_digest_path`; `runtimePresence` is
`collector_reported_at_snapshot`, `sbomEvidence` is `declared_in_sbom`,
`reachability` is `not_assessed`, `overallClean` is null and signature/source/test
trust is `not_assessed`. The supplied proof is not retained; there is no stable
binding ID, audit claim, raw pin, automatic future join or Time Machine capture.
Re-query requires the original proof. All success and error responses are
`Cache-Control: no-store`. The query writes no domain rows and performs no
network/object-store/registry/Docker/model operation.

## Offline request preparation

With the installed API environment, prepare a reviewable request file:

```text
python -m repocheck_api.runtime.artifact_links --artifact-digest sha256:<root-hex> --config-digest sha256:<config-hex> --manifest index.json --manifest image-manifest.json --output runtime-artifact-query.json
```

For a leaf artifact, supply one `--manifest`. Optional `--component-id <UUID>`
limits the query to that declared component. Use `--limit` and the returned
`nextOffset` as `--offset` to prepare a new request for another page. The
optional `--sbom-id <UUID>` emits an exact v3 request and requires offset zero.
For a scoped CLI export with that ID, the observation wrapper uses v2.
Files retain their original UTF-8 bytes. Reformatting may change the expected
digest. The command
accepts regular input files and validates the path before publishing the output.
It writes and flushes a private temporary file in the destination directory,
then atomically links it to a new output name. Use a private directory on a
filesystem that supports hard links. POSIX creation mode is 0600. Windows
inherits directory ACLs. If the process is stopped during preparation, a
`.vulnweave-proof-*` temporary file may remain there. The utility does not
authenticate, upload, fetch from registries or claim live acceptance. Send the
file through an already authorized human API client with its normal session and
CSRF protections. Never paste session credentials into command arguments.

For a browser file bound to a particular observation, add all four selectors
from the proof workspace: `--organisation-id UUID --collector-id UUID
--snapshot-id UUID --inventory-manifest-digest sha256:<hex>`. This produces
the same format as **Download proof for this observation**. The CLI checks the
selector formats and the manifest path offline. The browser compares the
selectors with the admitted observation before loading any proof bytes.

In the artifact workspace for the selected snapshot and configuration, choose
**Import an offline proof request** before adding any manifest files. This accepts
the compact canonical CLI export for the exact configuration and, when selected
by the link, the exact component. It loads the original document bytes into the
same local review controls as separate files. An exact SBOM file restores its
reading, artifact and optional component in the local controls until the proof
is discarded. A file with a different SBOM ID is refused on an exact proof link.
Click **Review proof** and then **Query matching SBOMs** or **Query selected SBOM**
to submit. The browser starts at its normal first page.
Existing session, scope and proof checks apply.

After a successful query, **Download proof for this observation** writes a
browser import file with the exact organisation, Collector, snapshot and
inventory manifest digest alongside the reviewed manifest bytes and selectors.
The browser checks those identities against the admitted observation before
loading the files. **Download proof request** exports the existing API request
format for use with the CLI workflow or another authorised API client.
**Open proof scope in a new
tab** opens the verified Collector, snapshot, inventory manifest digest,
configuration, artifact and optional component and SBOM selection. Import the downloaded
file there to review and run the query again. Opening a proof scope carries no
proof bytes and does not submit a query. Neither file contains a server result
or session credentials.

The ordinary web proxy permits exactly this POST query with the same envelope
budget and existing human session, same-origin and CSRF controls. GET, alternate
suffixes, registry-fetch and retention/write operations are not added. The
ordinary proxy's bounded response and timeout behavior remain in effect.
Its same-origin URL is `/api/browse/collectors/{collectorId}/inventory/snapshots/{snapshotId}/artifact-links/query`.

## Human workspace and explicit graph

An artifact SBOM, a provenance statement, a retained release decision or a
Security Passport can open the Collector directory with its exact artifact
digest selected. A successful content proof links back to the current release
readiness and the Passport list for each manifest in the verified path. Each view keeps
its own read and evidence rules. Host and snapshot navigation keep that digest. The proof
workspace then fixes the expected root to the selected digest and refuses
prepared imports for any other root. The operator still selects a complete
observation and submits original manifest bytes for server validation.

Each verified complete inventory image and workload links to
`/runtime/{collectorId}/artifacts?snapshotId=...&configDigest=...&manifestDigest=...`.
The manifest digest comes from the admitted inventory summary and the workspace
checks it when reading that snapshot.
The runtime Findings list links to the same workspace using the complete
snapshot already matched to the returned workload observations. Its Finding
and scan links remain independently available. Inventory change events link to
their previous and resulting complete snapshots. Image events offer a proof
link only on sides where the event recorded the configuration: after appearance,
before disappearance, and on both sides of a change.
The event list supplies the resulting inventory digest and the previous digest
when the previous complete snapshot is available for that same host. The proof
workspace checks the selected digest against the inventory it reads. An older
response with only snapshot IDs still opens the corresponding observation.
Runtime Nexus offers a proof action and a focused inventory link for an observed
configuration in the entity table and the graph inspector. Both carry the exact
configuration and manifest digest of the host's selected complete snapshot,
including an explicitly pinned historical snapshot. The runtime Findings action
also carries the matched inventory digest.
Workload selections in Runtime Constellation and Runtime Blast Radius offer
the same actions through the workload's recorded image configuration. The
workload tables use the same snapshot-bound destination.
Opening Nexus from a fixed complete inventory carries the expected manifest in the
browser snapshot selector. The detailed and overview readers both check it before
rendering a scene. Existing ID-only links still work, and the API and capture
selectors continue to use snapshot IDs.
Inventory configuration cards and the proof workspace can open Runtime Nexus
focused on the exact observed configuration. The link pins the complete
snapshot and its manifest. The proof workspace opens the graph in a new tab
so files under review stay available in the current tab.
When opening Nexus from proof, the link also carries the selected artifact
digest, component ID and SBOM ID when present. The detailed or overview scene
offers a return link only if it admits the same pinned observation and configuration.
These selectors stay in the browser URL. The API request and capture selector
use the existing scene scope. Returning reopens the proof inputs for review
and submission.
Workload cards in complete inventory open the same pinned graph focused on
the observed container.
Scan detail links back to the exact inventory, graph and proof workspace for
its verified observation. The originating job link requires the job to match
the stored runtime scan provenance and the accepted scan ID.
Opening a scan from the completed-scan list carries its page position. The
return link uses the scan's verified observation and asks for its current
page by scan ID. The server resolves the position and returns the page from
one bounded read, so new completions can move the scan without losing it.
If the scan is unavailable in the bounded list, the operator can open its
first page for the same observation.
The job detail opens the inventory, focused Runtime Nexus and proof workspace
for the observation recorded when the job was requested. These links pin the
snapshot, its inventory manifest and the Docker configuration. The proof
workspace still requires original artifact manifest bytes from the operator.
In Time Machine, the graph and configuration tables link to the inventory and
artifact proof workspace for the same captured configuration. Workload actions
follow the captured image configuration. These links require a matching
inventory source reference and manifest digest. The capture stays readable
when the source cannot be opened. The destination applies the
snapshot's usual availability and integrity checks. Reviewing proof is an
explicit action in the workspace and does not modify the capture.
Component and component-Blast-Radius pages also carry an optional exact component
selection through the Collector list and host/image picker. The proof workspace
keeps a component selected by the link fixed for both manual review and import.
When the link has no component selection, the component field is editable. These
are navigation contexts, not proven runtime relationships. Duplicate/malformed UUID/digest
selectors are refused, including trailing control characters; none are silently
trimmed into another URL selection.

Back to inventory keeps the selected snapshot, configuration and component
from the original link. Once the exact inventory is verified, the return link
also carries its manifest digest, including when the incoming link used only
the snapshot ID. **Open verified inventory configuration** on the result
carries the admitted artifact digest and component as well. Graph links use the admitted result's artifact digest,
component and inventory manifest digest. The Collector graph node opens the
complete snapshot and the configuration node focuses the exact observed
configuration in that snapshot. Returning from there to the proof workspace
keeps these selections. An absent configuration is shown as absent from that exact snapshot.
Browsing all configurations keeps the snapshot and component selection.
Paging through workloads or image configurations pins the current snapshot and
its manifest digest. Paging through snapshot history or observed changes keeps
the inventory in its existing mode, whether following the latest complete
enumeration or viewing a fixed snapshot.
The last supported inventory page keeps its rows visible when the API identifies
more observations beyond the offset limit. The browser offers a previous page
and does not request an offset beyond that limit.

If the raw inventory for that snapshot has been verified as retired, the
workspace links to the retained normalized history of the same snapshot. The
host workspace reads that exact snapshot independently of its current status.
The requested configuration filters the retained image and workload identities.
Opening the full retained inventory removes that filter and keeps the snapshot
and its verified manifest digest.
Only the explicit inventory retirement response selects normalized history.
Unverified or corrupt inventory remains an error. Proof submission stops for
retired snapshots.

The screen reads the exact Collector/snapshot/config first and shows their full
identities, the inventory manifest SHA-256 and both UTC timestamps. It then
accepts 1–4 local original JSON files with explicit ordering controls. Review hashes bytes
locally; the separate query action sends those exact texts through the existing
session/CSRF proxy. No local parsing result becomes a verified content path.
For separately selected files, enter the expected artifact digest when known.
With the field empty, **Use first file’s SHA-256** fills it from the exact bytes
of the first manifest. Review and submission remain separate actions.
Response admission checks the organisation, Collector, snapshot hash/times,
config, observed workload count, reviewed manifest digests/media/sizes, selected
component, fixed trust limitations and exact SBOM page. Unknown/extra/malformed
fields, duplicate SBOM IDs or a mismatched echo refuse the result.

Files/review/results stay in tab memory. Editing clears the intent synchronously;
pending operations are fenced by a busy latch, cancellation and current scope.
Session, organisation, actor, role and snapshot changes discard prior state.
Graph focus changes alone preserve the current proof. The operator can cancel
a pending SBOM request and retain the reviewed bytes. A reply arriving after
cancellation is discarded. Failures and cancellation keep the previous result
and graph hidden. The operator can retry the requested page or re-query the
last verified page. Both actions require a newly verified result before the table or
graph returns.
During a query, keyboard focus moves to the query status and stays near the
retry controls if the request fails. On success, focus moves to the result
heading and its page summary if the operator still has the status focused.

The graph renders only the verified path and the currently loaded SBOM page:
Collector→observed config (`contains`), parent manifest→child/config (`content_ref`),
SBOM→artifact (`describes`), and selected component→matching SBOM (`declared_in`).
Artifact nodes use their exact SHA-256 identity; observed config nodes retain the
Collector/config namespace. An unreturned component match creates no declaration
edge. Page bounds remain partial, risk stays null, and platform/runtime/signature/
source/test/reachability/retention limitations remain visible. The structured
entity and relationship tables page through the loaded projection, with up to
50 rows per table. Relationship rows render when their table is expanded.
Selecting an entity or relationship endpoint with the table controls focuses
the inspector and updates the local URL with the verified SBOM page. The main
query action uses that page, and a separate action can open the first page.
Discarding the proof or editing its artifact or component clears the graph
selection and page hint. The tables
and canonical links remain usable without WebGL or with reduced motion.
No new capture or automatic global/retained join is added.

Each manifest in the verified path links to its provenance and SBOM catalogues,
release readiness and Security Passports using that manifest's exact digest.
These views use their ordinary read permissions and
can differ from the query's observation- and component-scoped result.
Any returned provenance statement has its own trust state. SBOM nodes link
to the exact reading with its artifact digest and evidence ID, and to the evidence metadata
named by the query result. When the query selected a component, each matching
SBOM also links to the declared paths view pinned to that component and SBOM.
These links work from the graph inspector and the structured entity table.
Starting from an artifact SBOM or an artifact occurrence in component impact or
Blast Radius carries the exact reading through the Collector, inventory and
proof workspace. The proof link and either download preserve the selected
reading. The observation-bound file also verifies the destination inventory
identity before making the original document bytes available. A referenced
manifest opens its own artifact scope because the parent reading names a
different subject digest.
Detail links from the result and graph open their exact destination in a new
tab. The reviewed files, current page and selected graph entity stay in the
original tab. The destination receives its navigation selectors and uses its
normal read checks.
The observed configuration also links to completed scans from that exact
inventory snapshot and configuration. The scan list verifies the pinned
inventory digest, the original scan provenance and the originating job's
recorded scan ID. Reused scans and scans from another observation do not
appear in that list.
Returning from a completed scan opens the page containing that scan and restores
the selected artifact, component and SBOM reading, if present. The selection
travels as navigation context. The scan's original observation supplies the
Collector, snapshot, configuration and inventory manifest pins.
The result can open the graph directly on the observed configuration, selected
component, a manifest digest or an SBOM ID. This selects a node on the loaded
page and keeps the reviewed files and query result in the current tab. Graph
focus updates the current URL locally. With an SBOM node focused, **Open proof
scope in a new tab** and the proof downloads carry that exact reading ID,
including when it was selected from a later catalogue page. The new tab
queries the pinned reading after review and explicit submission. It restores
focus only if the reading remains current and matches the verified scope.
For other nodes, the link carries the focused entity and its verified page
offset. Older SBOM links that specify a page still identify a missing selection
when the reading has moved. The operator can start again at the first page or
clear the selection while keeping the current proof.

After the server verifies a path containing referenced manifests, each referenced
manifest can start its own SBOM query. **Download proof starting here** exports
the original bytes from that manifest through the configuration-bearing leaf.
The result list and graph open a new tab pinned to the referenced digest, the
same observation and any selected component. Import, review and submit the
shorter proof there. The original result stays in its tab and never supplies
SBOM rows or a query decision for the referenced digest.
