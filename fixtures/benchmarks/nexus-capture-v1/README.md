# Nexus capture protocol v1 compatibility fixtures

These metadata-only DTOs were exported from the real local API assembly
tests for each supported selector family: Universe, Runtime, runtime Finding
Blast Radius, component/SBOM Blast Radius, Remediation and Learning. The additive
`runtime-overview.json` uses its separately versioned structural selector and
projection, preserving the six original compatibility files unchanged.

They use an isolated SQLite database, memory evidence and controlled scanner /
inventory inputs. Capture creation, ordinary ingestion/worker records, source
binding and manifest/scope hashes use the normal application code. They are
fixed compatibility examples, not native Docker/scanner, backing-service,
hardware or live-release qualification.

Keep the full immutable manifest and its digests together. The web compatibility
test validates the protocol, exact hash identities, typed source facts, selection
and worker layout without fetching live state. A schema or projection change
must retain its version boundary and update compatibility coverage explicitly.
