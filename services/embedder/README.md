# Repocheck embedder (L02)

Local text embeddings for semantic lesson search. Chosen on 2026-10-29: a
local model and pgvector, with no external processing.

| | |
|---|---|
| Model | `BAAI/bge-small-en-v1.5` (MIT), ONNX int8 export `Xenova/bge-small-en-v1.5` at revision `ea104dac`, 384 dimensions |
| Integrity | model and tokenizer downloaded at **build** time and checked by SHA-256; nothing at runtime (`HF_HUB_OFFLINE=1`) |
| Runtime | `python:3.14.7-slim-bookworm` (pinned digest; onnxruntime has no musl wheels), dependencies from `requirements.lock` with hashes, non-root `10001:10001`, works with `--read-only --cap-drop ALL` |
| API | `POST /v1/embed` with `embed-request-v1` (at most 32 texts of 4,000 characters each); `GET /healthz` |
| Privacy | text is never logged or stored; an optional bearer token is read from `EMBEDDER_TOKEN_FILE` |

Build from the repository root:

```bash
docker build -f services/embedder/Dockerfile -t vulnweave-embedder .
```

## Optional local development stack

The ordinary `compose.yaml` leaves the embedder disconnected. Opt in explicitly
with the local overlay from the repository root:

```bash
docker compose -f compose.yaml -f deploy/local/semantic.compose.yaml config --quiet
docker compose -f compose.yaml -f deploy/local/semantic.compose.yaml up --build -d
```

This is a local development composition, not a production deployment
contract. Do not combine this overlay with a production Compose project. It reuses
the existing PostgreSQL 18 data volume and major version; it does not erase,
reinitialize or change volume ownership. Back up an existing local database
before changing its image. The PostgreSQL image runs as UID/GID 70 and needs an
already compatible data-directory owner. Do not remove volumes to fix ownership.

The optional PostgreSQL Dockerfile reuses the checksum-pinned pgvector 0.8.7
source recipe while preserving the current PostgreSQL runtime library fixes and
non-root identity. The embedder uses its existing pinned model and hashed Python
dependencies. An explicit image build needs network access to download those
artifacts; running the resulting embedder has no outbound network route, no host
port, no host mount, a read-only root and bounded CPU, memory, PIDs and temporary
space. Only the API and worker join its private internal network. The existing
image health probe becomes healthy only after the model loads. No external
inference provider, provider key or production data is involved.

Both application processes receive the fixed internal embedder URL and
`REPOCHECK_SEMANTIC_SEARCH`, enabled by this explicit overlay unless set to
`false`. The normal worker refreshes active lesson embeddings every five minutes.
Until valid vectors exist, or on embedder failure, deterministic tag retrieval
remains available. Configuration and a healthy process do not prove retrieval
relevance or performance.

### Existing databases that already applied migration 0028

A fresh database sees the installed extension during migration 0028. Swapping
the image after that migration has run does **not** rerun it. The portable JSON
vectors still work. Once the API has completed its normal migrations, inspect
the **intended local development database** through its configured connection.
The default command is read-only and reports extension, column/index readiness
and pending/indexed row counts:

```bash
docker compose -f compose.yaml -f deploy/local/semantic.compose.yaml exec -T api \
  python -m repocheck_api.learning.vector_index
```

Apply explicitly, using the local database superuser configured for this
development stack:

```bash
docker compose -f compose.yaml -f deploy/local/semantic.compose.yaml exec -T api \
  python -m repocheck_api.learning.vector_index --apply
```

The repeatable operator command targets only `public.lesson_embeddings`. It
refuses other backends, unavailable extensions, non-superuser roles and
conflicting existing column/index shapes. It enables the public vector extension,
adds `vector(384)` and the HNSW cosine index idempotently, then backfills **at most
1,000 pending rows per invocation**. Repeat `--apply` until `pendingRows` is zero.
Rows for other dimensions remain portable and are reported separately. Each
selected 384-dimensional vector must contain exactly 384 finite float4-range
numbers and remain nonzero after float4 conversion; malformed data refuses the
whole batch. Stop on an error and investigate retained derived JSON rather than
deleting or silently skipping rows.

Only the additional derived vector column/index changes: portable JSON vectors,
canonical lessons, versions and retrieval histories are preserved. A transaction
mutex, lock/statement/connect timeouts and execution budget bound activation.
Concurrent normal writes may briefly wait; an invalid batch, timeout or unavailable
database rolls back its schema/data changes. Status/errors contain no connection
URL, source text or vector payload. No model is called or downloaded, and no
migration history is rewound. Do not apply this procedure to a managed or production
database as part of local setup. Source and mocked tests do not establish genuine
PostgreSQL execution or index performance.

To disable semantic requests, set `REPOCHECK_SEMANTIC_SEARCH=false` and recreate
API/worker with the same overlay; tag retrieval stays available. To remove the
optional service completely, recreate API/worker using the base composition and
stop/remove only this Compose project's `embedder` service. Do not delete data
volumes. Keep the pgvector-capable PostgreSQL image once the extension is enabled;
returning to an image without its extension files is not a supported downgrade.

## Wiring it into a deployment

This is an operator step: it adds a service and replaces the database image.
1. Add an `embedder` service built from this Dockerfile.
   - It goes on the internal network only, with no published port and no
     outbound internet.
   - Use `read_only: true`, `cap_drop: [ALL]` and about 1 GiB of memory.
2. Set `REPOCHECK_EMBEDDER_URL=http://embedder:8080` on api and worker.
   Optionally set `REPOCHECK_EMBEDDER_TOKEN_FILE` to the same secret as the
   embedder's `EMBEDDER_TOKEN_FILE`.
3. Swap PostgreSQL for the image with pgvector 0.8.7, built from the pinned
   release source, and pin that image in the deployment's Compose file.
   - Same PG 18 major version and data directory, so this is an image swap, not
     a data migration.
   - Migration 0028 detects the extension. Where pgvector is missing it creates
     only the portable table, and the API computes similarity itself; nothing
     breaks before the swap.
4. The worker embeds active lesson versions every 5 minutes. Search by meaning
   works once vectors exist.

`REPOCHECK_SEMANTIC_SEARCH=false` switches search by meaning off; tag search
keeps working.
