# Provenance fixtures

Real, unmodified output of Docker BuildKit v0.34.0 (buildx v0.36.1-desktop.1)
on 2026-10-24. Nothing in these files is signed; DSSE envelopes used in tests
wrap these statements unchanged and carry no verified signature (E02).

| File | Command | Subject |
|---|---|---|
| `buildkit-files-slsa-v1.json` | `docker buildx build --provenance=mode=max,version=v1 --sbom=false --output type=local` on `FROM scratch` + `COPY hello.txt` | file `hello.txt` |
| `buildkit-files-slsa-v0.2.json` | same with `version=v0.2` | file `hello.txt` |
| `buildkit-image-slsa-v1.json` | `--output type=oci` on `FROM alpine:3.22` + `COPY` + `RUN`; the in-toto layer of the attestation manifest | none in the statement: the attestation manifest references image manifest `sha256:7e878eb6be90d785bf847d1baabd2b7d053341d2121752f578199b7ba9d04ccd` |

Local BuildKit builds have no builder id (`runDetails.builder.id` is empty), so
these statements show what "builder unidentified" looks like.
