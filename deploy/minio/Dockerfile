# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build

ARG TARGETOS
ARG TARGETARCH

ENV GOTOOLCHAIN=local \
    GOWORK=off \
    GOPROXY=https://proxy.golang.org \
    GOSUMDB=sum.golang.org

WORKDIR /src

# MinIO's upstream release archive is pinned to its commit and independently
# checked by SHA-256. Build only its Go entry point; do not run upstream build
# scripts or Dockerfiles.
RUN set -eux; \
    curl --fail --location --retry 3 \
      https://github.com/minio/minio/archive/9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a.tar.gz \
      --output /tmp/minio-source.tar.gz; \
    echo '45521908307306e925c98d629e1c17d78c8b72b6ee242b1bfb1409f7d8ee5841  /tmp/minio-source.tar.gz' | sha256sum --check --status; \
    tar --extract --gzip --file=/tmp/minio-source.tar.gz --directory=/src --strip-components=1; \
    rm /tmp/minio-source.tar.gz

# Preserve the checksum-pinned upstream source while applying the reviewed
# module security updates. The committed sums remain mandatory during build.
COPY go.mod go.sum ./

RUN --mount=type=cache,target=/go/pkg/mod \
    set -eux; \
    mkdir -p /out; \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
      go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags='-s -w -buildid= -X github.com/minio/minio/cmd.Version=2025-10-15T17:29:55Z -X github.com/minio/minio/cmd.ReleaseTag=RELEASE.2025-10-15T17-29-55Z -X github.com/minio/minio/cmd.CommitID=9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a -X github.com/minio/minio/cmd.ShortCommitID=9e49d5e7a648 -X github.com/minio/minio/cmd.CopyrightYear=2025' \
      -o /out/minio .

COPY healthcheck.go /tmp/healthcheck.go

RUN set -eux; \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
      go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
      -o /out/healthcheck /tmp/healthcheck.go; \
    mkdir -p /out/data /out/tmp; \
    chmod 0750 /out/data; \
    chmod 1777 /out/tmp; \
    printf 'minio:x:10001:10001:MinIO server:/tmp:/sbin/nologin\n' > /out/passwd; \
    printf 'minio:x:10001:\n' > /out/group

FROM scratch

LABEL org.opencontainers.image.title="MinIO server" \
      org.opencontainers.image.description="MinIO built from a checksum-pinned upstream archive with locked dependency security updates" \
      org.opencontainers.image.source="https://github.com/minio/minio" \
      org.opencontainers.image.version="RELEASE.2025-10-15T17-29-55Z" \
      org.opencontainers.image.revision="9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      io.vulnweave.minio.source-archive-sha256="45521908307306e925c98d629e1c17d78c8b72b6ee242b1bfb1409f7d8ee5841"

ENV HOME=/tmp

COPY --from=build /out/minio /minio
COPY --from=build /out/healthcheck /healthcheck
COPY --from=build /src/LICENSE /LICENSE
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/passwd /etc/passwd
COPY --from=build /out/group /etc/group
COPY --from=build --chown=10001:10001 /out/data /data
COPY --from=build --chown=10001:10001 /out/tmp /tmp

USER 10001:10001

EXPOSE 9000 9001

HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=12 CMD ["/healthcheck"]

ENTRYPOINT ["/minio"]
CMD ["server", "/data", "--console-address", ":9001"]
