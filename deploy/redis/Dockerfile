# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Retain the exact upstream Redis programs, not the upstream filesystem/history.
FROM redis:8-alpine@sha256:3811787313eba226a2ef38658c6ccb91cd5e110edc89c37767de373120a0e5a0 AS redis-binaries

FROM alpine:3.23@sha256:ff7f0c727dd796aa36787bfcd9a64bf35a6ce72a73451b3359fde849b6703d63

# The Redis binaries use musl, libssl.so.3, and libcrypto.so.3.
RUN set -eux; \
    apk add --no-cache --upgrade \
      busybox=1.37.0-r31 busybox-binsh=1.37.0-r31 ssl_client=1.37.0-r31 \
      libssl3=3.5.10-r0 libcrypto3=3.5.10-r0 zlib=1.4-r0; \
    addgroup -g 10001 redis; \
    adduser -D -H -u 10001 -G redis -s /sbin/nologin redis; \
    mkdir -p /data; \
    chown 10001:10001 /data; \
    chmod 0750 /data

COPY --from=redis-binaries --chmod=0755 /usr/local/bin/redis-server /usr/local/bin/redis-server
COPY --from=redis-binaries --chmod=0755 /usr/local/bin/redis-cli /usr/local/bin/redis-cli
COPY --chmod=0755 healthcheck.sh /usr/local/bin/redis-healthcheck

WORKDIR /data
USER 10001:10001

# Check the installed programs under the final non-root identity without network.
RUN --network=none set -eu; \
    server_version="$(redis-server --version)"; \
    case "$server_version" in 'Redis server v=8.'*) ;; *) exit 1 ;; esac; \
    cli_version="$(redis-cli --version)"; \
    case "$cli_version" in 'redis-cli 8.'*) ;; *) exit 1 ;; esac; \
    if grep -q "$(printf '\r')" /usr/local/bin/redis-healthcheck; then \
        printf '%s\n' 'Redis healthcheck must use LF line endings.' >&2; exit 1; \
    fi; \
    IFS= read -r interpreter < /usr/local/bin/redis-healthcheck; \
    test "$interpreter" = '#!/bin/sh'; \
    /bin/sh -n /usr/local/bin/redis-healthcheck; \
    probe_status=0; \
    /usr/local/bin/redis-healthcheck >/dev/null 2>&1 || probe_status=$?; \
    if [ "$probe_status" -ne 1 ]; then \
        printf '%s\n' 'Redis healthcheck must run and refuse an unavailable server.' >&2; exit 1; \
    fi

EXPOSE 6379

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 CMD ["/usr/local/bin/redis-healthcheck"]

ENTRYPOINT ["/usr/local/bin/redis-server"]
CMD ["--appendonly", "yes"]
