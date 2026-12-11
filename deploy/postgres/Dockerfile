FROM postgres:18-alpine@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873

# Upgrade the affected runtime packages without moving the pinned base.
# Exact APK versions keep the security correction reviewable; apk verifies the
# repository signatures and fails if these versions cannot be installed.
RUN apk add --no-cache --upgrade \
      brotli-libs=1.2.1-r0 \
      busybox=1.37.0-r32 busybox-binsh=1.37.0-r32 ssl_client=1.37.0-r32 \
      krb5-libs=1.22.3-r0 \
      libcurl=8.23.0-r0 \
      libxml2=2.13.9-r5 libxslt=1.1.43-r4 \
      musl=1.2.6-r3 musl-utils=1.2.6-r3

# The managed profile initializes and runs PostgreSQL as UID/GID 70. It never
# uses the entrypoint's root-only gosu branch, so omit that extra Go program.
RUN test -x /usr/local/bin/gosu \
    && rm /usr/local/bin/gosu \
    && test ! -e /usr/local/bin/gosu \
    && test "$(id -u postgres):$(id -g postgres)" = "70:70"

USER 70:70
