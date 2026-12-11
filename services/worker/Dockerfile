FROM python:3.14.7-alpine3.23@sha256:218761489de417a6eb0808e264cbdd7043ec6659fe5a61898815e9848536541d

# Apply security updates from this supported Alpine branch before packaging.
RUN apk upgrade --no-cache

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY apps/api/requirements.lock /tmp/requirements.lock
COPY apps/api/requirements-build.lock /tmp/requirements-build.lock
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/requirements.lock \
    && python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements-build.lock

COPY apps/api/pyproject.toml /app/apps/api/pyproject.toml
COPY apps/api/src /app/apps/api/src
COPY apps/api/migrations /app/apps/api/migrations
COPY services/worker/pyproject.toml /app/services/worker/pyproject.toml
COPY services/worker/src /app/services/worker/src
RUN python -m pip install --no-cache-dir --no-deps --no-build-isolation /app/apps/api \
    && python -m pip install --no-cache-dir --no-deps --no-build-isolation /app/services/worker

# Package installers and their vendored dependencies are not runtime services.
RUN python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.14/ensurepip

RUN addgroup -S -g 10001 vulnweave \
    && adduser -S -u 10001 -G vulnweave -h /nonexistent -H vulnweave

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
  CMD python -m repocheck_worker.health

CMD ["python", "-m", "repocheck_worker.main"]
