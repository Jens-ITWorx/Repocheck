FROM python:3.14.7-alpine3.23@sha256:218761489de417a6eb0808e264cbdd7043ec6659fe5a61898815e9848536541d AS scanner-artifact

# Existing approved Trivy release/source pin. Download is build-time only;
# runtime jobs never install software, refresh databases or pull images.
ADD --checksum=sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f https://github.com/aquasecurity/trivy/releases/download/v0.75.0/trivy_0.75.0_Linux-64bit.tar.gz /tmp/trivy.tar.gz
RUN python - <<'PY'
import pathlib
import shutil
import tarfile

destination = pathlib.Path('/opt/scanner')
destination.mkdir()
with tarfile.open('/tmp/trivy.tar.gz', 'r:gz') as archive:
    for name, maximum in (('trivy', 1024 * 1024 * 1024), ('LICENSE', 65536)):
        member = archive.getmember(name)
        if not member.isfile() or not 0 < member.size <= maximum:
            raise SystemExit('Invalid pinned scanner archive')
        source = archive.extractfile(member)
        if source is None:
            raise SystemExit('Invalid pinned scanner archive')
        with source, (destination / name).open('xb') as target:
            shutil.copyfileobj(source, target, length=1024 * 1024)
(destination / 'trivy').chmod(0o755)
(destination / 'LICENSE').chmod(0o644)
PY

FROM python:3.14.7-alpine3.23@sha256:218761489de417a6eb0808e264cbdd7043ec6659fe5a61898815e9848536541d

# Apply security updates from this supported Alpine branch before packaging.
RUN apk upgrade --no-cache

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN python -m pip install --no-cache-dir .
COPY --from=scanner-artifact /opt/scanner/trivy /usr/local/bin/trivy
COPY --from=scanner-artifact /opt/scanner/LICENSE /usr/share/licenses/trivy/LICENSE

# Package installers and their vendored dependencies are not runtime services.
RUN python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.14/ensurepip

RUN addgroup -S -g 10001 vulnweave \
    && adduser -S -u 10001 -G vulnweave -h /nonexistent -H vulnweave \
    && mkdir -p /var/lib/vulnweave/collector \
    && chown 10001:10001 /var/lib/vulnweave/collector \
    && chmod 0700 /var/lib/vulnweave/collector

USER 10001:10001

CMD ["python", "-m", "repocheck_collector.main", "run"]
