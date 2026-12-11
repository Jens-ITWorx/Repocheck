FROM python:3.14.7-alpine3.23@sha256:218761489de417a6eb0808e264cbdd7043ec6659fe5a61898815e9848536541d AS scanner-artifact

ADD --checksum=sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f https://github.com/aquasecurity/trivy/releases/download/v0.75.0/trivy_0.75.0_Linux-64bit.tar.gz /tmp/trivy.tar.gz
RUN python - <<'PY'
import pathlib
import shutil
import tarfile

target = pathlib.Path('/opt/trivy')
target.mkdir()
with tarfile.open('/tmp/trivy.tar.gz', 'r:gz') as archive:
    for name, maximum in (('trivy', 1073741824), ('LICENSE', 65536)):
        member = archive.getmember(name)
        if not member.isfile() or not 0 < member.size <= maximum:
            raise RuntimeError('Invalid pinned scanner artifact')
        with archive.extractfile(member) as source, (target / name).open('xb') as output:
            shutil.copyfileobj(source, output)
(target / 'trivy').chmod(0o555)
PY

FROM python:3.14.7-alpine3.23@sha256:218761489de417a6eb0808e264cbdd7043ec6659fe5a61898815e9848536541d
RUN apk upgrade --no-cache
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN python -m pip install --no-cache-dir --no-deps .
COPY --from=scanner-artifact /opt/trivy /opt/trivy
# Operator-prepared offline inputs; no job installs or refreshes a database.
COPY offline-cache/ /opt/trivy-cache/
RUN python - <<'PY'
import pathlib
import shutil

root = pathlib.Path('/opt/trivy-cache')
expected = {'db/trivy.db', 'db/metadata.json', 'java-db/trivy-java.db', 'java-db/metadata.json'}
actual = {path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file()}
if actual != expected or any(path.is_symlink() for path in root.rglob('*')):
    raise RuntimeError('Only the measured offline database files are permitted')
for path in root.rglob('*'):
    path.chmod(0o555 if path.is_dir() else 0o444)
root.chmod(0o555)
config = pathlib.Path('/opt/assessment-config')
config.mkdir(mode=0o555)
for name, text in (('trivy.yaml', '{}\n'), ('secret.yaml', 'rules: []\n'), ('empty.ignore', '')):
    path = config / name
    path.write_text(text)
    path.chmod(0o444)
package = pathlib.Path('/usr/local/lib/python3.14/site-packages/repocheck_assessment')
for path in package.rglob('__pycache__'):
    shutil.rmtree(path)
PY
RUN python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.14/ensurepip \
    && addgroup -S -g 10001 vulnweave \
    && adduser -S -u 10001 -G vulnweave -h /nonexistent -H vulnweave \
    && mkdir -p /source /work /scratch \
    && chmod 0555 /source /work /scratch
USER 10001:10001
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/python", "-I", "-B", "-m", "repocheck_assessment.container_scan"]
CMD ["--profile", "/work/profile.json"]
