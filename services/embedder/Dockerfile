# Local embedding service for semantic lesson search (L02). glibc base: the
# ONNX runtime ships no musl wheels. The model is fetched at build time from a
# pinned revision and checked by SHA-256; nothing is downloaded at runtime.
FROM python:3.14.7-slim-bookworm@sha256:82bc3c539b8813ada9d68c63b40158fa002f7f33de9bf3312a3dfdc0620dff56 AS model
ARG MODEL_BASE=https://huggingface.co/Xenova/bge-small-en-v1.5/resolve/ea104dacec62c0de699686887e3f920caeb4f3e3
RUN python - <<'PY'
import hashlib, os, urllib.request, pathlib
base = os.environ["MODEL_BASE"]
files = {
    "onnx/model_quantized.onnx": ("model_quantized.onnx", "6c9c6101a956d62dfb5e7190c538226c0c5bb9cb27b651234b6df063ee7dbfe4"),
    "tokenizer.json": ("tokenizer.json", "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66"),
}
out = pathlib.Path("/opt/model"); out.mkdir(parents=True)
for remote, (local, expected) in files.items():
    data = urllib.request.urlopen(f"{base}/{remote}", timeout=120).read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SystemExit(f"{remote}: sha256 {actual} != {expected}")
    (out / local).write_bytes(data)
PY

FROM python:3.14.7-slim-bookworm@sha256:82bc3c539b8813ada9d68c63b40158fa002f7f33de9bf3312a3dfdc0620dff56
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EMBEDDER_MODEL_DIR=/opt/model \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1
COPY services/embedder/requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/requirements.lock \
    && python -m pip uninstall --yes pip
COPY --from=model /opt/model /opt/model
COPY services/embedder/embedder.py /app/embedder.py
RUN groupadd -g 10001 vulnweave && useradd -u 10001 -g 10001 -M -d /nonexistent vulnweave
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]
ENTRYPOINT ["python", "/app/embedder.py"]
