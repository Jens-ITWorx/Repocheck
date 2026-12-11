"""Local text embeddings for Repocheck semantic lesson search (L02).

A small internal HTTP service: the model and tokenizer are baked into the image
and pinned by digest, nothing is downloaded at runtime, and text never leaves
the host. One endpoint:

    POST /v1/embed  {"schemaVersion": "embed-request-v1", "texts": [...]}
    ->  {"schemaVersion": "embed-response-v1", "model": ..., "dimensions": 384,
         "vectors": [[...], ...]}

Vectors are the [CLS] hidden state, L2-normalised (the BGE recipe), so a dot
product is the cosine similarity. Bounded input: at most 32 texts of 4,000
characters per call, 512 tokens per text. Optional bearer token from
``EMBEDDER_TOKEN_FILE``.
"""

from __future__ import annotations

import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

MODEL_ID = "bge-small-en-v1.5@ea104dac-q8"
MODEL_DIR = Path(os.environ.get("EMBEDDER_MODEL_DIR", "/opt/model"))
MAX_TEXTS = 32
MAX_CHARS = 4000
MAX_TOKENS = 512
MAX_BODY = 256 * 1024


class Model:
    def __init__(self, directory: Path) -> None:
        self.tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.tokenizer.enable_truncation(MAX_TOKENS)
        self.tokenizer.enable_padding()
        options = ort.SessionOptions()
        options.intra_op_num_threads = int(os.environ.get("EMBEDDER_THREADS", "2"))
        self.session = ort.InferenceSession(
            str(directory / "model_quantized.onnx"),
            sess_options=options,
            providers=["CPUExecutionProvider"],
        )
        self.inputs = {item.name for item in self.session.get_inputs()}
        self.lock = threading.Lock()
        self.dimensions = len(self.embed(["dimension probe"])[0])

    def embed(self, texts: list[str]) -> list[list[float]]:
        encoded = self.tokenizer.encode_batch(texts)
        feed = {
            "input_ids": np.array([item.ids for item in encoded], dtype=np.int64),
            "attention_mask": np.array(
                [item.attention_mask for item in encoded], dtype=np.int64
            ),
            "token_type_ids": np.array(
                [item.type_ids for item in encoded], dtype=np.int64
            ),
        }
        with self.lock:
            hidden = self.session.run(
                None, {key: value for key, value in feed.items() if key in self.inputs}
            )[0]
        cls = hidden[:, 0, :]
        norms = np.linalg.norm(cls, axis=1, keepdims=True)
        normalised = cls / np.maximum(norms, 1e-12)
        return [[round(float(value), 6) for value in row] for row in normalised]


def _token() -> bytes | None:
    path = os.environ.get("EMBEDDER_TOKEN_FILE")
    return Path(path).read_bytes().strip() if path else None


class Handler(BaseHTTPRequestHandler):
    model: Model
    token: bytes | None
    server_version = "vulnweave-embedder"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Request lines only; never bodies (lesson text is not logged).
        print(f"{self.address_string()} {format % args}", flush=True)

    def _send(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send(
                200,
                {
                    "status": "ok",
                    "model": MODEL_ID,
                    "dimensions": self.model.dimensions,
                },
            )
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/v1/embed":
            return self._send(404, {"error": "not_found"})
        if self.token is not None:
            supplied = (
                self.headers.get("Authorization", "").removeprefix("Bearer ").encode()
            )
            if not hmac.compare_digest(supplied, self.token):
                return self._send(401, {"error": "unauthorized"})
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or not 0 < int(length) <= MAX_BODY:
            return self._send(400, {"error": "invalid_request"})
        try:
            request = json.loads(self.rfile.read(int(length)))
        except ValueError:
            return self._send(400, {"error": "invalid_request"})
        texts = request.get("texts") if isinstance(request, dict) else None
        if (
            not isinstance(request, dict)
            or set(request) != {"schemaVersion", "texts"}
            or request["schemaVersion"] != "embed-request-v1"
            or not isinstance(texts, list)
            or not 1 <= len(texts) <= MAX_TEXTS
            or not all(
                isinstance(text, str) and 0 < len(text) <= MAX_CHARS for text in texts
            )
        ):
            return self._send(400, {"error": "invalid_request"})
        vectors = self.model.embed(texts)
        self._send(
            200,
            {
                "schemaVersion": "embed-response-v1",
                "model": MODEL_ID,
                "dimensions": self.model.dimensions,
                "vectors": vectors,
            },
        )


def main() -> None:
    Handler.model = Model(MODEL_DIR)
    Handler.token = _token()
    port = int(os.environ.get("EMBEDDER_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104
    print(
        f"embedder {MODEL_ID} ({Handler.model.dimensions} dims) on :{port}", flush=True
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
