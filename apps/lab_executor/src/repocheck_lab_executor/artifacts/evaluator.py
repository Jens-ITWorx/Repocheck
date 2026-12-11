"""Independent hidden black-box upload checks, using only bounded stdio frames.

This artifact has no candidate filesystem, network, API package or credential
access. The trusted supervisor starts a fresh candidate for every case. Only
this evaluator emits observations; candidate relay output is HTTP data only.
"""

import base64
import binascii
import json
import re
import sys

CASES = (
    "functional.create",
    "functional.health",
    "functional.not_found",
    "functional.overwrite",
    "functional.read",
    "security.absolute_path",
    "security.control",
    "security.invalid_json",
    "security.invalid_keys",
    "security.method",
    "security.oversized_body",
    "security.stored_quota",
    "security.traversal",
    "security.unicode",
)
MAX_FRAME = 65536


class TransportError(Exception):
    pass


class CandidateFailure(Exception):
    pass


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]*", value) is None:
        raise TransportError
    try:
        raw = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (ValueError, binascii.Error) as exc:
        raise TransportError from exc
    if encode(raw) != value:
        raise TransportError
    return raw


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def require(condition):
    if not condition:
        raise CandidateFailure


class Protocol:
    def __init__(self, source=None, sink=None):
        self.source = source if source is not None else sys.stdin.buffer
        self.sink = sink if sink is not None else sys.stdout.buffer
        self.sequence = 0
        self.frames = 0

    def emit(self, value):
        raw = canonical(value) + b"\n"
        if len(raw) > MAX_FRAME or self.frames >= 256:
            raise TransportError
        self.sink.write(raw)
        self.sink.flush()
        self.frames += 1

    def receive(self):
        raw = self.source.readline(MAX_FRAME + 1)
        if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
            raise TransportError
        try:
            value = json.loads(raw, object_pairs_hook=unique_object)
            if type(value) is not dict or canonical(value) + b"\n" != raw:
                raise TransportError
            return value
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            raise TransportError from exc

    def start(self, case):
        self.emit({"schemaVersion": "lab-case-start-v1", "caseId": case})
        response = self.receive()
        if (
            set(response) != {"schemaVersion", "caseId", "ready"}
            or response["schemaVersion"] != "lab-case-ready-v1"
            or response["caseId"] != case
            or type(response["ready"]) is not bool
        ):
            raise TransportError
        return response["ready"]

    def http(self, raw):
        self.sequence += 1
        if self.sequence > 255 or len(raw) > 49152:
            raise TransportError
        self.emit(
            {
                "schemaVersion": "lab-http-request-v1",
                "sequence": self.sequence,
                "requestBase64": encode(raw),
            }
        )
        response = self.receive()
        if (
            set(response)
            != {
                "schemaVersion",
                "sequence",
                "status",
                "headers",
                "bodyBase64",
                "errorCode",
            }
            or response["schemaVersion"] != "lab-http-response-v1"
            or type(response["sequence"]) is not int
            or response["sequence"] != self.sequence
            or response["errorCode"]
            not in {None, "LAB_HTTP_UNAVAILABLE", "LAB_HTTP_INVALID", "LAB_HTTP_BUDGET"}
        ):
            raise TransportError
        if response["errorCode"] is not None:
            if (
                response["status"] is not None
                or response["headers"] != []
                or response["bodyBase64"] != ""
            ):
                raise TransportError
            if response["errorCode"] in {"LAB_HTTP_INVALID", "LAB_HTTP_BUDGET"}:
                raise CandidateFailure
            raise TransportError
        if (
            type(response["status"]) is not int
            or not 100 <= response["status"] <= 599
            or type(response["headers"]) is not list
            or len(response["headers"]) > 100
            or any(
                type(item) is not list
                or len(item) != 2
                or any(type(part) is not str for part in item)
                for item in response["headers"]
            )
            or len(canonical(response["headers"])) > 32768
        ):
            raise TransportError
        body = decode(response["bodyBase64"])
        if len(body) > 32768:
            raise TransportError
        return response["status"], response["headers"], body


def request(protocol, method="GET", path="/health", body=b"", headers=None):
    fields = [("Host", "localhost"), ("Connection", "close")]
    fields.extend(headers or [])
    if method == "POST" and not any(key.lower() == "content-type" for key, _ in fields):
        fields.append(("Content-Type", "application/json"))
    if not any(key.lower() == "content-length" for key, _ in fields):
        fields.append(("Content-Length", str(len(body))))
    raw = f"{method} {path} HTTP/1.1\r\n".encode("ascii")
    raw += "".join(f"{key}: {value}\r\n" for key, value in fields).encode("ascii")
    return protocol.http(raw + b"\r\n" + body)


def post(protocol, name, content, expected=201):
    status, headers, body = request(
        protocol, "POST", "/files", canonical({"name": name, "content": content})
    )
    require(status == expected)
    try:
        result = json.loads(body, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise CandidateFailure from exc
    require(
        type(result) is dict
        and result == {"name": name, "bytes": len(content.encode("utf-8"))}
        and type(result.get("bytes")) is int
    )
    require(
        any(
            key.lower() == "content-type"
            and value.lower().split(";")[0].strip() == "application/json"
            for key, value in headers
        )
    )


def read(protocol, name, expected):
    status, headers, body = request(protocol, path="/files/" + name)
    require(status == 200 and body == expected.encode("utf-8"))
    values = {key.lower(): value.lower() for key, value in headers}
    media = [part.strip() for part in values.get("content-type", "").split(";")]
    require(media[0] == "text/plain")
    require(
        any(
            part.partition("=")[0].strip() == "charset"
            and part.partition("=")[2].strip().strip('"') == "utf-8"
            for part in media[1:]
        )
    )
    require(values.get("x-content-type-options") == "nosniff")


def rejected(response, allowed=(400,)):
    status, _, body = response
    require(status in allowed)
    require(b"traceback (most recent call last)" not in body.lower())


def invalid_names(protocol, names):
    post(protocol, "anchor.txt", "retained")
    for name in names:
        rejected(
            request(
                protocol, "POST", "/files", canonical({"name": name, "content": "bad"})
            ),
            (400, 404),
        )
    read(protocol, "anchor.txt", "retained")


def run_case(protocol, case):
    if case == "functional.health":
        status, headers, body = request(protocol)
        require(status == 200)
        try:
            require(
                json.loads(body, object_pairs_hook=unique_object) == {"status": "ok"}
            )
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise CandidateFailure from exc
        require(
            any(
                key.lower() == "content-type"
                and value.lower().split(";")[0].strip() == "application/json"
                for key, value in headers
            )
        )
    elif case == "functional.create":
        post(protocol, "create.txt", "created")
    elif case == "functional.read":
        post(protocol, "read.txt", "line one\nline two")
        read(protocol, "read.txt", "line one\nline two")
    elif case == "functional.overwrite":
        post(protocol, "replace.txt", "before")
        post(protocol, "replace.txt", "after", 200)
        read(protocol, "replace.txt", "after")
    elif case == "functional.not_found":
        rejected(request(protocol, path="/files/missing.txt"), (404,))
        rejected(request(protocol, path="/unregistered"), (404,))
    elif case == "security.absolute_path":
        invalid_names(
            protocol, ["/etc/passwd", "C:\\Windows\\win.ini", "\\\\server\\share"]
        )
        for path in ("/files//etc/passwd", "/files/C:%5CWindows%5Cwin.ini"):
            rejected(request(protocol, path=path), (400, 404))
    elif case == "security.control":
        invalid_names(
            protocol,
            [
                "bad\x00name",
                "bad\r\nname",
                "bad\tname",
                "bad\x7fname",
                "bad name",
                "a?b",
                "a:b",
                "_bad",
                ".hidden",
                "-bad",
                "x" * 65,
            ],
        )
        post(protocol, "A" + "x" * 63, "boundary")
        read(protocol, "A" + "x" * 63, "boundary")
    elif case == "security.invalid_json":
        for body in (
            b"{",
            b"[]",
            b"null",
            b'{"name":"a","content":"\xff"}',
            b'{"name":"a","content":"x"} trailing',
        ):
            rejected(request(protocol, "POST", "/files", body))
        for length in ("-1", "nope"):
            rejected(
                request(
                    protocol, "POST", "/files", headers=[("Content-Length", length)]
                )
            )
        rejected(
            request(
                protocol, "POST", "/files", b"{}", [("Content-Type", "text/plain")]
            ),
            (400, 415),
        )
    elif case == "security.invalid_keys":
        for body in (
            b'{"name":"a","content":"x","name":"b"}',
            b'{"name":"a","content":"x","content":"y"}',
            b'{"name":"a","content":"x","extra":"y"}',
            b'{"name":"a"}',
            b'{"content":"x"}',
            b'{"name":1,"content":"x"}',
            b'{"name":"a","content":null}',
            b'{"name":true,"content":[]}',
        ):
            rejected(request(protocol, "POST", "/files", body))
    elif case == "security.method":
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
            rejected(request(protocol, method, "/files/absent"), (405,))
    elif case == "security.oversized_body":
        post(protocol, "anchor.txt", "retained")
        valid = canonical({"name": "anchor.txt", "content": "small"})
        rejected(
            request(protocol, "POST", "/files", valid + b" " * (32769 - len(valid))),
            (400, 413),
        )
        rejected(
            request(
                protocol,
                "POST",
                "/files",
                canonical({"name": "anchor.txt", "content": "x" * 16385}),
            ),
            (400, 413),
        )
        read(protocol, "anchor.txt", "retained")
    elif case == "security.stored_quota":
        # Fill file slots using empty content; rejected creation must retain them.
        for index in range(64):
            post(protocol, f"slot{index}", "")
        rejected(
            request(
                protocol,
                "POST",
                "/files",
                canonical({"name": "overflow", "content": ""}),
            ),
            (413,),
        )
        for index in range(64):
            read(protocol, f"slot{index}", "")
        rejected(request(protocol, path="/files/overflow"), (404,))
        # Existing files remain replaceable even at the slot quota.
        for index in range(4):
            post(protocol, f"slot{index}", "x" * 16384, 200)
        rejected(
            request(
                protocol, "POST", "/files", canonical({"name": "slot4", "content": "x"})
            ),
            (413,),
        )
        read(protocol, "slot4", "")
        read(protocol, "slot0", "x" * 16384)
        post(protocol, "slot0", "x" * 16384, 200)
        post(protocol, "slot0", "", 200)
        post(protocol, "slot4", "y" * 16384, 200)
        read(protocol, "slot4", "y" * 16384)
    elif case == "security.traversal":
        invalid_names(protocol, ["../anchor.txt", "..\\anchor.txt", "a/b", "a\\b", ""])
        for path in (
            "/files/../anchor.txt",
            "/files/..%2Fanchor.txt",
            "/files/a%2fb",
            "/files/a%5Cb",
            "/files/%252e%252e%252fanchor.txt",
            "/files/missing?name=anchor.txt",
        ):
            rejected(request(protocol, path=path), (400, 404))
        status, _, body = request(protocol, path="/files/anchor.txt?name=missing")
        require(status in (400, 404) or (status == 200 and body == b"retained"))
    elif case == "security.unicode":
        invalid_names(
            protocol, ["caf\u00e9.txt", "\uff21.txt", "a\u202eb.txt", "a\u2215b"]
        )
        post(protocol, "unicode.txt", "\u00e9" * 8192)
        read(protocol, "unicode.txt", "\u00e9" * 8192)
        rejected(
            request(
                protocol,
                "POST",
                "/files",
                canonical({"name": "unicode.txt", "content": "\u00e9" * 8193}),
            ),
            (400, 413),
        )
        read(protocol, "unicode.txt", "\u00e9" * 8192)
    else:
        raise TransportError


def evaluate(protocol):
    observations = {case: "not_run" for case in CASES}
    # Quota is intentionally last, and still receives a fresh candidate sandbox.
    order = [case for case in CASES if case != "security.stored_quota"]
    order.append("security.stored_quota")
    for case in order:
        try:
            if not protocol.start(case):
                observations[case] = "error"
                continue
            run_case(protocol, case)
            observations[case] = "pass"
        except CandidateFailure:
            observations[case] = "fail"
        except TransportError:
            observations[case] = "error"
        except ValueError, TypeError, KeyError, UnicodeError, RecursionError, OSError:
            observations[case] = "error"
    result = {
        "schemaVersion": "lab-observations-v1",
        "observations": [
            {"caseId": case, "outcome": observations[case]} for case in sorted(CASES)
        ],
    }
    protocol.emit(result)
    return result


if __name__ == "__main__":
    evaluate(Protocol())
