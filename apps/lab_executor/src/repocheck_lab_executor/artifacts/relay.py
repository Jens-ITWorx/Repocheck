"""One bounded raw HTTP exchange with the fixed, sandbox-local candidate service.

This candidate-side bridge transports untrusted HTTP data, never observations.
No arguments, environment configuration, URLs or candidate-chosen targets exist.
"""

import base64
import binascii
import http.client
import io
import json
import re
import socket
import sys
import time

MAX_FRAME = 65536
MAX_REQUEST = 49152
MAX_BODY = 32768
MAX_HEADERS = 32768
MAX_WIRE = 131072


class BudgetError(Exception):
    pass


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def decode(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]*", value) is None:
        raise ValueError("Invalid encoding")
    raw = base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
    )
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise ValueError("Noncanonical encoding")
    return raw


class DeadlineSocketReader(io.RawIOBase):
    """Refresh the *remaining* deadline for every underlying receive."""

    def __init__(self, connection, deadline):
        super().__init__()
        self.connection = connection
        self.deadline = deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.connection.settimeout(remaining)
        return self.connection.recv_into(buffer)


class BoundedReader:
    """Bound all status/header/chunk/trailer reads, including interim responses."""

    def __init__(self, raw, connection, deadline):
        self.raw = raw
        self.connection = connection
        self.deadline = deadline
        self.used = 0
        self.limit = MAX_HEADERS

    def _read(self, size, line=False):
        remaining = self.limit - self.used
        if remaining <= 0:
            raise BudgetError
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        self.connection.settimeout(seconds)
        amount = remaining + 1 if size < 0 else min(size, remaining + 1)
        data = self.raw.readline(amount) if line else self.raw.read(amount)
        self.used += len(data)
        if self.used > self.limit:
            raise BudgetError
        return data

    def read(self, size=-1):
        return self._read(size)

    def flush(self):
        # HTTPResponse.close() flushes its file object; without this an
        # over-budget response surfaced AttributeError instead of its code.
        pass

    def readline(self, size=-1):
        return self._read(size, line=True)

    def close(self):
        self.raw.close()


class BoundedSocket:
    def __init__(self, connection, deadline):
        raw = io.BufferedReader(DeadlineSocketReader(connection, deadline))
        self.reader = BoundedReader(raw, connection, deadline)

    def makefile(self, *_args, **_kwargs):
        return self.reader


def exchange(frame):
    sequence = frame.get("sequence") if type(frame) is dict else None
    if type(sequence) is not int or not 1 <= sequence <= 255:
        sequence = 0
    result = {
        "schemaVersion": "lab-http-response-v1",
        "sequence": sequence,
        "status": None,
        "headers": [],
        "bodyBase64": "",
        "errorCode": "LAB_HTTP_INVALID",
    }
    try:
        if (
            type(frame) is not dict
            or set(frame) != {"schemaVersion", "sequence", "requestBase64"}
            or frame["schemaVersion"] != "lab-http-request-v1"
            or sequence == 0
        ):
            return result
        request = decode(frame["requestBase64"])
        if not request or len(request) > MAX_REQUEST:
            raise BudgetError
        deadline = time.monotonic() + 2
        with socket.create_connection(("127.0.0.1", 8080), timeout=2) as connection:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            connection.sendall(request)
            bridge = BoundedSocket(connection, deadline)
            # BoundedSocket provides the one method HTTPResponse uses.
            response = http.client.HTTPResponse(bridge)  # type: ignore[arg-type]
            try:
                response.begin()
                headers = [[key, value] for key, value in response.getheaders()]
                if len(headers) > 100 or len(canonical(headers)) > MAX_HEADERS:
                    raise BudgetError
                if response.length is not None and response.length > MAX_BODY:
                    raise BudgetError
                bridge.reader.limit = MAX_WIRE
                body = response.read(MAX_BODY + 1)
                if len(body) > MAX_BODY:
                    raise BudgetError
                if response.length is not None and response.length != 0:
                    raise http.client.IncompleteRead(body)
                result.update(
                    status=response.status,
                    headers=headers,
                    bodyBase64=base64.urlsafe_b64encode(body)
                    .rstrip(b"=")
                    .decode("ascii"),
                    errorCode=None,
                )
                if len(canonical(result)) + 1 > MAX_FRAME:
                    raise BudgetError
            finally:
                response.close()
    except BudgetError:
        result.update(
            status=None, headers=[], bodyBase64="", errorCode="LAB_HTTP_BUDGET"
        )
    except OSError, TimeoutError:
        result.update(
            status=None, headers=[], bodyBase64="", errorCode="LAB_HTTP_UNAVAILABLE"
        )
    except ValueError, TypeError, KeyError, binascii.Error, http.client.HTTPException:
        result.update(
            status=None, headers=[], bodyBase64="", errorCode="LAB_HTTP_INVALID"
        )
    return result


def main():
    try:
        raw = sys.stdin.buffer.readline(MAX_FRAME + 1)
        if not raw.endswith(b"\n") or len(raw) > MAX_FRAME:
            frame = None
        else:
            frame = json.loads(raw, object_pairs_hook=unique_object)
        result = exchange(frame)
    except ValueError, UnicodeError, TypeError, RecursionError:
        result = exchange(None)
    sys.stdout.buffer.write(canonical(result) + b"\n")
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
