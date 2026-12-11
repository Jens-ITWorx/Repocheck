"""Durable, purpose-scoped Lab executor protocol. No model/provider clients."""

from __future__ import annotations

import copy
import hashlib
import http.client
import os
import re
import socket
import ssl
import stat
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import executor, profile
from . import state as private_state
from .profile import LabExecutionError

PREFIX = "/api/v1/lab/executor"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
TOKEN = re.compile(r"vwle_[A-Za-z0-9_-]{43}\Z")
DEFINITIVE = frozenset(
    {
        "LAB_EXECUTION_LEASE_INVALID",
        "LAB_EXECUTION_LEASE_EXPIRED",
        "LAB_EXECUTOR_AUTHENTICATION_REQUIRED",
        "LAB_EXECUTOR_SCOPE_DENIED",
        "LAB_EXECUTOR_UNQUALIFIED",
        "LAB_EXECUTOR_REVOKED",
        "LAB_CHALLENGE_WITHDRAWN",
        "LAB_RUN_NOT_FOUND",
    }
)
HTTP_SECONDS = 15.0
MAX_BYTES = 2097152
_NETWORK_SLOT = threading.BoundedSemaphore(1)
FUNCTIONAL = (
    "functional.create",
    "functional.health",
    "functional.not_found",
    "functional.overwrite",
    "functional.read",
)
SECURITY = (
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


class ClientError(LabExecutionError):
    pass


def _error(code="LAB_CLIENT_RESPONSE_INVALID"):
    return ClientError(code)


def _uuid(value):
    return isinstance(value, str) and UUID.fullmatch(value) is not None


def _digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def _hash(value):
    return "sha256:" + hashlib.sha256(profile.canonical(value)).hexdigest()


def _timestamp(value):
    try:
        if (
            not isinstance(value, str)
            or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", value)
            is None
        ):
            raise ValueError
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError, TypeError:
        raise _error() from None


def server_url(raw: str, *, allow_loopback_http: bool = False) -> str:
    try:
        if (
            not isinstance(raw, str)
            or len(raw) > 2048
            or any(ord(c) <= 32 or ord(c) >= 127 for c in raw)
            or "\\" in raw
        ):
            raise ValueError
        parsed = urlsplit(raw)
        if (
            parsed.username is not None
            or parsed.password is not None
            or not parsed.hostname
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or parsed.port == 0
        ):
            raise ValueError
        if parsed.scheme != "https" and not (
            parsed.scheme == "http"
            and allow_loopback_http
            and parsed.hostname in {"127.0.0.1", "::1"}
        ):
            raise ValueError
        return f"{parsed.scheme}://{parsed.netloc}"
    except ValueError, TypeError:
        raise _error("LAB_CLIENT_SERVER_INVALID") from None


def request(
    server: str,
    suffix: str,
    payload: dict,
    credential: str,
    *,
    allow_loopback_http: bool = False,
) -> dict[str, Any]:
    origin = server_url(server, allow_loopback_http=allow_loopback_http)
    if (
        not isinstance(suffix, str)
        or not isinstance(payload, dict)
        or not isinstance(credential, str)
        or TOKEN.fullmatch(credential) is None
        or re.fullmatch(
            r"(?:connect|claim|runs/[0-9a-f-]{36}/(?:renew|report|fail))", suffix
        )
        is None
    ):
        raise _error("LAB_CLIENT_REQUEST_INVALID")
    raw = profile.canonical(payload)
    if len(raw) > MAX_BYTES:
        raise _error("LAB_CLIENT_REQUEST_INVALID")
    if not _NETWORK_SLOT.acquire(blocking=False):
        raise _error("LAB_CLIENT_SERVER_UNAVAILABLE")
    done = threading.Event()
    abort = threading.Event()
    holder: dict[str, Any] = {}
    result: dict[str, Any] = {}

    def work():
        connection = None
        try:
            parsed = urlsplit(origin)
            if parsed.hostname is None:
                raise _error("LAB_CLIENT_SERVER_INVALID")
            connection = (
                http.client.HTTPSConnection(
                    parsed.hostname,
                    parsed.port,
                    timeout=HTTP_SECONDS,
                    context=ssl.create_default_context(),
                )
                if parsed.scheme == "https"
                else http.client.HTTPConnection(
                    parsed.hostname, parsed.port, timeout=HTTP_SECONDS
                )
            )
            holder["connection"] = connection
            connection.request(
                "POST",
                PREFIX + "/" + suffix,
                body=raw,
                headers={
                    "Authorization": "Bearer " + credential,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            holder["socket"] = connection.sock
            if abort.is_set():
                raise _error("LAB_CLIENT_SERVER_UNAVAILABLE")
            response = connection.getresponse()
            # Retain the socket independently: Connection:close can detach it.
            value = response.read(MAX_BYTES + 1)
            if abort.is_set() or len(value) > MAX_BYTES:
                raise _error()
            content = profile.read_json(value)
            if not isinstance(content, dict):
                raise _error()
            if response.status not in {200, 201}:
                error = content.get("error")
                code = error.get("code") if isinstance(error, dict) else None
                raise _error(
                    code
                    if isinstance(code, str) and code in DEFINITIVE
                    else "LAB_CLIENT_SERVER_UNAVAILABLE"
                )
            result["value"] = content
        except ClientError as exc:
            result["error"] = exc.code
        except Exception:
            result["error"] = "LAB_CLIENT_SERVER_UNAVAILABLE"
        finally:
            if connection is not None:
                connection.close()
            done.set()
            _NETWORK_SLOT.release()

    worker = threading.Thread(target=work, name="lab-http", daemon=True)
    worker.start()
    if not done.wait(HTTP_SECONDS):
        abort.set()
        connection = holder.get("connection")
        wire = holder.get("socket") or (None if connection is None else connection.sock)
        if wire is not None:
            try:
                wire.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if connection is not None:
            connection.close()
        worker.join(0)
        # A non-abortable resolver retains the single slot; repeated retries
        # cannot accumulate background workers. A process restart may recover it.
        raise _error("LAB_CLIENT_SERVER_UNAVAILABLE")
    worker.join()
    if "error" in result:
        raise _error(result["error"])
    return result["value"]


def _local_file(path: Path) -> dict:
    if not path.is_absolute():
        raise _error("LAB_CLIENT_CONFIG_INVALID")
    descriptor = -1
    try:
        before = path.lstat()
        if (
            any(item.is_symlink() for item in (path, *path.parents))
            or not stat.S_ISREG(before.st_mode)
            or stat.S_ISLNK(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > 65536
            or os.name == "posix"
            and (before.st_uid not in {0, os.geteuid()} or before.st_mode & 0o022)
        ):
            raise ValueError
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        raw = os.read(descriptor, 65537)
        after = path.lstat()
        if (
            len(raw) > 65536
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
            or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            raise ValueError
        value = profile.read_json(raw)
        return profile.validate_local(value)
    except OSError, ValueError, TypeError:
        raise _error("LAB_CLIENT_CONFIG_INVALID") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _run_binding(value: Any, stored: dict) -> dict:
    keys = {
        "schemaVersion",
        "runId",
        "organisationId",
        "requestId",
        "mode",
        "challengeVersionId",
        "challengeManifestDigest",
        "profileId",
        "profileDigest",
        "manifestDigest",
        "candidate",
        "createdAt",
        "createdBy",
        "status",
        "attemptCount",
        "startedAt",
        "finishedAt",
        "errorCode",
        "result",
    }
    if (
        not isinstance(value, dict)
        or set(value) != keys
        or value.get("schemaVersion") != "lab-run-v1"
        or value.get("organisationId") != stored["organisationId"]
        or value.get("mode") != "provided_candidate"
        or value.get("profileId") != stored["local"]["profileId"]
        or value.get("manifestDigest") != stored["local"]["manifestDigest"]
        or value.get("profileDigest") != value.get("manifestDigest")
    ):
        raise _error()
    if (
        any(
            not _uuid(value.get(k))
            for k in ("runId", "requestId", "challengeVersionId")
        )
        or not _digest(value.get("challengeManifestDigest"))
        or value.get("status") != "leased"
        or type(value.get("attemptCount")) is not int
        or not 1 <= value["attemptCount"] <= 3
        or value.get("finishedAt") is not None
        or value.get("errorCode") is not None
        or value.get("result") is not None
    ):
        raise _error()
    _timestamp(value.get("createdAt"))
    _timestamp(value.get("startedAt"))
    actor = value.get("createdBy")
    if (
        not isinstance(actor, dict)
        or set(actor) != {"actorType", "actorId"}
        or actor["actorType"] != "user"
        or not _uuid(actor["actorId"])
    ):
        raise _error()
    candidate = value.get("candidate")
    if (
        not isinstance(candidate, dict)
        or set(candidate) != {"path", "bytes", "sha256", "candidateDigest"}
        or candidate["path"] != "app.py"
        or type(candidate["bytes"]) is not int
        or not 1 <= candidate["bytes"] <= 262144
        or not _digest(candidate["sha256"])
        or not _digest(candidate["candidateDigest"])
    ):
        raise _error()
    identity = _hash(
        {
            "schemaVersion": "lab-candidate-v1",
            "files": [
                {
                    "path": "app.py",
                    "bytes": candidate["bytes"],
                    "sha256": candidate["sha256"],
                }
            ],
        }
    )
    if identity != candidate["candidateDigest"]:
        raise _error()
    return value


def _lease(value: Any, stored: dict, *, candidate: bool) -> dict:
    expected = {
        "run",
        "attemptId",
        "attemptNonce",
        "leaseToken",
        "leaseExpiresAt",
        "runExpiresAt",
    } | ({"candidate"} if candidate else set())
    if (
        not isinstance(value, dict)
        or set(value) != expected
        or not _uuid(value["attemptId"])
        or not _uuid(value["attemptNonce"])
        or not isinstance(value["leaseToken"], str)
        or re.fullmatch(r"[A-Za-z0-9_-]{43}", value["leaseToken"]) is None
    ):
        raise _error()
    run = _run_binding(value["run"], stored)
    start = _timestamp(run["startedAt"])
    until = _timestamp(value["leaseExpiresAt"])
    end = _timestamp(value["runExpiresAt"])
    if not start < until <= end or (end - start).total_seconds() != 900:
        raise _error()
    if candidate:
        source = value["candidate"]
        if (
            not isinstance(source, dict)
            or set(source) != {"path", "contentUTF8"}
            or source["path"] != "app.py"
            or not isinstance(source["contentUTF8"], str)
        ):
            raise _error()
        raw = source["contentUTF8"].encode("utf-8")
        if (
            len(raw) != run["candidate"]["bytes"]
            or "\x00" in source["contentUTF8"]
            or "sha256:" + hashlib.sha256(raw).hexdigest() != run["candidate"]["sha256"]
        ):
            raise _error()
    return value


def _report(value: Any, stored: dict, lease: dict) -> dict:
    expected = {"schemaVersion", "attemptId", "attemptNonce", "leaseToken", "execution"}
    if (
        not isinstance(value, dict)
        or set(value) != expected
        or value["schemaVersion"] != "lab-executor-report-v1"
        or any(
            value[k] != lease[k] for k in ("attemptId", "attemptNonce", "leaseToken")
        )
    ):
        raise _error()
    receipt = value["execution"]
    run = lease["run"]
    keys = {
        "schemaVersion",
        "runId",
        "attemptId",
        "attemptNonce",
        "challengeVersionId",
        "challengeManifestDigest",
        "candidateDigest",
        "profileDigest",
        "manifestDigest",
        "qualificationId",
        "startedAt",
        "completedAt",
        "outcome",
        "observations",
    }
    if (
        not isinstance(receipt, dict)
        or set(receipt) != keys
        or receipt["schemaVersion"] != "lab-execution-receipt-v1"
        or not isinstance(receipt["outcome"], str)
        or receipt["outcome"] not in {"completed", "incomplete"}
    ):
        raise _error()
    bindings = {
        "runId": run["runId"],
        "attemptId": lease["attemptId"],
        "attemptNonce": lease["attemptNonce"],
        "challengeVersionId": run["challengeVersionId"],
        "challengeManifestDigest": run["challengeManifestDigest"],
        "candidateDigest": run["candidate"]["candidateDigest"],
        "profileDigest": run["profileDigest"],
        "manifestDigest": run["manifestDigest"],
        "qualificationId": stored["qualificationId"],
    }
    if any(receipt[k] != v for k, v in bindings.items()):
        raise _error()
    started = _timestamp(receipt["startedAt"])
    completed = _timestamp(receipt["completedAt"])
    if (
        started < _timestamp(run["startedAt"])
        or not 0 <= (completed - started).total_seconds() <= 610
        or completed > _timestamp(lease["runExpiresAt"])
    ):
        raise _error()
    observations = receipt["observations"]
    seen = []
    if not isinstance(observations, list) or len(observations) > 14:
        raise _error()
    for observation in observations:
        if (
            not isinstance(observation, dict)
            or set(observation) != {"caseId", "outcome"}
            or not isinstance(observation["caseId"], str)
            or observation["caseId"] not in FUNCTIONAL + SECURITY
            or not isinstance(observation["outcome"], str)
            or observation["outcome"] not in {"pass", "fail", "error", "not_run"}
        ):
            raise _error()
        seen.append(observation["caseId"])
    if seen != sorted(set(seen)) or len(profile.canonical(value)) > 65536:
        raise _error()
    return value


def load_state(path: Path, *, allow_loopback_http: bool = False) -> dict:
    value = private_state.read_private_json(path)
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schemaVersion",
            "server",
            "executorCredential",
            "organisationId",
            "qualificationId",
            "qualificationExpiresAt",
            "local",
            "active",
        }
        or value["schemaVersion"] != "lab-executor-state-v1"
    ):
        raise _error("LAB_CLIENT_STATE_INVALID")
    if (
        server_url(value["server"], allow_loopback_http=allow_loopback_http)
        != value["server"]
        or not isinstance(value["executorCredential"], str)
        or TOKEN.fullmatch(value["executorCredential"]) is None
        or not _uuid(value["organisationId"])
        or not _uuid(value["qualificationId"])
    ):
        raise _error("LAB_CLIENT_STATE_INVALID")
    _timestamp(value["qualificationExpiresAt"])
    if profile.validate_local(value["local"]) != value["local"]:
        raise _error("LAB_CLIENT_STATE_INVALID")
    if value["active"] is not None:
        active = value["active"]
        if not isinstance(active, dict) or set(active) != {"lease", "report"}:
            raise _error("LAB_CLIENT_STATE_INVALID")
        _lease(active["lease"], value, candidate=False)
        if active["report"] is not None:
            _report(active["report"], value, active["lease"])
    if len(profile.canonical(value)) > 65536:
        raise _error("LAB_CLIENT_STATE_INVALID")
    return value


def enroll(
    path: Path,
    config: Path,
    server: str,
    token: str,
    *,
    allow_loopback_http: bool = False,
) -> str:
    if not path.is_absolute() or path.exists():
        raise _error("LAB_CLIENT_STATE_EXISTS")
    local = _local_file(config)
    origin = server_url(server, allow_loopback_http=allow_loopback_http)
    if not isinstance(token, str) or TOKEN.fullmatch(token) is None:
        raise _error("LAB_CLIENT_CREDENTIAL_INVALID")
    ack = request(
        origin,
        "connect",
        {
            "schemaVersion": "lab-executor-connect-v1",
            "profileId": local["profileId"],
            "manifestDigest": local["manifestDigest"],
        },
        token,
        allow_loopback_http=allow_loopback_http,
    )
    if (
        set(ack)
        != {
            "schemaVersion",
            "organisationId",
            "profileId",
            "manifestDigest",
            "qualificationId",
            "qualificationExpiresAt",
        }
        or ack["schemaVersion"] != "lab-executor-connected-v1"
        or ack["profileId"] != local["profileId"]
        or ack["manifestDigest"] != local["manifestDigest"]
        or not _uuid(ack["organisationId"])
        or not _uuid(ack["qualificationId"])
    ):
        raise _error()
    _timestamp(ack["qualificationExpiresAt"])
    if _timestamp(ack["qualificationExpiresAt"]) <= datetime.now(UTC):
        raise _error()
    value = {
        "schemaVersion": "lab-executor-state-v1",
        "server": origin,
        "executorCredential": token,
        "organisationId": ack["organisationId"],
        "qualificationId": ack["qualificationId"],
        "qualificationExpiresAt": ack["qualificationExpiresAt"],
        "local": local,
        "active": None,
    }
    private_state.atomic_json(path, value)
    return ack["qualificationId"]


class LabClient:
    """Only tick/stop on the owning main thread may mutate durable state."""

    def __init__(self, path: Path, *, allow_loopback_http: bool = False):
        self.path = path
        self.allow_loopback_http = allow_loopback_http
        self.state = load_state(path, allow_loopback_http=allow_loopback_http)
        self.thread: threading.Thread | None = None
        self.done = threading.Event()
        self.cancel = threading.Event()
        self.receipt: dict | None = None
        self.failure: str | None = None
        self.recovered = False
        self.next_renew = 0.0
        self.completed = 0
        self.last_success = False

    def _save(self, value):
        if len(profile.canonical(value)) > 65536:
            raise _error("LAB_CLIENT_STATE_INVALID")
        private_state.atomic_json(self.path, value)
        self.state = value

    def _request(self, suffix, payload):
        return request(
            self.state["server"],
            suffix,
            payload,
            self.state["executorCredential"],
            allow_loopback_http=self.allow_loopback_http,
        )

    def _recover(self):
        executor.recover(self.state["local"])

    def _clear(self, *, success):
        self._recover()
        updated = copy.deepcopy(self.state)
        updated["active"] = None
        self._save(updated)
        self.completed += 1
        self.last_success = success

    def _fence(self, schema):
        lease = self.state["active"]["lease"]
        return {
            "schemaVersion": schema,
            **{key: lease[key] for key in ("attemptId", "attemptNonce", "leaseToken")},
        }

    def _fail(self, code="LAB_EXECUTION_INVALID"):
        self._recover()
        lease = self.state["active"]["lease"]
        identifier = lease["run"]["runId"]
        try:
            ack = self._request(
                "runs/" + identifier + "/fail",
                {**self._fence("lab-executor-fail-v1"), "errorCode": code},
            )
            if (
                not isinstance(ack, dict)
                or set(ack) != {"schemaVersion", "runId", "status"}
                or ack["schemaVersion"] != "lab-executor-failed-v1"
                or ack["runId"] != identifier
                or ack["status"] != "failed"
            ):
                raise _error()
        except ClientError as exc:
            if exc.code not in DEFINITIVE:
                raise
        self._clear(success=False)

    def _send(self):
        active = self.state["active"]
        report = active["report"]
        lease = active["lease"]
        identifier = lease["run"]["runId"]
        try:
            ack = self._request("runs/" + identifier + "/report", report)
            if (
                not isinstance(ack, dict)
                or set(ack)
                != {
                    "schemaVersion",
                    "runId",
                    "attemptId",
                    "resultId",
                    "receiptDigest",
                    "resultDigest",
                }
                or ack["schemaVersion"] != "lab-executor-accepted-v1"
                or ack["runId"] != identifier
                or ack["attemptId"] != lease["attemptId"]
                or not _uuid(ack["resultId"])
                or ack["receiptDigest"] != _hash(report["execution"])
                or not _digest(ack["resultDigest"])
            ):
                raise _error()
        except ClientError as exc:
            if exc.code not in DEFINITIVE:
                raise
            self._clear(success=False)
            return
        self._clear(success=True)

    def _finish(self, *, send=True):
        if self.thread is not None:
            self.thread.join()
            self.thread = None
        self._recover()
        if self.failure is not None or self.receipt is None or self.cancel.is_set():
            if send:
                self._fail(
                    "LAB_EXECUTION_TIMEOUT"
                    if self.failure == "LAB_EXECUTION_TIMEOUT"
                    else "LAB_EXECUTION_INVALID"
                )
            return
        report = {**self._fence("lab-executor-report-v1"), "execution": self.receipt}
        _report(report, self.state, self.state["active"]["lease"])
        updated = copy.deepcopy(self.state)
        updated["active"]["report"] = report
        self._save(updated)
        if send:
            self._send()

    def tick(self) -> None:
        if not self.recovered:
            self._recover()
            self.recovered = True
            if self.state["active"] is not None:
                if self.state["active"]["report"] is not None:
                    self._send()
                else:
                    self._fail()
                return
        if self.thread is not None:
            if self.done.is_set():
                self._finish()
                return
            if time.monotonic() >= self.next_renew:
                lease = self.state["active"]["lease"]
                try:
                    ack = self._request(
                        "runs/" + lease["run"]["runId"] + "/renew",
                        self._fence("lab-executor-renew-v1"),
                    )
                    if (
                        not isinstance(ack, dict)
                        or set(ack)
                        != {"schemaVersion", "leaseExpiresAt", "runExpiresAt"}
                        or ack["schemaVersion"] != "lab-executor-renewed-v1"
                        or ack["runExpiresAt"] != lease["runExpiresAt"]
                        or not _timestamp(lease["leaseExpiresAt"])
                        <= _timestamp(ack["leaseExpiresAt"])
                        <= _timestamp(lease["runExpiresAt"])
                    ):
                        raise _error()
                    updated = copy.deepcopy(self.state)
                    updated["active"]["lease"]["leaseExpiresAt"] = ack["leaseExpiresAt"]
                    self._save(updated)
                    self.next_renew = time.monotonic() + 30
                except ClientError:
                    self.cancel.set()
                    raise
            return
        if self.state["active"] is not None:
            if self.state["active"]["report"] is not None:
                self._send()
            else:
                self._fail()
            return
        ack = self._request(
            "claim",
            {
                "schemaVersion": "lab-executor-claim-v1",
                "profileId": self.state["local"]["profileId"],
                "manifestDigest": self.state["local"]["manifestDigest"],
            },
        )
        if (
            not isinstance(ack, dict)
            or set(ack) != {"schemaVersion", "lease"}
            or ack["schemaVersion"] != "lab-executor-claimed-v1"
        ):
            raise _error()
        if ack["lease"] is None:
            return
        lease = _lease(ack["lease"], self.state, candidate=True)
        updated = copy.deepcopy(self.state)
        updated["active"] = {
            "lease": {
                key: copy.deepcopy(value)
                for key, value in lease.items()
                if key != "candidate"
            },
            "report": None,
        }
        self._save(updated)
        self.done.clear()
        self.cancel.clear()
        self.receipt = None
        self.failure = None

        def execute():
            try:
                self.receipt = executor.execute(
                    self.state["local"],
                    lease,
                    cancel=self.cancel,
                    qualification_id=self.state["qualificationId"],
                )
            except LabExecutionError as exc:
                self.failure = (
                    "LAB_EXECUTION_TIMEOUT"
                    if exc.code == "LAB_EXECUTION_TIMEOUT"
                    else "LAB_EXECUTION_INVALID"
                )
            except Exception:
                self.failure = "LAB_EXECUTION_INVALID"
            finally:
                self.done.set()

        self.next_renew = time.monotonic() + 30
        self.thread = threading.Thread(
            target=execute, name="lab-execution", daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        if self.thread is None:
            return
        was_done = self.done.is_set()
        if not was_done:
            self.cancel.set()
        self.thread.join(20)
        if self.thread.is_alive():
            raise _error("LAB_CLIENT_CLEANUP_UNCONFIRMED")
        self._finish(send=False)
