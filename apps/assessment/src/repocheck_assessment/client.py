"""Durable executor protocol. Only its main loop writes enrollment/state."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import ssl
import subprocess
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from . import archive, executor, provider, workspace
from .profile import (
    ANALYZERS,
    DIGEST,
    LIMITS,
    AssessmentExecutionError,
    canonical,
    digest,
    file_digest,
    profile_digest,
    read_json,
    timestamp,
)
from .state import atomic_json, read_private_json

UUID = executor.UUID
PREFIX = "/api/v1/external-assessment-executor"
DEFINITIVE = {
    "EXTERNAL_LEASE_EXPIRED",
    "EXTERNAL_LEASE_INVALID",
    "EXTERNAL_EXECUTOR_REVOKED",
    "EXTERNAL_EXECUTOR_AUTHENTICATION_REQUIRED",
    "EXTERNAL_EXECUTOR_UNQUALIFIED",
    "EXTERNAL_PROFILE_MISMATCH",
}


class ClientError(AssessmentExecutionError):
    pass


def server_url(raw: str, *, allow_loopback_http: bool = False) -> str:
    try:
        value = urlsplit(raw)
        if (
            not isinstance(raw, str)
            or len(raw) > 2048
            or value.username is not None
            or value.password is not None
            or value.path not in {"", "/"}
            or value.query
            or value.fragment
            or not value.hostname
            or value.port == 0
            or any(ord(char) <= 32 or ord(char) >= 127 for char in raw)
        ):
            raise ValueError
        if value.scheme != "https":
            if (
                value.scheme != "http"
                or not allow_loopback_http
                or not ipaddress.ip_address(value.hostname).is_loopback
            ):
                raise ValueError
        return f"{value.scheme}://{value.netloc}"
    except ValueError, TypeError:
        raise ClientError("ASSESSMENT_SERVER_INVALID") from None


def request(
    server: str,
    suffix: str,
    payload: dict,
    credential: str,
    *,
    allow_loopback_http: bool = False,
    raw_body: bytes | None = None,
    content_type: str = "application/json",
) -> dict[str, Any]:
    server = server_url(server, allow_loopback_http=allow_loopback_http)
    if (
        re.fullmatch(r"vwae_[A-Za-z0-9_-]{43}", credential) is None
        or re.fullmatch(
            r"(?:connect|claim|jobs/[0-9a-f-]{36}/(?:resolve|renew|fail|report))",
            suffix,
        )
        is None
    ):
        raise ClientError("ASSESSMENT_CREDENTIAL_INVALID")
    body = canonical(payload) if raw_body is None else raw_body
    if len(body) > 16777216 + 32768:
        raise ClientError("ASSESSMENT_REQUEST_INVALID")
    parsed = urlsplit(server)
    host = parsed.hostname
    if host is None:
        raise ClientError("ASSESSMENT_SERVER_INVALID")
    connection = (
        http.client.HTTPSConnection(
            host,
            parsed.port,
            timeout=8,
            context=ssl.create_default_context(),
        )
        if parsed.scheme == "https"
        else http.client.HTTPConnection(host, parsed.port, timeout=8)
    )
    expired = threading.Event()
    wire = None

    def interrupt() -> None:
        expired.set()
        # getresponse() can detach connection.sock for Connection: close while
        # response.fp still owns the blocking socket. Retain that exact socket.
        current = wire if wire is not None else connection.sock
        if current is not None:
            try:
                current.shutdown(2)
            except OSError:
                pass

    watchdog = threading.Timer(12, interrupt)
    watchdog.daemon = True
    watchdog.start()
    try:
        connection.request(
            "POST",
            PREFIX + "/" + suffix,
            body=body,
            headers={
                "Authorization": "Bearer " + credential,
                "Content-Type": content_type,
                "Accept": "application/json",
            },
        )
        wire = connection.sock
        if expired.is_set():
            interrupt()
            raise ClientError("ASSESSMENT_SERVER_UNAVAILABLE")
        response = connection.getresponse()
        if expired.is_set():
            raise ClientError("ASSESSMENT_SERVER_UNAVAILABLE")
        value = response.read(1048577)
        if len(value) > 1048576 or expired.is_set():
            raise ClientError("ASSESSMENT_RESPONSE_INVALID")
        try:
            result = read_json(value)
        except AssessmentExecutionError:
            raise ClientError("ASSESSMENT_RESPONSE_INVALID") from None
        if not isinstance(result, dict):
            raise ClientError("ASSESSMENT_RESPONSE_INVALID")
        if response.status not in {200, 201}:
            error = result.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            raise ClientError(
                code
                if isinstance(code, str)
                and re.fullmatch(r"EXTERNAL_[A-Z_]{1,64}", code)
                else "ASSESSMENT_SERVER_UNAVAILABLE"
            )
        return result
    except OSError, http.client.HTTPException, ValueError, TypeError:
        raise ClientError("ASSESSMENT_SERVER_UNAVAILABLE") from None
    finally:
        watchdog.cancel()
        connection.close()


def load_state(path: Path) -> dict[str, Any]:
    raw = read_private_json(path)
    if (
        not isinstance(raw, dict)
        or set(raw)
        != {
            "schemaVersion",
            "server",
            "allowLoopbackHttp",
            "executorCredential",
            "organisationId",
            "profileId",
            "profileDigest",
            "manifestDigest",
            "qualificationId",
            "qualificationExpiresAt",
            "pending",
        }
        or raw["schemaVersion"] != "assessment-executor-state-v1"
        or type(raw["allowLoopbackHttp"]) is not bool
    ):
        raise ClientError("ASSESSMENT_STATE_INVALID")
    if (
        server_url(raw["server"], allow_loopback_http=raw["allowLoopbackHttp"])
        != raw["server"]
        or not isinstance(raw["executorCredential"], str)
        or re.fullmatch(r"vwae_[A-Za-z0-9_-]{43}", raw["executorCredential"]) is None
    ):
        raise ClientError("ASSESSMENT_STATE_INVALID")
    for key in ("organisationId", "profileId", "qualificationId"):
        if not isinstance(raw[key], str) or UUID.fullmatch(raw[key]) is None:
            raise ClientError("ASSESSMENT_STATE_INVALID")
    for key in ("profileDigest", "manifestDigest"):
        if not isinstance(raw[key], str) or DIGEST.fullmatch(raw[key]) is None:
            raise ClientError("ASSESSMENT_STATE_INVALID")
    timestamp(raw["qualificationExpiresAt"])
    if raw["pending"] is not None:
        pending = raw["pending"]
        if (
            not isinstance(pending, dict)
            or set(pending) != {"lease", "workPath", "disposition"}
            or not isinstance(pending["workPath"], str)
            or not Path(pending["workPath"]).is_absolute()
            or pending["disposition"] not in (None, "acknowledged", "rejected")
        ):
            raise ClientError("ASSESSMENT_STATE_INVALID")
        validate_lease(raw, pending["lease"])
    return raw


def _call(state, suffix: str, payload: dict, **kwargs):
    return request(
        state["server"],
        suffix,
        payload,
        state["executorCredential"],
        allow_loopback_http=state["allowLoopbackHttp"],
        **kwargs,
    )


def enroll(
    path: Path,
    profile_path: Path,
    server: str,
    credential: str,
    *,
    allow_loopback_http: bool = False,
) -> str:
    if path.exists() and load_state(path)["pending"] is not None:
        raise ClientError("ASSESSMENT_PENDING_RECOVERY_REQUIRED")
    local = executor.local_profile(profile_path)
    origin = server_url(server, allow_loopback_http=allow_loopback_http)
    ack = request(
        origin,
        "connect",
        {
            "schemaVersion": "assessment-executor-connect-v1",
            "manifestDigest": digest(local["manifest"]),
        },
        credential,
        allow_loopback_http=allow_loopback_http,
    )
    if (
        ack.get("schemaVersion") != "assessment-executor-connected-v1"
        or ack.get("manifestDigest") != digest(local["manifest"])
        or ack.get("profileDigest") != profile_digest(local["manifest"])
    ):
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    for key in ("organisationId", "profileId", "qualificationId"):
        if not isinstance(ack.get(key), str) or UUID.fullmatch(ack[key]) is None:
            raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    if timestamp(ack.get("qualificationExpiresAt")) <= datetime.now(UTC):
        raise ClientError("EXTERNAL_EXECUTOR_UNQUALIFIED")
    state = {
        "schemaVersion": "assessment-executor-state-v1",
        "server": origin,
        "allowLoopbackHttp": allow_loopback_http,
        "executorCredential": credential,
        **{
            key: ack[key]
            for key in (
                "organisationId",
                "profileId",
                "qualificationId",
                "qualificationExpiresAt",
                "manifestDigest",
                "profileDigest",
            )
        },
        "pending": None,
    }
    atomic_json(path, state)
    return ack["qualificationId"]


def validate_lease(state, value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    job, subject = value.get("job"), value.get("leasedSubject")
    if (
        not isinstance(job, dict)
        or not isinstance(subject, dict)
        or set(subject)
        != {
            "jobId",
            "attemptId",
            "profileDigest",
            "manifestDigest",
            "canonicalUrl",
            "requestedRef",
        }
    ):
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    if (
        any(
            not isinstance(value.get(key), str) or UUID.fullmatch(value[key]) is None
            for key in ("attemptId", "attemptNonce")
        )
        or value["attemptId"] != value["attemptNonce"]
        or not isinstance(value.get("leaseToken"), str)
        or re.fullmatch(r"vwal_[A-Za-z0-9_-]{43}", value["leaseToken"]) is None
        or not isinstance(job.get("jobId"), str)
        or UUID.fullmatch(job["jobId"]) is None
    ):
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    if (
        job.get("profileId") != state["profileId"]
        or job.get("profileDigest") != state["profileDigest"]
        or job.get("manifestDigest") != state["manifestDigest"]
        or subject["jobId"] != job["jobId"]
        or subject["attemptId"] != value["attemptId"]
        or subject["profileDigest"] != state["profileDigest"]
        or subject["manifestDigest"] != state["manifestDigest"]
        or subject["canonicalUrl"] != job.get("repositoryUrl")
        or subject["requestedRef"] != job.get("requestedRef")
        or job.get("status") != "leased"
    ):
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    try:
        if (
            provider.parse_repository(subject["canonicalUrl"]).canonical_url
            != subject["canonicalUrl"]
        ):
            raise ValueError
    except provider.AssessmentFetchError, ValueError, TypeError:
        raise ClientError("ASSESSMENT_RESPONSE_INVALID") from None
    timestamp(value.get("leaseExpiresAt"))
    if value.get("runExpiresAt") is not None:
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    return value


def source_identity(fetch: dict, tree_digest: str) -> dict:
    """Provider repository IDs are unique per provider instance only."""
    value = {
        "schemaVersion": "assessment-source-v1",
        "provider": "github",
        "repositoryId": fetch["repository"]["repositoryId"],
        "resolvedSha": fetch["resolvedSha"],
        "treeDigest": tree_digest,
    }
    if fetch["schemaVersion"] == "gitea-fetch-v1":
        value["provider"] = "gitea"
        value["providerOrigin"] = fetch["repository"]["origin"]
    return value


def source_document(fetch: dict, tree: dict) -> dict:
    subject = digest(source_identity(fetch, tree["treeDigest"]))
    return {
        "fetchManifest": fetch,
        "treeDigest": tree["treeDigest"],
        "treeManifestDigest": digest(tree),
        "subjectDigest": subject,
    }


def validate_bound(state, lease, ack, source):
    expected = {
        "jobId": lease["job"]["jobId"],
        "attemptId": lease["attemptId"],
        "subjectDigest": source["subjectDigest"],
        "sourceBindingDigest": digest(source),
        "profileDigest": state["profileDigest"],
        "manifestDigest": state["manifestDigest"],
    }
    if (
        not isinstance(ack, dict)
        or ack.get("schemaVersion") != "assessment-source-bound-v1"
        or any(
            ack.get(key) != expected[key]
            for key in ("jobId", "attemptId", "subjectDigest", "sourceBindingDigest")
        )
        or not isinstance(ack.get("runId"), str)
        or UUID.fullmatch(ack["runId"]) is None
        or not isinstance(ack.get("receiptId"), str)
        or UUID.fullmatch(ack["receiptId"]) is None
        or ack.get("leasedSubject") != {**expected, "runId": ack["runId"]}
    ):
        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
    timestamp(ack.get("runExpiresAt"))
    return ack


def _execution(local, bound, work: Path) -> executor.ScanExecution | None:
    report, execution = work / "report.json", work / "execution.json"
    if not report.exists() or not execution.exists():
        return None
    value = read_private_json(execution, 16384)
    subject = bound["leasedSubject"]
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schemaVersion",
            "startedAt",
            "completedAt",
            "subjectDigest",
            "sourceBindingDigest",
            "profileDigest",
            "manifestDigest",
            "scannerArtifactDigest",
            "reportSha256",
            "reportSizeBytes",
            "outcome",
            "analyzerOutcomes",
        }
        or value["schemaVersion"] != "assessment-scan-execution-v1"
        or value["outcome"] != "succeeded"
        or any(
            value[key] != subject[key]
            for key in (
                "subjectDigest",
                "sourceBindingDigest",
                "profileDigest",
                "manifestDigest",
            )
        )
        or value["scannerArtifactDigest"]
        != local["manifest"]["scanner"]["binarySha256"]
        or value["analyzerOutcomes"]
        != [{"analyzer": item, "outcome": "complete"} for item in ANALYZERS]
    ):
        raise ClientError("ASSESSMENT_REPORT_INVALID")
    if (
        timestamp(value["completedAt"]) < timestamp(value["startedAt"])
        or value["reportSha256"]
        != file_digest(report, LIMITS["maximumReportBytes"]).removeprefix("sha256:")
        or type(value["reportSizeBytes"]) is not int
        or value["reportSizeBytes"] != report.stat().st_size
    ):
        raise ClientError("ASSESSMENT_REPORT_INVALID")
    return executor.ScanExecution(report, value)


class AssessmentClient:
    def __init__(self, path: Path, profile_path: Path):
        self.path, self.local = path, executor.local_profile(profile_path)
        state = load_state(path)
        if state["manifestDigest"] != digest(self.local["manifest"]) or state[
            "profileDigest"
        ] != profile_digest(self.local["manifest"]):
            raise ClientError("ASSESSMENT_PROFILE_INVALID")
        self.thread: threading.Thread | None = None
        self.guardian: subprocess.Popen[bytes] | None = None
        self.cancel, self.done = threading.Event(), threading.Event()
        self.result: executor.ScanExecution | None = None
        self.error: str | None = None
        self.renew_at, self.completed, self.last_success = 0.0, 0, False

    def _run(self, state, lease, work):
        try:
            subject = lease["leasedSubject"]
            resolved = provider.resolve_repository(
                subject["canonicalUrl"], subject["requestedRef"], cancel=self.cancel
            )
            fetch = provider.fetch_archive(
                resolved, work / "archive.tar.gz", cancel=self.cancel
            )
            atomic_json(work / "fetch.json", fetch)
            tree = archive.extract_archive(
                work / "archive.tar.gz", work / "source", cancel=self.cancel
            )
            atomic_json(work / "tree.json", tree, 16777216)
            source = source_document(fetch, tree)
            ack = _call(
                state,
                f"jobs/{lease['job']['jobId']}/resolve",
                {
                    "schemaVersion": "assessment-source-binding-v1",
                    "attemptId": lease["attemptId"],
                    "leaseToken": lease["leaseToken"],
                    "fetchManifest": fetch,
                    "treeManifest": tree,
                },
            )
            bound = validate_bound(state, lease, ack, source)
            atomic_json(work / "source-bound.json", bound)
            self.result = executor.execute(
                self.local, bound["leasedSubject"], self.cancel, work
            )
        except provider.AssessmentFetchError:
            self.error = "EXTERNAL_SOURCE_UNAVAILABLE"
        except archive.ArchiveError:
            self.error = "EXTERNAL_SOURCE_INVALID"
        except AssessmentExecutionError:
            self.error = (
                "EXTERNAL_SCANNER_CANCELLED"
                if self.cancel.is_set()
                else "EXTERNAL_SCANNER_FAILED"
            )
        except Exception:
            self.error = "EXTERNAL_SCANNER_FAILED"
        finally:
            try:
                workspace.verify(self.local, lease["leasedSubject"], work)
                executor.cleanup_source(work)
            except Exception:
                self.error = "EXTERNAL_SCANNER_FAILED"
            self.done.set()

    def _clear(self, state, pending):
        subject, work = pending["lease"]["leasedSubject"], Path(pending["workPath"])
        if work != workspace.workspace_path(
            self.local, subject["jobId"], subject["attemptId"]
        ):
            raise ClientError("ASSESSMENT_STATE_INVALID")
        if work.exists():
            workspace.verify(self.local, subject, work)
            workspace.stop_guardian(self.local, subject, work, self.guardian)
            workspace.wait_guardian(self.local, subject, work, threading.Event())
            workspace.cleanup(self.local, subject, work)
        self.last_success = pending["disposition"] == "acknowledged"
        state["pending"] = None
        atomic_json(self.path, state)
        self.thread, self.guardian, self.result, self.error = None, None, None, None
        self.done.clear()
        self.cancel.clear()
        self.completed += 1

    def _recover_result(self, state, lease, work):
        try:
            if not (work / "source-bound.json").exists():
                return None
            fetch, tree = (
                read_private_json(work / "fetch.json"),
                read_private_json(work / "tree.json", 16777216),
            )
            bound = validate_bound(
                state,
                lease,
                read_private_json(work / "source-bound.json"),
                source_document(fetch, tree),
            )
            return _execution(self.local, bound, work)
        except (
            AssessmentExecutionError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
        ):
            # The claim and workspace ownership were verified independently.
            # Corrupt local artifacts cannot be uploaded, but must not strand
            # this lease forever before any server fence/failure is contacted.
            self.error = "EXTERNAL_SCANNER_REPORT_INVALID"
            return None

    def _upload(self, state, pending, execution):
        lease = pending["lease"]
        raw = execution.report_path.read_bytes()
        if (
            len(raw) > LIMITS["maximumReportBytes"]
            or hashlib.sha256(raw).hexdigest() != execution.manifest["reportSha256"]
        ):
            raise ClientError("ASSESSMENT_REPORT_INVALID")
        metadata = {
            "schemaVersion": "assessment-upload-v1",
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "leaseToken": lease["leaseToken"],
            "execution": execution.manifest,
        }
        boundary = "vw-assessment-" + uuid4().hex
        body = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n\r\n'.encode()
            + canonical(metadata)
            + f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="report"; filename="report.json"\r\nContent-Type: application/json\r\n\r\n'.encode()
            + raw
            + f"\r\n--{boundary}--\r\n".encode()
        )
        ack = _call(
            state,
            f"jobs/{lease['job']['jobId']}/report",
            {},
            raw_body=body,
            content_type="multipart/form-data; boundary=" + boundary,
        )
        if (
            ack.get("schemaVersion") != "assessment-accepted-v1"
            or ack.get("jobId") != lease["job"]["jobId"]
            or ack.get("attemptId") != lease["attemptId"]
            or not isinstance(ack.get("status"), str)
            or ack["status"] not in {"processing", "completed"}
            or any(
                not isinstance(ack.get(key), str) or UUID.fullmatch(ack[key]) is None
                for key in ("scanId", "evidenceId")
            )
        ):
            raise ClientError("ASSESSMENT_RESPONSE_INVALID")
        pending["disposition"] = "acknowledged"
        atomic_json(self.path, state)  # Receipt durable before removing local data.
        self._clear(state, pending)

    def tick(self):
        state = load_state(self.path)
        pending = state["pending"]
        if pending is not None:
            lease, work = pending["lease"], Path(pending["workPath"])
            if pending["disposition"] is not None:
                self._clear(state, pending)
                return
            workspace.verify(self.local, lease["leasedSubject"], work)
            if self.thread is None:
                workspace.wait_guardian(
                    self.local, lease["leasedSubject"], work, self.cancel
                )
                executor.cleanup_source(work)
            try:
                if self.thread is None or self.done.is_set():
                    result = self._recover_result(state, lease, work)
                    if result is not None:
                        self._upload(state, pending, result)
                        return
                    ack = _call(
                        state,
                        f"jobs/{lease['job']['jobId']}/fail",
                        {
                            "schemaVersion": "assessment-fail-v1",
                            "attemptId": lease["attemptId"],
                            "leaseToken": lease["leaseToken"],
                            "errorCode": self.error or "EXTERNAL_SCANNER_FAILED",
                        },
                    )
                    if (
                        ack.get("schemaVersion") != "assessment-failed-v1"
                        or ack.get("jobId") != lease["job"]["jobId"]
                        or ack.get("attemptId") != lease["attemptId"]
                    ):
                        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
                    pending["disposition"] = "rejected"
                    atomic_json(self.path, state)
                    self._clear(state, pending)
                    return
                if time.monotonic() >= self.renew_at:
                    self.renew_at = time.monotonic() + 30
                    ack = _call(
                        state,
                        f"jobs/{lease['job']['jobId']}/renew",
                        {
                            "schemaVersion": "assessment-renew-v1",
                            "attemptId": lease["attemptId"],
                            "leaseToken": lease["leaseToken"],
                        },
                    )
                    if (
                        ack.get("schemaVersion") != "assessment-renewed-v1"
                        or ack.get("cancelled") is not False
                    ):
                        raise ClientError("ASSESSMENT_RESPONSE_INVALID")
                    timestamp(ack.get("leaseExpiresAt"))
            except ClientError as exc:
                self.cancel.set()
                if exc.code in DEFINITIVE and (
                    self.thread is None or self.done.is_set()
                ):
                    pending["disposition"] = "rejected"
                    atomic_json(self.path, state)
                    self._clear(state, pending)
                raise
            return
        response = _call(
            state,
            "claim",
            {
                "schemaVersion": "assessment-claim-v1",
                "manifestDigest": state["manifestDigest"],
            },
        )
        if (
            response.get("schemaVersion") != "assessment-lease-v1"
            or response.get("renewAfterSeconds") != 30
        ):
            raise ClientError("ASSESSMENT_RESPONSE_INVALID")
        if response.get("lease") is None:
            return
        lease = validate_lease(state, response["lease"])
        work = workspace.create(self.local, lease["leasedSubject"])
        state["pending"] = {"lease": lease, "workPath": str(work), "disposition": None}
        atomic_json(self.path, state)
        self.guardian = workspace.start_guardian(
            self.local, lease["leasedSubject"], work
        )
        self.cancel.clear()
        self.done.clear()
        self.renew_at = time.monotonic() + 30
        self.thread = threading.Thread(
            target=self._run,
            args=(state, lease, work),
            name="assessment-executor",
            daemon=True,
        )
        self.thread.start()

    def stop(self):
        self.cancel.set()
        if self.thread is not None:
            self.thread.join()  # Keep the state lock until execution/cleanup ends.
        state = load_state(self.path)
        if state["pending"] is not None:
            pending = state["pending"]
            work = Path(pending["workPath"])
            if work.exists():
                workspace.verify(self.local, pending["lease"]["leasedSubject"], work)
                if self.thread is None and self.guardian is None:
                    workspace.wait_guardian(
                        self.local,
                        pending["lease"]["leasedSubject"],
                        work,
                        threading.Event(),
                    )
                executor.cleanup_source(work)
                if (work / "resources.json").exists():
                    executor.cleanup_resources(
                        self.local, pending["lease"]["leasedSubject"], work
                    )
                workspace.stop_guardian(
                    self.local, pending["lease"]["leasedSubject"], work, self.guardian
                )
