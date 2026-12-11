"""Narrow scan protocol. Only the main thread writes state or renews leases."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from .client import ClientError, request
from .runtime_scanner import (
    RuntimeScanError,
    ScanExecution,
    cleanup_execution,
    execute,
    manifest_digest,
    profile_digest,
    validate_manifest,
)
from .state import StateError, _safe_path, load_state, save_state

UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def load_profile(path: Path) -> dict[str, Any]:
    try:
        _safe_path(path)
        with path.open("rb") as source:
            raw = source.read(16385)
        if len(raw) > 16384:
            raise ValueError

        def unique(pairs):
            if len({k for k, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        value = json.loads(raw, object_pairs_hook=unique)
        if (
            not isinstance(value, dict)
            or set(value)
            != {"manifest", "binaryPath", "cacheDir", "dockerSocket", "workRoot"}
            or any(
                not isinstance(value[key], str) or not Path(value[key]).is_absolute()
                for key in ("binaryPath", "cacheDir", "dockerSocket", "workRoot")
            )
        ):
            raise ValueError
        validate_manifest(value["manifest"])
        return value
    except OSError, ValueError, RuntimeScanError, RecursionError, TypeError:
        raise ClientError("RUNTIME_SCAN_INVALID_PROFILE") from None


def _call(state: dict[str, object], suffix: str, payload: dict[str, object], **kwargs):
    server, credential, collector = (
        state.get("server"),
        state.get("scanCredential"),
        state.get("collectorId"),
    )
    if (
        not isinstance(server, str)
        or not isinstance(credential, str)
        or not isinstance(collector, str)
    ):
        raise StateError()
    return request(
        server,
        f"/api/v1/collectors/{collector}/{suffix}",
        payload,
        credential=credential,
        allow_loopback_http=state["allowLoopbackHttp"] is True,
        **kwargs,
    )


def enroll_scan(path: Path, profile_path: Path, token: str) -> str:
    state = load_state(path)
    local = load_profile(profile_path)
    if (
        state.get("inventoryProfile") != "docker-list-v1"
        or state.get("pendingScan") is not None
        or re.fullmatch(r"vwcs_[A-Za-z0-9_-]{43}", token) is None
    ):
        raise ClientError("RUNTIME_SCAN_ENROLLMENT_INVALID")
    expected_manifest, expected_profile = (
        manifest_digest(local["manifest"]),
        profile_digest(local["manifest"]),
    )
    candidate = {**state, "scanCredential": token}
    ack = _call(
        candidate,
        "scan-connect",
        {
            "schemaVersion": "runtime-scan-connect-v1",
            "hostIdentity": state["hostIdentity"],
            "credentialGeneration": state["credentialGeneration"],
            "manifestDigest": expected_manifest,
        },
    )
    if (
        ack.get("schemaVersion") != "runtime-scan-connected-v1"
        or ack.get("collectorId") != state["collectorId"]
        or ack.get("hostIdentity") != state["hostIdentity"]
        or ack.get("credentialGeneration") != state["credentialGeneration"]
        or ack.get("profileDigest") != expected_profile
        or ack.get("manifestDigest") != expected_manifest
        or any(
            not isinstance(ack.get(key), str)
            or re.fullmatch(UUID, str(ack[key])) is None
            for key in ("grantId", "profileId")
        )
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    state.update(
        {
            "scanCredential": token,
            "scanGrantId": ack["grantId"],
            "scanProfileId": ack["profileId"],
            "scanProfileDigest": expected_profile,
            "scanManifestDigest": expected_manifest,
        }
    )
    save_state(path, state)
    return str(ack["grantId"])


def _validate_lease(state: dict[str, object], value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    subject, job = value.get("leasedSubject"), value.get("job")
    if (
        not isinstance(subject, dict)
        or not isinstance(job, dict)
        or set(subject)
        != {
            "jobId",
            "attemptId",
            "runId",
            "configDigest",
            "profileDigest",
            "manifestDigest",
        }
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    if (
        job.get("collectorId") != state["collectorId"]
        or job.get("profileId") != state["scanProfileId"]
        or subject.get("profileDigest") != state["scanProfileDigest"]
        or subject.get("manifestDigest") != state["scanManifestDigest"]
        or subject.get("configDigest") != job.get("configDigest")
        or subject.get("jobId") != job.get("jobId")
        or subject.get("attemptId") != value.get("attemptId")
        or subject.get("runId") != value.get("runId")
        or value.get("attemptNonce") != value.get("attemptId")
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    if (
        not isinstance(job.get("jobId"), str)
        or re.fullmatch(UUID, job["jobId"]) is None
        or not isinstance(subject.get("configDigest"), str)
        or re.fullmatch(r"sha256:[a-f0-9]{64}", subject["configDigest"]) is None
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    for key in ("attemptId", "runId", "receiptId", "attemptNonce"):
        if (
            not isinstance(value.get(key), str)
            or re.fullmatch(UUID, value[key]) is None
        ):
            raise ClientError("COLLECTOR_RESPONSE_INVALID")
    if (
        not isinstance(value.get("leaseToken"), str)
        or re.fullmatch(r"vwl_[A-Za-z0-9_-]{43}", value["leaseToken"]) is None
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    return value


class RuntimeScanClient:
    def __init__(self, path: Path, profile_path: Path):
        self.path = path
        self.local = load_profile(profile_path)
        state = load_state(path)
        if (
            state.get("scanManifestDigest") != manifest_digest(self.local["manifest"])
            or state.get("scanProfileDigest") != profile_digest(self.local["manifest"])
            or not isinstance(state.get("scanCredential"), str)
        ):
            raise ClientError("RUNTIME_SCAN_INVALID_PROFILE")
        self.thread: threading.Thread | None = None
        self.cancellation = threading.Event()
        self.done = threading.Event()
        self.result: ScanExecution | None = None
        self.error: str | None = None
        self.renew_at = 0.0
        self.completed = 0
        self.last_success = False

    @property
    def active(self) -> bool:
        return load_state(self.path).get("pendingScan") is not None

    def _run(self, subject):
        try:
            self.result = execute(self.local, subject, self.cancellation)
        except RuntimeScanError:
            self.error = (
                "RUNTIME_SCANNER_CANCELLED"
                if self.cancellation.is_set()
                else "RUNTIME_SCANNER_FAILED"
            )
        except Exception:
            self.error = "RUNTIME_SCANNER_FAILED"
        finally:
            self.done.set()

    def _persist_result(self):
        state = load_state(self.path)
        pending = state.get("pendingScan")
        if (
            self.result is not None
            and isinstance(pending, dict)
            and pending.get("execution") is None
        ):
            pending["execution"], pending["reportPath"] = (
                self.result.manifest,
                str(self.result.report_path),
            )
            save_state(self.path, state)

    def _clear(self, state, pending):
        self.last_success = pending.get("disposition") == "acknowledged"
        report = pending.get("reportPath")
        if isinstance(report, str) and Path(report).parent.exists():
            cleanup_execution(Path(report), Path(self.local["workRoot"]))
        state.pop("pendingScan", None)
        save_state(self.path, state)
        self.thread, self.result, self.error = None, None, None
        self.done.clear()
        self.completed += 1

    def _upload(self, state, pending):
        lease, execution = pending["lease"], pending["execution"]
        path = Path(pending["reportPath"])
        try:
            _safe_path(path)
            with path.open("rb") as source:
                raw = source.read(16777217)
        except OSError:
            raise ClientError("RUNTIME_SCAN_REPORT_INVALID") from None
        if (
            not isinstance(execution, dict)
            or len(raw) > 16777216
            or len(raw) != execution.get("reportSizeBytes")
            or hashlib.sha256(raw).hexdigest() != execution.get("reportSha256")
        ):
            raise ClientError("RUNTIME_SCAN_REPORT_INVALID")
        metadata = {
            "schemaVersion": "runtime-scan-upload-v1",
            "attemptId": lease["attemptId"],
            "attemptNonce": lease["attemptNonce"],
            "leaseToken": lease["leaseToken"],
            "execution": execution,
        }
        encoded_metadata = json.dumps(
            metadata, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        if len(encoded_metadata) > 16384:
            raise ClientError("RUNTIME_SCAN_REPORT_INVALID")
        boundary = "vw-runtime-" + uuid4().hex
        body = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n\r\n'.encode()
            + encoded_metadata
            + f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="report"; filename="report.json"\r\nContent-Type: application/json\r\n\r\n'.encode()
            + raw
            + f"\r\n--{boundary}--\r\n".encode()
        )
        try:
            ack = _call(
                state,
                f"scan-jobs/{lease['job']['jobId']}/report",
                {},
                _raw_body=body,
                _content_type="multipart/form-data; boundary=" + boundary,
            )
        except ClientError as exc:
            if exc.code == "RUNTIME_SCAN_LEASE_EXPIRED":
                pending["disposition"] = "rejected"
                save_state(self.path, state)
                self._clear(state, pending)
            raise
        if (
            ack.get("schemaVersion") != "runtime-scan-accepted-v1"
            or ack.get("jobId") != lease["job"]["jobId"]
            or ack.get("attemptId") != lease["attemptId"]
            or ack.get("status") not in ("processing", "completed")
            or any(
                not isinstance(ack.get(key), str)
                or re.fullmatch(UUID, str(ack[key])) is None
                for key in ("scanId", "evidenceId")
            )
        ):
            raise ClientError("COLLECTOR_RESPONSE_INVALID")
        pending["disposition"] = "acknowledged"
        save_state(self.path, state)  # ACK durable before cleanup; crash-safe replay.
        self._clear(state, pending)

    def tick(self):
        state = load_state(self.path)
        pending = state.get("pendingScan")
        if isinstance(pending, dict):
            if pending.get("disposition") in ("acknowledged", "rejected"):
                self._clear(state, pending)
                return
            if self.done.is_set():
                self._persist_result()
                state = load_state(self.path)
                refreshed = state["pendingScan"]
                if not isinstance(refreshed, dict):
                    raise ClientError("COLLECTOR_STATE_INVALID")
                pending = refreshed
            if pending.get("execution") is not None:
                self._upload(state, pending)
                return
            lease = pending["lease"]
            if self.thread is None:
                from .runtime_scanner import recover_execution

                try:
                    recovered = recover_execution(self.local, lease["leasedSubject"])
                    if recovered is not None:
                        self.result = recovered
                        self._persist_result()
                        recovered_state = load_state(self.path)
                        self._upload(recovered_state, recovered_state["pendingScan"])
                        return
                except RuntimeScanError:
                    self.error = "RUNTIME_SCANNER_FAILED"
                    pending["reportPath"] = str(
                        Path(self.local["workRoot"])
                        / f"runtime-scan-{lease['job']['jobId']}-{lease['attemptId']}"
                        / "report.json"
                    )
            if self.thread is None or self.done.is_set():
                try:
                    _call(
                        state,
                        f"scan-jobs/{lease['job']['jobId']}/fail",
                        {
                            "schemaVersion": "runtime-scan-fail-v1",
                            "attemptId": lease["attemptId"],
                            "leaseToken": lease["leaseToken"],
                            "errorCode": self.error or "RUNTIME_SCANNER_FAILED",
                        },
                    )
                except ClientError as exc:
                    if exc.code not in {
                        "RUNTIME_SCAN_LEASE_EXPIRED",
                        "COLLECTOR_AUTHENTICATION_FAILED",
                    }:
                        raise
                pending["disposition"] = "rejected"
                save_state(self.path, state)
                self._clear(state, pending)
                return
            if time.monotonic() >= self.renew_at:
                self.renew_at = time.monotonic() + 30
                try:
                    ack = _call(
                        state,
                        f"scan-jobs/{lease['job']['jobId']}/renew",
                        {
                            "schemaVersion": "runtime-scan-renew-v1",
                            "attemptId": lease["attemptId"],
                            "leaseToken": lease["leaseToken"],
                        },
                    )
                    if (
                        ack.get("schemaVersion") != "runtime-scan-renewed-v1"
                        or ack.get("cancelled") is not False
                    ):
                        raise ClientError("COLLECTOR_RESPONSE_INVALID")
                except ClientError:
                    self.cancellation.set()
                    raise
            return
        response = _call(
            state,
            "scan-jobs/claim",
            {
                "schemaVersion": "runtime-scan-claim-v1",
                "manifestDigest": state["scanManifestDigest"],
            },
        )
        if (
            response.get("schemaVersion") != "runtime-scan-lease-v1"
            or response.get("renewAfterSeconds") != 30
        ):
            raise ClientError("COLLECTOR_RESPONSE_INVALID")
        if response.get("lease") is None:
            return
        lease = _validate_lease(state, response["lease"])
        state["pendingScan"] = {"lease": lease, "execution": None, "reportPath": None}
        save_state(self.path, state)
        self.cancellation.clear()
        self.done.clear()
        self.renew_at = time.monotonic() + 30
        self.thread = threading.Thread(
            target=self._run, args=(lease["leasedSubject"],), daemon=True
        )
        self.thread.start()

    def stop(self):
        self.cancellation.set()
        if self.thread is not None:
            self.thread.join(timeout=10)
        if self.done.is_set():
            self._persist_result()
