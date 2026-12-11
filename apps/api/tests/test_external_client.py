"""Real API/client protocol with controlled state I/O and inert local fixtures.

Private Linux state permissions, guardian process semantics and Docker execution
are deliberately replaced here. These tests provide no native qualification.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tarfile
import threading
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
import test_findings_processing as processing
from test_external_assessments import BASE, CANARY, MACHINE, Fixture
from test_runtime_collectors import admin as admin

sys.path.insert(
    0, str(Path(__file__).resolve().parents[3] / "apps" / "assessment" / "src")
)
from repocheck_assessment import (  # noqa: E402
    client,
    executor,
    profile,
    provider,
    workspace,
)


class Protocol:
    def __init__(self, api, root, monkeypatch):
        self.api, self.root = api, root
        self.state_path, self.profile_path = root / "state.json", root / "local.json"
        self.events: list[tuple[str, Any]] = []
        self.executions: list[dict[str, Any]] = []
        self.responses: list[tuple[str, dict[str, Any]]] = []
        self.started = threading.Event()
        self.block_execution = False
        self.fail_cleanup = False
        self.local = {
            "manifest": api.profile["manifest"],
            "dockerBinary": str(root / "docker-fixture"),
            "dockerSocket": str(root / "socket-fixture"),
            "workRoot": str(root / "work"),
        }
        (root / "work").mkdir()
        self.profile_path.write_bytes(profile.canonical(self.local))

        def owned(path):
            assert path.is_absolute() and path.resolve().is_relative_to(root.resolve())
            assert not path.is_symlink()

        def private_directory(path, *, create=True):
            # Controlled I/O stub: ownership/mode claims are NOT exercised.
            owned(path)
            if create:
                path.mkdir(parents=True, exist_ok=True)
            assert path.is_dir()

        def read(path, maximum=65536):
            owned(path)
            raw = path.read_bytes()
            assert 0 < len(raw) <= maximum
            return profile.read_json(raw)

        def atomic(path, value, maximum=65536):
            owned(path)
            raw = profile.canonical(value)
            assert len(raw) <= maximum
            if path == self.state_path:
                self.events.append(("state", json.loads(raw)))
            else:
                self.events.append(("file", path.name))
            # Controlled atomic replacement, without claiming POSIX durability.
            temporary = path.with_name("." + path.name + ".fixture-tmp")
            temporary.write_bytes(raw)
            temporary.replace(path)

        for module in (client, executor, workspace):
            monkeypatch.setattr(module, "read_private_json", read)
        for module in (client, workspace):
            monkeypatch.setattr(module, "atomic_json", atomic)
        for module in (executor, workspace):
            monkeypatch.setattr(module, "private_directory", private_directory)
        monkeypatch.setattr(executor, "safe_path", owned)
        monkeypatch.setattr(executor, "effective_uid", lambda: os.stat(root).st_uid)
        self.read, self.atomic = read, atomic

        original_cleanup = workspace.cleanup

        def cleanup(local, subject, work):
            saved = read(self.state_path)
            assert saved["pending"]["disposition"] in {"acknowledged", "rejected"}
            self.events.append(("cleanup", saved["pending"]["disposition"]))
            if self.fail_cleanup:
                self.fail_cleanup = False
                raise OSError("controlled interruption after durable acknowledgement")
            return original_cleanup(local, subject, work)

        monkeypatch.setattr(workspace, "cleanup", cleanup)

        def guardian(local, subject, work):
            pending = read(self.state_path)["pending"]
            assert pending["lease"]["attemptId"] == subject["attemptId"]
            self.events.append(("guardian_started", subject["attemptId"]))
            return None

        monkeypatch.setattr(workspace, "start_guardian", guardian)
        monkeypatch.setattr(
            workspace,
            "stop_guardian",
            lambda *_args: self.events.append(("guardian_stopped", None)),
        )
        monkeypatch.setattr(workspace, "wait_guardian", lambda *_args: None)
        monkeypatch.setattr(
            executor,
            "cleanup_resources",
            lambda *_args: pytest.fail(
                "Docker resource cleanup must not run in protocol fixtures"
            ),
        )

        def resolve(url, requested_ref=None, *, cancel=None):
            pending = read(self.state_path)["pending"]
            assert pending is not None
            self.events.append(("fetch_started", pending["lease"]["attemptId"]))
            return provider.ResolvedRepository(
                1, "example", "project", url, requested_ref, "a" * 40, "main"
            )

        monkeypatch.setattr(provider, "resolve_repository", resolve)

        def fetch(resolved, target, *, cancel=None):
            owned(target)
            # Actual tar parsing/extraction below, with inert source data only.
            with tarfile.open(target, "w:gz") as output:
                data = b'{"name":"fixture","lockfileVersion":3}'
                item = tarfile.TarInfo("example-project-a/package-lock.json")
                item.size = len(data)
                output.addfile(item, BytesIO(data))
            raw = target.read_bytes()
            return {
                "schemaVersion": "github-public-fetch-v1",
                "repository": {
                    "repositoryId": resolved.repository_id,
                    "canonicalUrl": resolved.canonical_url,
                    "owner": resolved.owner,
                    "name": resolved.name,
                },
                "requestedRef": resolved.requested_ref,
                "resolvedSha": resolved.resolved_sha,
                "archive": {
                    "sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                },
                "providerBinding": "github-api-commit-and-codeload-v1",
                "sourceBinding": "provider_asserted",
            }

        monkeypatch.setattr(provider, "fetch_archive", fetch)

        def execute(local, subject, cancel, work):
            assert read(work / "source-bound.json")["leasedSubject"] == subject
            assert (work / "fetch.json").is_file() and (work / "tree.json").is_file()
            assert (work / "source/package-lock.json").is_file()
            self.executions.append(subject)
            self.events.append(("execute", subject["runId"]))
            self.started.set()
            if self.block_execution:
                assert cancel.wait(5), "controlled executor must receive cancellation"
                raise profile.AssessmentExecutionError("ASSESSMENT_CANCELLED")
            document = json.loads(processing._all_types_report())
            document["ArtifactName"], document["ArtifactType"] = ".", "filesystem"
            document["Trivy"] = {"Version": "0.75.0"}
            for item in document["Results"]:
                item.pop("Licenses", None)
                for secret in item.get("Secrets", []):
                    secret["Match"] = CANARY
                    secret["Code"] = {
                        "Lines": [{"Number": 1, "Content": CANARY, "IsCause": True}]
                    }
            raw = json.dumps(document).encode()
            report = work / "report.json"
            report.write_bytes(raw)
            instant = profile.instant(profile.datetime.now(profile.UTC))
            execution = {
                "schemaVersion": "assessment-scan-execution-v1",
                "startedAt": instant,
                "completedAt": instant,
                **{
                    key: subject[key]
                    for key in (
                        "subjectDigest",
                        "sourceBindingDigest",
                        "profileDigest",
                        "manifestDigest",
                    )
                },
                "scannerArtifactDigest": local["manifest"]["scanner"]["binarySha256"],
                "reportSha256": hashlib.sha256(raw).hexdigest(),
                "reportSizeBytes": len(raw),
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": item, "outcome": "complete"}
                    for item in profile.ANALYZERS
                ],
            }
            atomic(work / "execution.json", execution)
            return executor.ScanExecution(report, execution)

        monkeypatch.setattr(executor, "execute", execute)

        def request(server, suffix, payload, credential, **kwargs):
            assert server == "https://fixture.invalid"
            headers = {"Authorization": "Bearer " + credential}
            if kwargs.get("raw_body") is not None:
                headers["Content-Type"] = kwargs["content_type"]
                response = api.client.post(
                    MACHINE + "/" + suffix, headers=headers, content=kwargs["raw_body"]
                )
            else:
                response = api.client.post(
                    MACHINE + "/" + suffix, headers=headers, json=payload
                )
            result = response.json()
            self.responses.append((suffix, result))
            if response.status_code not in {200, 201}:
                raise client.ClientError(result["error"]["code"])
            return result

        self.request = request
        monkeypatch.setattr(client, "request", request)
        self.monkeypatch = monkeypatch
        self.enroll()

    def enroll(self):
        identifier = client.enroll(
            self.state_path,
            self.profile_path,
            "https://fixture.invalid",
            self.api.qualification["executorCredential"],
        )
        assert identifier == self.api.qualification["qualificationId"]

    def manager(self):
        return client.AssessmentClient(self.state_path, self.profile_path)

    def done(self, manager):
        assert manager.done.wait(5), "controlled fixture worker did not complete"
        if manager.thread is not None:
            manager.thread.join(timeout=1)
        assert manager.error is None, manager.error


@pytest.fixture
def protocol(client, admin, tmp_path, monkeypatch):
    api = Fixture(client, admin, monkeypatch)
    value = Protocol(api, tmp_path, monkeypatch)
    return value


def test_actual_client_fetch_extract_resolve_upload_normal_worker_and_state_order(
    protocol, monkeypatch
):
    job = protocol.api.job()
    manager = protocol.manager()
    try:
        manager.tick()
        protocol.done(manager)
        manager.tick()
        assert manager.completed == 1 and manager.last_success
        assert client.load_state(protocol.state_path)["pending"] is None
        accepted = next(
            result
            for suffix, result in protocol.responses
            if suffix.endswith("/report")
        )
        processing._complete_accepted_scan(
            protocol.api.sessions, accepted["scanId"], protocol.api.store, monkeypatch
        )
        findings = protocol.api.client.get(BASE + "/" + job["jobId"] + "/findings")
        assert findings.status_code == 200 and findings.json()["items"]
        assert any(item["type"] == "secret" for item in findings.json()["items"])
        assert CANARY not in json.dumps(findings.json())
        from repocheck_api.models import Scan

        with protocol.api.sessions() as session:
            scan = session.get(Scan, accepted["scanId"])
            assert scan.secret_manifest is not None
            assert scan.report_digest != scan.retained_report_digest
            assert CANARY not in json.dumps(scan.secret_manifest)
        events = protocol.events
        pending = next(
            i
            for i, (name, value) in enumerate(events)
            if name == "state" and value["pending"] is not None
        )
        fetch = next(i for i, (name, _) in enumerate(events) if name == "fetch_started")
        bound = next(
            i
            for i, (name, value) in enumerate(events)
            if name == "file" and value == "source-bound.json"
        )
        execute = next(i for i, (name, _) in enumerate(events) if name == "execute")
        acknowledged = next(
            i
            for i, (name, value) in enumerate(events)
            if name == "state"
            and value["pending"] is not None
            and value["pending"]["disposition"] == "acknowledged"
        )
        cleanup = next(i for i, (name, _) in enumerate(events) if name == "cleanup")
        assert pending < fetch < bound < execute < acknowledged < cleanup
        assert not list((protocol.root / "work").iterdir())
    finally:
        manager.stop()


def test_lost_ack_restarts_exact_upload_without_second_fetch_or_execution(protocol):
    protocol.api.job()
    manager = protocol.manager()
    original = protocol.request
    reports = []

    def lost(server, suffix, payload, credential, **kwargs):
        result = original(server, suffix, payload, credential, **kwargs)
        if suffix.endswith("/report"):
            reports.append(result)
            if len(reports) == 1:
                raise client.ClientError("ASSESSMENT_SERVER_UNAVAILABLE")
        return result

    protocol.monkeypatch.setattr(client, "request", lost)
    manager.tick()
    protocol.done(manager)
    with pytest.raises(client.ClientError):
        manager.tick()
    manager.stop()
    pending = client.load_state(protocol.state_path)["pending"]
    work = Path(pending["workPath"])
    assert (work / "report.json").is_file() and pending["disposition"] is None
    restarted = protocol.manager()
    try:
        restarted.tick()
        assert restarted.last_success and len(protocol.executions) == 1
        assert reports[0]["scanId"] == reports[1]["scanId"]
        assert sum(name == "fetch_started" for name, _ in protocol.events) == 1
    finally:
        restarted.stop()


def test_crash_after_execution_before_main_upload_recovers_disk_result(protocol):
    protocol.api.job()
    first = protocol.manager()
    first.tick()
    protocol.done(first)
    first.stop()
    assert client.load_state(protocol.state_path)["pending"] is not None
    recovered = protocol.manager()
    try:
        recovered.tick()
        assert recovered.last_success and len(protocol.executions) == 1
        assert client.load_state(protocol.state_path)["pending"] is None
    finally:
        recovered.stop()


def test_crash_after_durable_ack_cleans_without_uploading_again(protocol):
    protocol.api.job()
    first = protocol.manager()
    first.tick()
    protocol.done(first)
    protocol.fail_cleanup = True
    with pytest.raises(OSError):
        first.tick()
    assert (
        client.load_state(protocol.state_path)["pending"]["disposition"]
        == "acknowledged"
    )
    first.stop()
    reports = sum(suffix.endswith("/report") for suffix, _ in protocol.responses)
    recovered = protocol.manager()
    try:
        recovered.tick()
        assert recovered.last_success
        assert (
            sum(suffix.endswith("/report") for suffix, _ in protocol.responses)
            == reports
        )
    finally:
        recovered.stop()


@pytest.mark.parametrize("bad_status", [[], {}, "forged"])
def test_malformed_acceptance_never_cleans_report_or_claims_success(
    protocol, bad_status
):
    protocol.api.job()
    original = protocol.request

    def malformed(server, suffix, payload, credential, **kwargs):
        result = original(server, suffix, payload, credential, **kwargs)
        return (
            {**result, "status": bad_status} if suffix.endswith("/report") else result
        )

    protocol.monkeypatch.setattr(client, "request", malformed)
    manager = protocol.manager()
    try:
        manager.tick()
        protocol.done(manager)
        with pytest.raises(client.ClientError, match="ASSESSMENT_RESPONSE_INVALID"):
            manager.tick()
        pending = client.load_state(protocol.state_path)["pending"]
        assert pending is not None and pending["disposition"] is None
        assert (Path(pending["workPath"]) / "report.json").is_file()
        assert not manager.last_success
    finally:
        manager.stop()


def test_revocation_cancels_active_fixture_and_terminally_clears_after_join(protocol):
    protocol.api.job()
    protocol.block_execution = True
    manager = protocol.manager()
    try:
        manager.tick()
        assert protocol.started.wait(5)
        revoked = protocol.api.client.post(
            BASE
            + "/qualifications/"
            + protocol.api.qualification["qualificationId"]
            + "/revoke",
            json={"schemaVersion": "assessment-revoke-v1"},
        )
        assert revoked.status_code == 200
        manager.renew_at = 0
        with pytest.raises(client.ClientError, match="EXTERNAL_EXECUTOR_REVOKED"):
            manager.tick()
        assert manager.cancel.is_set() and manager.done.wait(5)
        with pytest.raises(client.ClientError, match="EXTERNAL_EXECUTOR_REVOKED"):
            manager.tick()
        assert client.load_state(protocol.state_path)["pending"] is None
        assert manager.completed == 1 and not manager.last_success
    finally:
        manager.stop()


@pytest.mark.parametrize("disposition", ["acknowledged", "rejected"])
def test_terminal_recovery_after_workspace_deleted_before_pending_clear(
    protocol, disposition
):
    protocol.api.job()
    first = protocol.manager()
    first.tick()
    protocol.done(first)
    pending = client.load_state(protocol.state_path)["pending"]
    work = Path(pending["workPath"])
    if disposition == "rejected":
        # No recoverable execution: the ordinary fail endpoint rejects the job.
        (work / "execution.json").unlink()
    original_atomic = protocol.atomic

    def crash_before_pending_clear(path, value, maximum=65536):
        if path == protocol.state_path and value["pending"] is None:
            assert not work.exists(), "crash must occur after actual owned cleanup"
            raise OSError("controlled crash before pending-none write")
        return original_atomic(path, value, maximum)

    protocol.monkeypatch.setattr(client, "atomic_json", crash_before_pending_clear)
    with pytest.raises(OSError, match="controlled crash"):
        first.tick()
    durable = client.load_state(protocol.state_path)
    assert durable["pending"]["disposition"] == disposition
    assert not work.exists()
    first.stop()
    protocol.monkeypatch.setattr(client, "atomic_json", original_atomic)
    calls_before = len(protocol.responses)
    verify = workspace.verify

    def refuse_missing_verify(local, subject, candidate):
        assert candidate.exists(), (
            "terminal missing work must not enter workspace.verify"
        )
        return verify(local, subject, candidate)

    protocol.monkeypatch.setattr(workspace, "verify", refuse_missing_verify)
    recovered = protocol.manager()
    try:
        if disposition == "acknowledged":
            # A missing directory is harmless only at the exact expected path.
            forged = client.load_state(protocol.state_path)
            forged["pending"]["workPath"] = str(
                protocol.root / "different-missing-work"
            )
            original_atomic(protocol.state_path, forged)
            with pytest.raises(client.ClientError, match="ASSESSMENT_STATE_INVALID"):
                recovered.tick()
            assert client.load_state(protocol.state_path)["pending"] is not None
            original_atomic(protocol.state_path, durable)
        recovered.tick()
        assert client.load_state(protocol.state_path)["pending"] is None
        assert recovered.completed == 1
        assert recovered.last_success is (disposition == "acknowledged")
        assert len(protocol.responses) == calls_before
        assert len(protocol.executions) == 1
    finally:
        recovered.stop()


@pytest.mark.parametrize(
    "artifact", ["report.json", "execution.json", "source-bound.json"]
)
@pytest.mark.parametrize("expired", [False, True])
def test_corrupt_recovery_artifacts_fail_fenced_clear_then_allow_next_job(
    protocol, artifact, expired
):
    from datetime import UTC, datetime, timedelta

    from repocheck_api.models import ExternalAssessmentAttempt

    initial_job = protocol.api.job()
    first = protocol.manager()
    first.tick()
    protocol.done(first)
    first.stop()
    pending = client.load_state(protocol.state_path)["pending"]
    work = Path(pending["workPath"])
    (work / artifact).write_bytes(b'{"corrupt-local-artifact":')
    if expired:
        with protocol.api.sessions() as session, session.begin():
            session.get(
                ExternalAssessmentAttempt, pending["lease"]["attemptId"]
            ).lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    failed_payloads = []
    request = protocol.request

    def observe_fail(server, suffix, payload, credential, **kwargs):
        if suffix.endswith("/fail"):
            failed_payloads.append(payload)
        return request(server, suffix, payload, credential, **kwargs)

    protocol.monkeypatch.setattr(client, "request", observe_fail)
    recovered = protocol.manager()
    try:
        if expired:
            with pytest.raises(client.ClientError, match="EXTERNAL_LEASE_EXPIRED"):
                recovered.tick()
        else:
            recovered.tick()
        assert len(failed_payloads) == 1
        assert failed_payloads[0]["errorCode"] == "EXTERNAL_SCANNER_REPORT_INVALID"
        assert not any(suffix.endswith("/report") for suffix, _ in protocol.responses)
        assert client.load_state(protocol.state_path)["pending"] is None
        assert not work.exists()
        assert recovered.completed == 1 and not recovered.last_success
        if expired:
            # Expired attempts can be retried by the server. Cancel this old
            # request so the following claim proves a separate queued job works.
            cancelled = protocol.api.client.post(
                BASE + "/" + initial_job["jobId"] + "/cancel",
                json={"schemaVersion": "external-assessment-cancel-v1"},
            )
            assert cancelled.status_code == 200
        next_job = protocol.api.job()
        recovered.tick()
        new_pending = client.load_state(protocol.state_path)["pending"]
        assert new_pending["lease"]["job"]["jobId"] == next_job["jobId"]
        assert new_pending["lease"]["attemptId"] != pending["lease"]["attemptId"]
        protocol.done(recovered)
        recovered.tick()
        assert recovered.last_success and recovered.completed == 2
        assert client.load_state(protocol.state_path)["pending"] is None
    finally:
        recovered.stop()
