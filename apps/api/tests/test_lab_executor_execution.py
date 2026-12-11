"""Source-only Lab orchestration tests: mocked ownership is not native proof.

No Docker, Linux sandbox, candidate or model/provider is started by these tests.
"""

import copy
import importlib
import json
import threading
import time
from contextlib import nullcontext
from pathlib import Path

import pytest

RUN = "11111111-1111-4111-8111-111111111111"
ATTEMPT = "22222222-2222-4222-8222-222222222222"
NONCE = "33333333-3333-4333-8333-333333333333"
CHALLENGE = "44444444-4444-4444-8444-444444444444"
QUALIFICATION = "55555555-5555-4555-8555-555555555555"
OWNER = "66666666-6666-4666-8666-666666666666"
DIGEST = "sha256:" + "a" * 64


@pytest.fixture
def source_runtime(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[3] / "apps/lab_executor/src")
    )
    module = importlib.import_module("repocheck_lab_executor.executor")
    events = []
    local = {
        "ownerId": OWNER,
        "manifestDigest": DIGEST,
        "workRoot": str(tmp_path / "work"),
    }
    Path(local["workRoot"]).mkdir()
    journal = {
        "schemaVersion": "lab-owned-resources-v1",
        "ownerId": OWNER,
        "runId": RUN,
        "attemptId": ATTEMPT,
        "manifestDigest": DIGEST,
        "createdAt": "2026-11-08T00:00:00.000000Z",
    }
    content = "# source-only fixture; never executed\n"
    sha, candidate_digest = module.candidate_identity(content.encode("utf-8"))
    lease = {
        "run": {
            "runId": RUN,
            "challengeVersionId": CHALLENGE,
            "challengeManifestDigest": DIGEST,
            "manifestDigest": DIGEST,
            "profileDigest": DIGEST,
            "candidate": {
                "sha256": sha,
                "candidateDigest": candidate_digest,
                "bytes": len(content.encode("utf-8")),
            },
        },
        "candidate": {"path": "app.py", "contentUTF8": content},
        "attemptId": ATTEMPT,
        "attemptNonce": NONCE,
        "runExpiresAt": "2099-01-01T00:00:00.000000Z",
    }

    def private(path, **_kwargs):
        path.mkdir(parents=True, exist_ok=True)

    def write(path, raw, **_kwargs):
        path.write_bytes(raw)

    def atomic(path, value):
        path.write_bytes(module.canonical(value))
        events.append(("atomic", path.name))

    class Engine:
        def __init__(self, *_args, **_kwargs):
            self.created = []

        def preflight(self):
            events.append(("preflight",))  # type: ignore[arg-type]

        def create(self, role, name, labels, candidate):
            cid = f"{role}-{len(self.created)}"
            self.created.append(cid)
            events.append(("create", role, cid, name, copy.deepcopy(labels), candidate))  # type: ignore[arg-type]
            return cid

        def start(self, cid):
            events.append(("start", cid))

        def verify(self, cid, role, name, labels, candidate):
            events.append(("verify", cid, role, name, copy.deepcopy(labels), candidate))  # type: ignore[arg-type]

        def verify_artifacts(self, cid, role):
            events.append(("artifacts", cid, role))  # type: ignore[arg-type]

        def install_candidate(self, cid, path):
            events.append(("install-candidate", cid, path))  # type: ignore[arg-type]

        def exec_args(self, cid, artifact, **_kwargs):
            assert artifact in {"evaluator.py", "launch.py", "relay.py"}
            return ["mock-docker", cid, artifact]

        def remove(self, cid, role, name, labels, candidate):
            events.append(("remove", cid, role, name, copy.deepcopy(labels), candidate))  # type: ignore[arg-type]

        def find(self, name):
            events.append(("find", name))
            return None

    class Guardian:
        def wait(self, *, timeout):
            events.append(("guardian-wait", timeout))
            return 0

    monkeypatch.setattr(module, "validate_local", lambda value: value)
    monkeypatch.setattr(module, "private_directory", private)
    monkeypatch.setattr(module, "safe_path", lambda _path: None)
    monkeypatch.setattr(module, "state_lock", lambda *_args, **_kwargs: nullcontext())
    monkeypatch.setattr(module, "atomic_json", atomic)
    monkeypatch.setattr(
        module, "read_private_json", lambda path: json.loads(path.read_bytes())
    )
    monkeypatch.setattr(module, "_write", write)
    monkeypatch.setattr(module, "_erase_relay", lambda path: path.unlink())
    monkeypatch.setattr(module, "Engine", Engine)
    monkeypatch.setattr(module, "_guardian", lambda *_args: Guardian())
    return module, local, journal, lease, events, Engine


def observations(module, outcome="pass"):
    return [{"caseId": case, "outcome": outcome} for case in module.CASES]


def execution_order(module):
    return [case for case in module.CASES if case != "security.stored_quota"] + [
        "security.stored_quota"
    ]


def transcript(module, *, sequence_values=None):
    frames = []
    values = iter(sequence_values or range(1, 15))
    for case in execution_order(module):
        frames.append({"schemaVersion": "lab-case-start-v1", "caseId": case})
        frames.append(
            {
                "schemaVersion": "lab-http-request-v1",
                "sequence": next(values),
                "requestBase64": "R0VUIC9oZWFsdGggSFRUUC8xLjENCg0K",
            }
        )
    frames.append(
        {"schemaVersion": "lab-observations-v1", "observations": observations(module)}
    )
    return frames


class NoWaitCancel(threading.Event):
    def wait(self, timeout=None):
        return self.is_set()


def install_transcript(monkeypatch, runtime, frames, *, relay_override=None):
    module, _, _, _, events, _ = runtime
    sent = []
    pending = iter(copy.deepcopy(frames))

    class Interactive:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            events.append(("ipc-closed",))

        def read(self):
            try:
                return next(pending)
            except StopIteration:
                raise module.LabExecutionError("LAB_EXECUTION_INVALID") from None

        def send(self, frame):
            sent.append(copy.deepcopy(frame))

    def run(argv, **kwargs):
        events.append(("run", argv[1], argv[2]))
        if argv[2] == "launch.py":
            return b""
        assert argv[2] == "relay.py"
        frame = json.loads(kwargs["input_path"].read_bytes())
        if relay_override is not None:
            return module.canonical(relay_override(frame))
        return module.canonical(
            {
                "schemaVersion": "lab-http-response-v1",
                "sequence": frame["sequence"],
                "status": 200,
                "headers": [],
                "bodyBase64": "b2s",
                "errorCode": None,
            }
        )

    monkeypatch.setattr(module, "Interactive", Interactive)
    monkeypatch.setattr(module, "run", run)
    return sent


def evaluate(runtime):
    module, local, journal, _, _, Engine = runtime
    work = Path(local["workRoot"]) / f"{RUN}-{ATTEMPT}"
    work.mkdir(exist_ok=True)
    return module._evaluate(
        Engine(local),
        local,
        work,
        journal,
        deadline=time.monotonic() + 30,
        cancel=NoWaitCancel(),
    )


def test_transcript_has_fresh_verified_candidates_for_all_fixed_cases(
    source_runtime, monkeypatch
):
    module, _, _, _, events, _ = source_runtime
    sent = install_transcript(monkeypatch, source_runtime, transcript(module))
    assert evaluate(source_runtime) == observations(module)
    candidates = [event for event in events if event[:2] == ("create", "candidate")]
    assert len(candidates) == 14
    assert len({event[2] for event in candidates}) == 14
    assert len({event[3] for event in candidates}) == 14
    assert [
        frame["caseId"]
        for frame in sent
        if frame["schemaVersion"] == "lab-case-ready-v1"
    ] == execution_order(module)
    assert all(
        frame["ready"] is True
        for frame in sent
        if frame["schemaVersion"] == "lab-case-ready-v1"
    )
    for index, event in enumerate(candidates):
        cid = event[2]
        assert any(item[:3] == ("verify", cid, "candidate") for item in events)
        assert ("artifacts", cid, "candidate") in events
        assert ("run", cid, "launch.py") in events
        installed = next(
            item for item in events if item[:2] == ("install-candidate", cid)
        )
        assert installed[2].name == "app.py"
        assert (
            events.index(("artifacts", cid, "candidate"))
            < events.index(installed)
            < events.index(("run", cid, "launch.py"))
        )
        if index:
            previous = candidates[index - 1][2]
            remove = next(item for item in events if item[:2] == ("remove", previous))
            assert events.index(remove) < events.index(event)
    assert [
        frame["sequence"]
        for frame in sent
        if frame["schemaVersion"] == "lab-http-response-v1"
    ] == list(range(1, 15))
    assert events[-1] == ("ipc-closed",)


@pytest.mark.parametrize("bad_sequence", [0, True, 3, -1])
def test_http_sequence_is_global_across_candidate_resets(
    source_runtime, monkeypatch, bad_sequence
):
    module = source_runtime[0]
    frames = transcript(module)
    frames[3]["sequence"] = bad_sequence
    install_transcript(monkeypatch, source_runtime, frames)
    with pytest.raises(module.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        evaluate(source_runtime)


def test_relay_cannot_replace_http_frame_with_observations(source_runtime, monkeypatch):
    module = source_runtime[0]
    install_transcript(
        monkeypatch,
        source_runtime,
        transcript(module),
        relay_override=lambda _frame: {
            "schemaVersion": "lab-observations-v1",
            "observations": observations(module),
        },
    )
    with pytest.raises(module.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        evaluate(source_runtime)


def test_http_body_that_looks_like_observations_remains_opaque(
    source_runtime, monkeypatch
):
    import base64

    module = source_runtime[0]
    injected = (
        base64.urlsafe_b64encode(
            module.canonical(
                {
                    "schemaVersion": "lab-observations-v1",
                    "observations": observations(module, "fail"),
                }
            )
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    sent = install_transcript(
        monkeypatch,
        source_runtime,
        transcript(module),
        relay_override=lambda frame: {
            "schemaVersion": "lab-http-response-v1",
            "sequence": frame["sequence"],
            "status": 200,
            "headers": [],
            "bodyBase64": injected,
            "errorCode": None,
        },
    )
    assert evaluate(source_runtime) == observations(module)
    assert all(
        frame["bodyBase64"] == injected
        for frame in sent
        if frame["schemaVersion"] == "lab-http-response-v1"
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "duplicate",
        "unknown",
        "unsorted",
        "extra_field",
        "outcome",
        "outcome_list",
        "typed_item",
    ],
)
def test_observations_require_exact_fixed_sorted_cases(source_runtime, mutation):
    module = source_runtime[0]
    value = observations(module)
    if mutation == "missing":
        value.pop()
    elif mutation == "duplicate":
        value[-1] = copy.deepcopy(value[0])
    elif mutation == "unknown":
        value[-1]["caseId"] = "security.invented"
    elif mutation == "unsorted":
        value.reverse()
    elif mutation == "extra_field":
        value[0]["claimedScore"] = 1
    elif mutation == "outcome_list":
        value[0]["outcome"] = []
    elif mutation == "typed_item":
        value[0] = []
    else:
        value[0]["outcome"] = "clean"
    with pytest.raises(module.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        module._observations(value)


@pytest.mark.parametrize(
    "mutation", ["early_final", "duplicate_case", "unknown_case", "http_before_case"]
)
def test_case_transcript_cannot_skip_or_replay_case_start(
    source_runtime, monkeypatch, mutation
):
    module = source_runtime[0]
    frames = transcript(module)
    if mutation == "early_final":
        frames = [frames[-1]]
    elif mutation == "duplicate_case":
        frames[2] = copy.deepcopy(frames[0])
    elif mutation == "unknown_case":
        frames[0]["caseId"] = "functional.invented"
    else:
        frames = frames[1:]
    install_transcript(monkeypatch, source_runtime, frames)
    with pytest.raises(module.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        evaluate(source_runtime)


def install_completion(
    monkeypatch, runtime, *, cleanup_error=False, evaluation_error=False
):
    module, _, _, _, events, _ = runtime

    def evaluation(*_args, **_kwargs):
        events.append(("evaluated",))
        if evaluation_error:
            raise module.LabExecutionError("LAB_EXECUTION_INVALID")
        return observations(module)

    def cleanup(*_args, **_kwargs):
        events.append(("cleaned",))
        if cleanup_error:
            raise module.LabExecutionError("LAB_CLEANUP_REFUSED")

    monkeypatch.setattr(module, "_evaluate", evaluation)
    monkeypatch.setattr(module, "cleanup_resources", cleanup)
    monkeypatch.setattr(
        module, "_erase_source", lambda _work: events.append(("source-erased",))
    )
    monkeypatch.setattr(module, "_prune", lambda *_args: events.append(("pruned",)))


def test_receipt_binds_candidate_attempt_profile_and_qualification_after_cleanup(
    source_runtime, monkeypatch
):
    module, local, _, lease, events, _ = source_runtime
    install_completion(monkeypatch, source_runtime)
    result = module.execute(
        local, lease, cancel=threading.Event(), qualification_id=QUALIFICATION
    )
    assert result["candidateDigest"] == lease["run"]["candidate"]["candidateDigest"]
    assert result["attemptId"] == ATTEMPT
    assert result["attemptNonce"] == NONCE
    assert result["challengeVersionId"] == CHALLENGE
    assert result["challengeManifestDigest"] == DIGEST
    assert result["profileDigest"] == result["manifestDigest"] == DIGEST
    assert result["qualificationId"] == QUALIFICATION
    assert result["observations"] == observations(module)
    assert result["outcome"] == "completed"
    assert (
        events.index(("evaluated",))
        < events.index(("guardian-wait", 2))
        < events.index(("cleaned",))
        < events.index(("source-erased",))
        < events.index(("pruned",))
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "source",
        "path",
        "sha",
        "bytes",
        "candidate_digest",
        "profile",
        "manifest",
        "qualification",
    ],
)
def test_binding_mismatch_is_rejected_before_candidate_execution(
    source_runtime, mutation
):
    module, local, _, lease, events, _ = source_runtime
    qualification = QUALIFICATION
    if mutation == "source":
        lease["candidate"]["contentUTF8"] += "# changed\n"
    elif mutation == "path":
        lease["candidate"]["path"] = "other.py"
    elif mutation == "sha":
        lease["run"]["candidate"]["sha256"] = "sha256:" + "b" * 64
    elif mutation == "bytes":
        lease["run"]["candidate"]["bytes"] += 1
    elif mutation == "candidate_digest":
        lease["run"]["candidate"]["candidateDigest"] = "sha256:" + "b" * 64
    elif mutation == "qualification":
        qualification = "administrator-checkbox"
    else:
        lease["run"]["profileDigest" if mutation == "profile" else "manifestDigest"] = (
            "sha256:" + "b" * 64
        )
    with pytest.raises(module.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        module.execute(
            local, lease, cancel=threading.Event(), qualification_id=qualification
        )
    assert not events


def test_cleanup_failure_prevents_any_success_receipt(source_runtime, monkeypatch):
    module, local, _, lease, events, _ = source_runtime
    install_completion(monkeypatch, source_runtime, cleanup_error=True)
    with pytest.raises(module.LabExecutionError, match="^LAB_CLEANUP_PENDING$"):
        module.execute(
            local, lease, cancel=threading.Event(), qualification_id=QUALIFICATION
        )
    assert ("evaluated",) in events and ("cleaned",) in events
    assert ("pruned",) not in events


def test_error_observations_remain_incomplete_after_successful_cleanup(
    source_runtime, monkeypatch
):
    module, local, _, lease, _, _ = source_runtime
    install_completion(monkeypatch, source_runtime)
    monkeypatch.setattr(
        module, "_evaluate", lambda *_args, **_kwargs: observations(module, "error")
    )
    result = module.execute(
        local, lease, cancel=threading.Event(), qualification_id=QUALIFICATION
    )
    assert result["outcome"] == "incomplete"
    assert result["observations"] == observations(module, "error")


def test_evaluator_failure_still_waits_guardian_and_cleans_resources(
    source_runtime, monkeypatch
):
    module, local, _, lease, events, _ = source_runtime
    install_completion(monkeypatch, source_runtime, evaluation_error=True)
    with pytest.raises(module.LabExecutionError, match="^LAB_EXECUTION_INVALID$"):
        module.execute(
            local, lease, cancel=threading.Event(), qualification_id=QUALIFICATION
        )
    assert ("guardian-wait", 2) in events
    assert ("cleaned",) in events and ("pruned",) in events


@pytest.mark.parametrize("mutation", ["parent", "name", "owner", "manifest"])
def test_recovery_refuses_mismatched_journal_path_or_ownership(
    source_runtime, mutation
):
    module, local, journal, _, _, _ = source_runtime
    parent = Path(local["workRoot"])
    name = f"{RUN}-{ATTEMPT}"
    if mutation == "parent":
        parent = parent.parent / "foreign"
    elif mutation == "name":
        name = "unowned-directory"
    elif mutation == "owner":
        journal["ownerId"] = QUALIFICATION
    else:
        journal["manifestDigest"] = "sha256:" + "b" * 64
    work = parent / name
    work.mkdir(parents=True)
    (work / "resources.json").write_bytes(module.canonical(journal))
    with pytest.raises(module.LabExecutionError, match="^LAB_CLEANUP_REFUSED$"):
        module._journal(local, work)


def test_recover_refuses_unknown_operator_file(source_runtime):
    module, local, _, _, events, _ = source_runtime
    (Path(local["workRoot"]) / "operator-data.txt").write_text(
        "preserve", encoding="utf-8"
    )
    with pytest.raises(module.LabExecutionError, match="^LAB_CLEANUP_REFUSED$"):
        module.recover(local)
    assert not events


def test_cleanup_delegates_exact_owner_labels_and_stops_on_foreign_resource(
    source_runtime, monkeypatch
):
    module, local, journal, _, events, Engine = source_runtime
    work = Path(local["workRoot"]) / f"{RUN}-{ATTEMPT}"
    work.mkdir()
    (work / "resources.json").write_bytes(module.canonical(journal))
    requested = []

    class Foreign(Engine):  # type: ignore[misc,valid-type]
        def find(self, name):
            return "foreign-container"

        def remove(self, cid, role, name, labels, candidate):
            requested.append((cid, role, name, labels, candidate))
            assert labels == {
                "io.vulnweave.lab.owner": OWNER,
                "io.vulnweave.lab.attempt": ATTEMPT,
                "io.vulnweave.lab.role": "evaluator",
                "io.vulnweave.lab.manifest": DIGEST,
            }
            raise module.LabExecutionError("LAB_CLEANUP_REFUSED")

    monkeypatch.setattr(module, "Engine", Foreign)
    with pytest.raises(module.LabExecutionError, match="^LAB_CLEANUP_REFUSED$"):
        module.cleanup_resources(local, work)
    assert len(requested) == 1
    assert not any(event == ("atomic", "cleaned.json") for event in events)


def test_guardian_parent_death_uses_fixed_journal_cleanup_without_signalling_persisted_pid(
    source_runtime, monkeypatch
):
    _, local, journal, _, events, _ = source_runtime
    guardian = importlib.import_module("repocheck_lab_executor.guardian")
    work = Path(local["workRoot"]) / f"{RUN}-{ATTEMPT}"
    calls = []

    class Libc:
        def prctl(self, *args):
            calls.append(args)
            return 0

    monkeypatch.setattr(guardian, "read_private_json", lambda _path: {"local": local})
    monkeypatch.setattr(guardian, "validate_local", lambda value: value)
    monkeypatch.setattr(guardian, "_journal", lambda *_args: journal)
    monkeypatch.setattr(guardian.signal, "SIGUSR1", 10, raising=False)
    monkeypatch.setattr(guardian.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(guardian.ctypes, "CDLL", lambda *_args, **_kwargs: Libc())
    monkeypatch.setattr(guardian.os, "getppid", lambda: 9999, raising=False)
    monkeypatch.setattr(
        guardian.os,
        "kill",
        lambda *_args: pytest.fail(
            "Parent already died; no persisted PID may be signalled"
        ),
    )
    monkeypatch.setattr(
        guardian,
        "atomic_json",
        lambda path, _value: events.append(("guardian-file", path.name)),
    )
    monkeypatch.setattr(
        guardian,
        "cleanup_resources",
        lambda *_args, **_kwargs: events.append(("guardian-cleaned",)),
    )
    monkeypatch.setattr(
        guardian, "_erase_source", lambda _work: events.append(("guardian-erased",))
    )
    assert guardian.guard(work, parent=1234, attempt=ATTEMPT) == 0
    assert calls == [(1, 10, 0, 0, 0), (38, 1, 0, 0, 0)]
    assert events == [
        ("guardian-file", "guardian-ready.json"),
        ("guardian-cleaned",),
        ("guardian-erased",),
        ("guardian-file", "guardian-finished.json"),
    ]
