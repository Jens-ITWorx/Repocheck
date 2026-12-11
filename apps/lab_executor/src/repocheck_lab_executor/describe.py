"""Operator-requested source/environment metadata; never qualification evidence."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from .engine import Engine
from .profile import (
    LIMITS,
    LabExecutionError,
    canonical,
    digest,
    file_digest,
    source_fingerprint,
    suite,
)
from .state import private_directory


def describe(docker_binary: Path, docker_socket: Path, home: Path) -> dict:
    private_directory(home)
    environment = Engine(
        {"dockerBinary": str(docker_binary), "dockerSocket": str(docker_socket)},
        home=home,
        deadline=time.monotonic() + 30,
        cancel=threading.Event(),
    ).describe_environment()
    artifacts = Path(__file__).resolve().parent / "artifacts"
    result = {
        "schemaVersion": "lab-executor-description-v1",
        "executorArtifactDigest": source_fingerprint(),
        "relayArtifactDigest": file_digest(artifacts / "relay.py"),
        "evaluatorArtifactDigest": file_digest(artifacts / "evaluator.py"),
        "isolationEnvironmentDigest": digest(environment),
        "environment": environment,
        "functionalSuite": suite("functional"),
        "securitySuite": suite("security"),
        "limits": dict(LIMITS),
        "nativeQualification": None,
    }
    if len(canonical(result)) > 16384:
        raise LabExecutionError("LAB_PROFILE_INVALID")
    return result
