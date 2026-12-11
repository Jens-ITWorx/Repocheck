from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
_PROBE = """
import { assertManagedInvocation } from './scripts/dogfood_browser_acceptance.mjs';
let raw = '';
for await (const chunk of process.stdin) raw += chunk;
try { assertManagedInvocation(JSON.parse(raw), 'linux'); }
catch { process.exit(2); }
"""


@pytest.mark.parametrize(
    ("override", "accepted"),
    [
        ({}, True),
        ({"GITEA_ACTIONS": "true"}, False),
        ({"GITEA_ACTIONS": "false"}, False),
        ({"REPOCHECK_QUALIFICATION_PROVIDER": ""}, False),
        ({"REPOCHECK_QUALIFICATION_PROVIDER": "unknown"}, False),
        (
            {
                "REPOCHECK_QUALIFICATION_PROVIDER": "itworx.native-source-qualification/v1"
            },
            False,
        ),
        ({"REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-1-1"}, False),
        ({"REQUESTED_PROFILE": "test"}, False),
    ],
)
def test_browser_child_preserves_native_identity_without_fake_actions(
    override: dict[str, str], accepted: bool
) -> None:
    node = shutil.which("node")
    assert node is not None, "Node is a required release validation dependency"
    environment = {
        "REPOCHECK_QUALIFICATION_PROVIDER": "itworx.native-source-qualification/v2",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_SERVICES": "1",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwqualification-" + "a" * 32,
        **override,
    }
    result = subprocess.run(  # noqa: S603 — fixed local module probe, no shell
        [node, "--input-type=module", "-e", _PROBE],
        cwd=ROOT,
        input=json.dumps(environment).encode(),
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == (0 if accepted else 2)
