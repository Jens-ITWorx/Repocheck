"""The worker package must depend on the API package under its current name."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _project(path: str) -> dict[str, object]:
    with (ROOT / path).open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert isinstance(project, dict)
    return project


def test_worker_depends_on_the_current_api_distribution() -> None:
    api = _project("apps/api/pyproject.toml")
    worker = _project("services/worker/pyproject.toml")
    expected = f"{api['name']}=={api['version']}"
    assert worker["dependencies"] == [expected]
