"""The installed demo CLI must carry its own executable migration resources."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import pytest
from hatchling.builders.wheel import WheelBuilder

API_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_PREFIX = "repocheck_api/_migrations/"


@pytest.fixture
def demo_wheel(tmp_path: Path) -> Path:
    builder = WheelBuilder(str(API_ROOT))
    return Path(
        next(builder.build(directory=str(tmp_path / "dist"), versions=["standard"]))
    )


def test_built_wheel_contains_the_actual_migration_tree(demo_wheel: Path) -> None:
    expected = {
        MIGRATION_PREFIX
        + path.relative_to(API_ROOT / "migrations").as_posix(): path.read_bytes()
        for path in (API_ROOT / "migrations").rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix in {".py", ".mako"}
    }
    assert expected and MIGRATION_PREFIX + "env.py" in expected
    with ZipFile(demo_wheel) as archive:
        actual = {
            name: archive.read(name)
            for name in archive.namelist()
            if name.startswith(MIGRATION_PREFIX) and not name.endswith("/")
        }
    assert actual == expected


_INSTALLED_PROBE = """
import json
import sys
from pathlib import Path
from alembic.config import Config
from alembic.script import ScriptDirectory

installed = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(installed))
from repocheck_api.demo import reset
assert Path(reset.__file__).resolve().is_relative_to(installed)
if sys.argv[2] == 'missing':
    (installed / 'repocheck_api/_migrations/env.py').unlink()
    try:
        reset._migration_directory()
    except reset.DemoResetError as error:
        assert error.code == 'DEMO_MIGRATION_FAILED'
        print(json.dumps({'refused': True}))
    else:
        raise AssertionError('Missing packaged migrations were accepted')
else:
    directory = reset._migration_directory()
    assert directory.resolve().is_relative_to(installed)
    config = Config()
    config.set_main_option('script_location', str(directory))
    scripts = ScriptDirectory.from_config(config)
    heads = scripts.get_heads()
    revisions = list(scripts.walk_revisions())
    assert len(heads) == 1 and revisions
    print(json.dumps({'heads': heads, 'revisions': len(revisions)}))
"""


@pytest.mark.parametrize("mode", ["discover", "missing"])
def test_isolated_installed_wheel_finds_only_its_packaged_migrations(
    demo_wheel: Path, tmp_path: Path, mode: str
) -> None:
    installed = tmp_path / "installed"
    with ZipFile(demo_wheel) as archive:
        for name in archive.namelist():
            if not name.startswith("repocheck_api/") or name.endswith("/"):
                continue
            relative = PurePosixPath(name)
            assert not relative.is_absolute() and ".." not in relative.parts
            target = installed.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(name))
    unrelated = tmp_path / "unrelated"
    (unrelated / "migrations/versions").mkdir(parents=True)
    (unrelated / "migrations/env.py").write_text("raise AssertionError('foreign')")
    result = subprocess.run(  # noqa: S603 - fixed isolated interpreter and owned wheel paths.
        [sys.executable, "-I", "-B", "-c", _INSTALLED_PROBE, str(installed), mode],
        cwd=unrelated,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, "Installed migration-resource discovery failed"
    observed = json.loads(result.stdout)
    if mode == "missing":
        assert observed == {"refused": True}
    else:
        assert observed["revisions"] == len(
            list((API_ROOT / "migrations/versions").glob("*.py"))
        )


@pytest.mark.parametrize(
    "recipe", ["apps/api/Dockerfile", "services/worker/Dockerfile"]
)
def test_api_wheel_builds_from_each_runtime_recipe_copy_inputs(
    tmp_path: Path, recipe: str
) -> None:
    """Build from COPY inputs only: the repository checkout must not fill gaps."""
    repository = API_ROOT.parents[1]
    context = API_ROOT if recipe == "apps/api/Dockerfile" else repository
    stage = tmp_path / "stage"
    stage.mkdir()
    copied_api_root: Path | None = None
    for line in (repository / recipe).read_text(encoding="utf-8").splitlines():
        if line.startswith("RUN python -m pip install") and copied_api_root is not None:
            break
        if not line.startswith("COPY "):
            continue
        instruction, source, destination = shlex.split(line)
        assert instruction == "COPY"
        relative = PurePosixPath(destination)
        assert ".." not in relative.parts
        target = stage.joinpath(*[part for part in relative.parts if part != "/"])
        origin = context / source
        if origin.is_dir():
            shutil.copytree(
                origin,
                target,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            if destination.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                target = target / origin.name
            shutil.copyfile(origin, target)
        if origin == API_ROOT / "pyproject.toml":
            copied_api_root = target.parent
    assert copied_api_root is not None
    wheel = Path(
        next(
            WheelBuilder(str(copied_api_root)).build(
                directory=str(tmp_path / "dist"),
                versions=["standard"],
            )
        )
    )
    with ZipFile(wheel) as archive:
        actual = {
            name: archive.read(name)
            for name in archive.namelist()
            if name.startswith(MIGRATION_PREFIX) and not name.endswith("/")
        }
    expected = {
        MIGRATION_PREFIX
        + path.relative_to(API_ROOT / "migrations").as_posix(): path.read_bytes()
        for path in (API_ROOT / "migrations").rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix in {".py", ".mako"}
    }
    assert actual == expected
