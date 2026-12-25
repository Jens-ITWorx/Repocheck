from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "standalone_deploy", ROOT / "scripts/standalone_deploy.py"
)
assert SPEC is not None and SPEC.loader is not None
deployment = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deployment)

PIN = "sha256:" + "a" * 64
SOURCE = ("c" * 40, "d" * 40)


@pytest.fixture
def config():
    manifest = json.loads(deployment.MANIFEST.read_text())
    encoded = json.dumps(manifest)
    assert "APPOPS" not in encoded and "external" not in encoded
    inputs = {
        "REPOCHECK_STACK_DIR": "/srv/repocheck-fixture",
        "REPOCHECK_PUBLIC_ORIGIN": "https://security.example.org",
        "REPOCHECK_OIDC_ISSUER": "https://identity.example.org/application/o/vulnweave",
        "REPOCHECK_DATABASE_URL": "postgresql+psycopg://app:test@postgres/repocheck",
        "REPOCHECK_REDIS_URL": "redis://:test@redis/0",
        "REPOCHECK_RELEASE_REVISION": SOURCE[0],
        "REPOCHECK_RELEASE_TREE": SOURCE[1],
        "REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX": "b" * 64,
    }

    def value(match):
        key, fallback = match.groups()
        return inputs.get(
            key, PIN if key.startswith("REPOCHECK_IMAGE_") else fallback or "fixture"
        )

    result = json.loads(re.sub(r"\$\{([A-Z_]+)(?::-([^}]*)|:[^}]*)?\}", value, encoded))
    result["services"]["web"]["ports"] = [{"host_ip": "127.0.0.1", "target": 3000}]
    return result


def test_standalone_mounts_and_immutable_images(config):
    images = deployment.validate_config(config)
    assert set(images) == set(deployment.SERVICES)
    assert set(images.values()) == {PIN}
    assert deployment.release_source(config) == SOURCE
    for service in config["services"].values():
        assert service["read_only"]
        for mount in service.get("volumes", []):
            assert mount["source"].startswith("/srv/repocheck-fixture/")
            assert mount["bind"]["create_host_path"] is False
    assert (
        "REPOCHECK_OIDC_CLIENT_SECRET_FILE" in config["services"]["api"]["environment"]
    )
    assert (
        "REPOCHECK_OIDC_CLIENT_SECRET_FILE"
        not in config["services"]["web"]["environment"]
    )


def test_standalone_preserves_oidc_issuer_with_trailing_slash(config):
    issuer = "https://identity.example.org/application/o/vulnweave/"
    environments = [config["services"][name]["environment"] for name in ("api", "web")]
    for environment in environments:
        environment["REPOCHECK_OIDC_ISSUER"] = issuer

    deployment.validate_config(config)

    assert all(env["REPOCHECK_OIDC_ISSUER"] == issuer for env in environments)


def test_standalone_rejects_a_trailing_slash_in_the_public_origin(config):
    for name in ("api", "web"):
        environment = config["services"][name]["environment"]
        environment["REPOCHECK_PUBLIC_ORIGIN"] += "/"

    with pytest.raises(
        deployment.DeploymentError, match="HTTPS origin and OIDC issuer"
    ):
        deployment.validate_config(config)


@pytest.mark.parametrize(
    "service,field,value",
    [
        ("api", "image", "example.invalid/vulnweave/api:latest"),
        ("redis", "ports", [{"target": 6379}]),
        ("web", "ports", [{"host_ip": "0.0.0.0", "target": 3000}]),  # noqa: S104 - rejected fixture
    ],
)
def test_standalone_rejects_mutable_images_and_public_data(
    config, service, field, value
):
    config["services"][service][field] = value
    with pytest.raises(deployment.DeploymentError):
        deployment.validate_config(config)


def intelligence(config, *, api="true", worker="true", egress=True):
    config["services"]["api"]["environment"]["REPOCHECK_INTELLIGENCE_REFRESH"] = api
    settings = config["services"]["worker"]["environment"]
    settings["REPOCHECK_INTELLIGENCE_REFRESH"] = worker
    # Compose renders merged service networks as a mapping.
    config["services"]["worker"]["networks"] = {"data_private": None}
    if egress:
        config["services"]["worker"]["networks"]["feed_egress"] = None
        config["networks"]["feed_egress"] = {}
    return config


def test_standalone_intelligence_is_off_and_the_worker_private_by_default(config):
    for name in ("api", "worker"):
        environment = config["services"][name]["environment"]
        assert environment["REPOCHECK_INTELLIGENCE_REFRESH"] == "false"
    assert config["services"]["worker"]["networks"] == ["data_private"]


def test_standalone_accepts_intelligence_with_an_explicit_feed_network(config):
    assert deployment.validate_config(intelligence(config))


def test_standalone_refuses_intelligence_the_worker_cannot_fetch(config):
    with pytest.raises(deployment.DeploymentError, match="outbound network"):
        deployment.validate_config(intelligence(config, egress=False))


def test_standalone_does_not_count_an_internal_network_as_outbound(config):
    intelligence(config)["networks"]["feed_egress"]["internal"] = True
    with pytest.raises(deployment.DeploymentError, match="outbound network"):
        deployment.validate_config(config)


@pytest.mark.parametrize("api,worker", [("true", "false"), ("false", "true")])
def test_standalone_refuses_intelligence_in_only_one_service(config, api, worker):
    with pytest.raises(deployment.DeploymentError, match="API and worker"):
        deployment.validate_config(intelligence(config, api=api, worker=worker))


def test_standalone_checks_loaded_identity_and_health(monkeypatch, capsys):
    container_id = "1" * 64
    replies = iter(
        [
            f"linux/amd64 {PIN} {' '.join(SOURCE)}\n",
            container_id,
            f"{PIN} true healthy",
            container_id,
            f"sha256:{'b' * 64} true healthy",
        ]
    )
    monkeypatch.setattr(deployment, "docker", lambda *args: next(replies))
    image = deployment.local_image_id(PIN, SOURCE)
    deployment.verify_runtime(("compose",), {"api": image})
    assert "api: healthy" in capsys.readouterr().out
    with pytest.raises(deployment.DeploymentError, match="pinned image"):
        deployment.verify_runtime(("compose",), {"api": image})


def test_standalone_refuses_image_built_from_another_tree(monkeypatch):
    observed = f"linux/amd64 {PIN} {SOURCE[0]} {'e' * 40}"
    monkeypatch.setattr(deployment, "docker", lambda *args: observed)
    with pytest.raises(deployment.DeploymentError, match="commit and tree"):
        deployment.local_image_id(PIN, SOURCE)


@pytest.mark.parametrize("observed", ["20261009_0009", "20261119_0051", ""])
def test_standalone_rollback_compares_live_schema_before_mutation(
    monkeypatch, capsys, observed
):
    def observe(*args, **kwargs):
        assert "exec" in args
        assert (
            "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=5000"
            in args
        )
        assert args[-1] == "SELECT version_num FROM public.alembic_version"
        return observed

    monkeypatch.setattr(deployment, "docker", observe)
    monkeypatch.setattr(
        deployment.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout=json.dumps({"candidateMigration": "20261009_0009"})
        ),
    )
    if observed == "20261009_0009":
        deployment.check_rollback_schema(("compose",), SOURCE[0])
        assert "Rollback schema verified" in capsys.readouterr().out
    else:
        with pytest.raises(deployment.DeploymentError, match="schema differs"):
            deployment.check_rollback_schema(("compose",), SOURCE[0])


def test_standalone_rollback_cannot_switch_live_data_mount(monkeypatch, config):
    observed_mount = json.dumps(
        [{"Type": "bind", "Destination": "/var/lib/postgresql", "Source": "/other/db"}]
    )
    replies = iter(["1" * 64, observed_mount])
    monkeypatch.setattr(deployment, "docker", lambda *args: next(replies))
    with pytest.raises(
        deployment.DeploymentError, match="existing postgres data mount"
    ):
        deployment.check_rollback_mounts(("compose",), config)


def test_standalone_uses_the_repocheck_project_names():
    manifest = json.loads(deployment.MANIFEST.read_text())
    assert manifest["name"] == "repocheck-standalone"
    for service in ("api", "worker"):
        environment = manifest["services"][service]["environment"]
        assert environment["REPOCHECK_S3_BUCKET"] == "repocheck-evidence"
    postgres = manifest["services"]["postgres"]
    assert postgres["environment"]["POSTGRES_DB"] == "repocheck"
    assert postgres["healthcheck"]["test"][-1] == "repocheck"
    policy = (ROOT / "deploy/standalone/evidence-policy.json").read_text()
    assert "repocheck-evidence" in policy and "vulnweave" not in policy


def test_standalone_rejects_the_legacy_database_name(config):
    for name in ("api", "worker"):
        environment = config["services"][name]["environment"]
        environment["REPOCHECK_DATABASE_URL"] = (
            "postgresql+psycopg://app:test@postgres/vulnweave"
        )
    with pytest.raises(deployment.DeploymentError, match="dedicated credentials"):
        deployment.validate_config(config)


@pytest.mark.parametrize("project", ["vulnweave-standalone", "other", "repocheck"])
def test_standalone_refuses_foreign_project_names(tmp_path, project):
    env_file = tmp_path / "stack.env"
    env_file.write_text("")
    env_file.chmod(0o600)
    with pytest.raises(deployment.DeploymentError, match="repocheck-standalone"):
        deployment.compose(env_file, project)


def test_standalone_passes_private_overrides_after_the_manifest(tmp_path):
    env_file = tmp_path / "stack.env"
    edge = tmp_path / "compose-edge.json"
    memory = tmp_path / "compose-memory.json"
    for path in (env_file, edge, memory):
        path.write_text("{}")
        path.chmod(0o600)
    argv = deployment.compose(env_file, "repocheck-standalone", (edge, memory))
    files = [argv[i + 1] for i, arg in enumerate(argv) if arg == "--file"]
    assert files == [
        str(deployment.MANIFEST),
        str(edge.resolve()),
        str(memory.resolve()),
    ]
    assert argv[argv.index("--project-name") + 1] == "repocheck-standalone"


def test_standalone_refuses_a_missing_or_linked_override(tmp_path):
    env_file = tmp_path / "stack.env"
    env_file.write_text("")
    env_file.chmod(0o600)
    target = tmp_path / "target.json"
    target.write_text("{}")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except OSError:
        link = tmp_path / "missing.json"
    with pytest.raises(deployment.DeploymentError, match="Compose override"):
        deployment.compose(env_file, "repocheck-standalone", (link,))
