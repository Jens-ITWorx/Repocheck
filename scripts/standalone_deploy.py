#!/usr/bin/env python3
"""Operate the standalone Compose stack without a deployment controller."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "deploy/standalone/compose.yml"
SERVICES = ("postgres", "minio", "redis", "api", "worker", "web")
IMAGE = re.compile(r"(?:[a-zA-Z0-9._:/-]+@)?sha256:[0-9a-f]{64}")
GIT_ID = re.compile(r"[0-9a-f]{40}")
PROJECT = re.compile(r"repocheck-standalone(?:-[a-z0-9][a-z0-9_-]{0,39})?")
SOURCE_LABELS = ("org.opencontainers.image.revision", "dev.vulnweave.source-tree")


class DeploymentError(RuntimeError):
    """Public error messages must be safe to print."""


def docker(*args: str, timeout: int = 180, capture: bool = True) -> str:
    executable = shutil.which("docker")
    if not executable:
        raise DeploymentError("Docker CLI is not installed.")
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("COMPOSE_", "REPOCHECK_"))
    }
    try:
        result = subprocess.run(  # noqa: S603 - fixed CLI, argv and no shell
            [str(Path(executable).resolve()), *args],
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DeploymentError(
            "Docker is unavailable or the operation timed out."
        ) from exc
    if result.returncode:
        raise DeploymentError(
            "Docker refused the standalone operation. Check your local Docker logs."
        )
    return result.stdout or ""


def private_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise DeploymentError(f"The explicit standalone {label} is missing.")
    if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise DeploymentError(f"The standalone {label} must be private.")


def compose(
    env_file: Path, project: str, overrides: tuple[Path, ...] = ()
) -> tuple[str, ...]:
    if not PROJECT.fullmatch(project):
        raise DeploymentError(
            "Use the dedicated repocheck-standalone project or a named variant."
        )
    private_file(env_file, "environment file")
    for override in overrides:
        private_file(override, "Compose override")
    files: list[str] = ["--file", str(MANIFEST)]
    for override in overrides:
        files += ["--file", str(override.resolve())]
    return (
        "compose",
        *files,
        "--env-file",
        str(env_file.resolve()),
        "--project-name",
        project,
    )


def https_url(value: str, *, origin_only: bool) -> bool:
    url = urlsplit(value)
    if not url.hostname or url.scheme != "https" or url.username or url.password:
        return False
    return not (url.query or url.fragment or (origin_only and url.path))


def validate_config(config: dict) -> dict[str, str]:
    services = config["services"]
    if set(services) != set(SERVICES):
        raise DeploymentError("Unexpected standalone service inventory.")
    images = {name: services[name]["image"] for name in SERVICES}
    if any(not IMAGE.fullmatch(image) for image in images.values()):
        raise DeploymentError(
            "All six images must be pinned by registry digest or local image ID."
        )
    if any(services[name].get("ports") for name in SERVICES if name != "web"):
        raise DeploymentError(
            "The API, worker and storage services must remain private."
        )
    ports = services["web"]["ports"]
    if (
        len(ports) != 1
        or ports[0].get("host_ip") != "127.0.0.1"
        or ports[0]["target"] != 3000
    ):
        raise DeploymentError("The standalone web service must bind only to loopback.")
    if not config["networks"]["data_private"].get("internal"):
        raise DeploymentError("The standalone storage network must be internal.")
    api = services["api"]["environment"]
    web = services["web"]["environment"]
    database = urlsplit(api["REPOCHECK_DATABASE_URL"])
    redis = urlsplit(api["REPOCHECK_REDIS_URL"])
    if (
        database.scheme != "postgresql+psycopg"
        or database.hostname != "postgres"
        or database.path != "/repocheck"
        or database.username in {None, "", "postgres"}
        or not database.password
        or redis.scheme != "redis"
        or redis.hostname != "redis"
        or not redis.password
        or not re.fullmatch(
            r"[0-9a-fA-F]{64}", api["REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX"]
        )
    ):
        raise DeploymentError(
            "Use dedicated credentials for PostgreSQL and Redis and a valid fingerprint key."
        )
    if (
        api["REPOCHECK_ENV"] != "production"
        or api["REPOCHECK_OIDC_ENABLED"] != "true"
        or web["REPOCHECK_WEB_AUTH_MODE"] != "oidc"
        or web["REPOCHECK_WEB_ALLOW_DEV_AUTH"] != "false"
        or api["REPOCHECK_PUBLIC_ORIGIN"] != web["REPOCHECK_PUBLIC_ORIGIN"]
        or api["REPOCHECK_OIDC_ISSUER"] != web["REPOCHECK_OIDC_ISSUER"]
        or not https_url(api["REPOCHECK_PUBLIC_ORIGIN"], origin_only=True)
        or not https_url(api["REPOCHECK_OIDC_ISSUER"], origin_only=False)
    ):
        raise DeploymentError(
            "A matching production HTTPS origin and OIDC issuer are required."
        )
    if (
        web["REPOCHECK_WEB_COLLECTOR_INVENTORY"] == "true"
        and web["REPOCHECK_WEB_COLLECTOR_CONTACT"] != "true"
    ):
        raise DeploymentError(
            "Collector inventory requires Collector contact to be enabled."
        )
    check_intelligence(config)
    return images


def check_intelligence(config: dict) -> None:
    """Refuse a feed refresh that is only half configured and can never succeed."""
    enabled = {
        name: config["services"][name]["environment"].get(
            "REPOCHECK_INTELLIGENCE_REFRESH", "false"
        )
        == "true"
        for name in ("api", "worker")
    }
    if not any(enabled.values()):
        return
    if not all(enabled.values()):
        raise DeploymentError(
            "Intelligence refresh must have the same setting in API and worker."
        )
    if all(
        config["networks"][name].get("internal")
        for name in config["services"]["worker"]["networks"]
    ):
        raise DeploymentError(
            "Intelligence refresh needs an outbound network for the worker. "
            "Add the feed network override or disable the refresh."
        )


def release_source(config: dict) -> tuple[str, str]:
    services = config["services"]
    revision, tree = (services["api"]["labels"][label] for label in SOURCE_LABELS)
    if not GIT_ID.fullmatch(revision) or not GIT_ID.fullmatch(tree):
        raise DeploymentError("Set the reviewed release commit and tree.")
    if any(
        [services[name]["labels"][label] for label in SOURCE_LABELS] != [revision, tree]
        for name in SERVICES
    ):
        raise DeploymentError(
            "All services must declare the same release commit and tree."
        )
    return revision, tree


def local_image_id(image: str, source: tuple[str, str]) -> str:
    result = docker(
        "image",
        "inspect",
        "--format",
        "{{.Os}}/{{.Architecture}} {{.Id}} "
        '{{index .Config.Labels "org.opencontainers.image.revision"}} '
        '{{index .Config.Labels "dev.vulnweave.source-tree"}}',
        image,
    ).strip()
    fields = result.split()
    if (
        len(fields) != 4
        or fields[0] != "linux/amd64"
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", fields[1])
        or tuple(fields[2:]) != source
    ):
        raise DeploymentError(
            "A pinned image does not match the platform, release commit and tree."
        )
    return fields[1]


def verify_runtime(base: tuple[str, ...], images: dict[str, str]) -> None:
    for service, image_id in images.items():
        container = docker(*base, "ps", "--all", "--quiet", service).strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise DeploymentError(
                f"{service} does not have exactly one Compose container."
            )
        observed = docker(
            "inspect",
            "--type",
            "container",
            "--format",
            "{{.Image}} {{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
            container,
        ).strip()
        if observed != f"{image_id} true healthy":
            raise DeploymentError(
                f"{service} is unhealthy or does not run the pinned image."
            )
        print(f"{service}: healthy {image_id}")


def check_rollback_mounts(base: tuple[str, ...], config: dict) -> None:
    for service, destination in (
        ("postgres", "/var/lib/postgresql"),
        ("minio", "/data"),
    ):
        expected = [
            mount["source"]
            for mount in config["services"][service]["volumes"]
            if mount["target"] == destination and mount["type"] == "bind"
        ]
        container = docker(*base, "ps", "--all", "--quiet", service).strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise DeploymentError(f"Unable to identify the existing {service} storage.")
        observed = json.loads(
            docker(
                "inspect",
                "--type",
                "container",
                "--format",
                "{{json .Mounts}}",
                container,
            )
        )
        sources = [
            mount["Source"]
            for mount in observed
            if mount["Destination"] == destination and mount["Type"] == "bind"
        ]
        if len(expected) != 1 or sources != expected:
            raise DeploymentError(
                f"Rollback would change the existing {service} data mount."
            )


def check_rollback_schema(base: tuple[str, ...], revision: str) -> None:
    try:
        result = subprocess.run(  # noqa: S603 - fixed Python script and validated revision
            [
                sys.executable,
                str(ROOT / "scripts/check_upgrade_path.py"),
                revision,
                revision,
            ],
            cwd=ROOT,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=30,
        )
        expected = json.loads(result.stdout)["candidateMigration"]
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        raise DeploymentError(
            "The rollback release migration could not be verified from Git."
        ) from exc
    observed = docker(
        *base,
        "exec",
        "-T",
        "--env",
        "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=5000",
        "postgres",
        "psql",
        "-XAtw",
        "-U",
        "postgres",
        "-d",
        "repocheck",
        "-c",
        "SELECT version_num FROM public.alembic_version",
        timeout=15,
    ).strip()
    if not observed or observed != expected:
        raise DeploymentError(
            "The database schema differs from the rollback release. Restore its verified recovery point."
        )
    print(f"Rollback schema verified: {observed}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("--project", default="repocheck-standalone")
    parser.add_argument(
        "--override",
        action="append",
        default=[],
        type=Path,
        help="Private host Compose override (repeatable), such as proxy edge or memory limits.",
    )
    parser.add_argument(
        "command", choices=("check", "data-up", "up", "status", "rollback")
    )
    args = parser.parse_args(argv)
    try:
        base = compose(args.env_file, args.project, tuple(args.override))
        config = json.loads(docker(*base, "config", "--format", "json"))
        images = validate_config(config)
        source = release_source(config)
        if args.command == "check":
            print(
                "Standalone configuration valid. Six pinned Linux images, private data and loopback ingress."
            )
            return 0
        if args.command == "data-up":
            images = {name: images[name] for name in SERVICES[:3]}
        installed = {
            name: local_image_id(image, source) for name, image in images.items()
        }
        if args.command == "rollback":
            check_rollback_mounts(base, config)
            check_rollback_schema(base, source[0])
        if args.command in {"data-up", "up", "rollback"}:
            docker(
                *base,
                "up",
                "--detach",
                "--wait",
                "--wait-timeout",
                "180",
                "--pull",
                "never",
                "--no-build",
                *images,
                timeout=210,
                capture=False,
            )
        verify_runtime(base, installed)
        return 0
    except DeploymentError as exc:
        print(exc, file=sys.stderr)
    except (KeyError, OSError, TypeError, ValueError) as _exc:
        print(
            "The standalone Compose configuration or Docker response is invalid.",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
