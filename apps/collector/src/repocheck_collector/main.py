"""Bounded heartbeat and explicitly opted-in local inventory; no workload control."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
import threading
import time
import warnings
from pathlib import Path

from . import __version__
from .client import ClientError, enroll, heartbeat_once, probe_enrollment, server_url
from .docker_inventory import InventoryError, collect_inventory
from .inventory import GAPS, inventory_once
from .runtime_jobs import RuntimeScanClient, enroll_scan
from .runtime_scanner import RuntimeScanError, prepare_manifest
from .state import StateError, identity, load_state, locked_state


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Repocheck bounded runtime Collector")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    default_state = os.environ.get(
        "REPOCHECK_COLLECTOR_STATE", "/var/lib/vulnweave/collector/state.json"
    )
    for command in ("identity", "status", "enroll", "run", "inventory", "scan-enroll"):
        sub = commands.add_parser(command)
        sub.add_argument("--state", type=Path, default=Path(default_state))
        if command == "enroll":
            sub.add_argument(
                "--server", help="API origin if not configured by the host"
            )
            sub.add_argument("--token-stdin", action="store_true", required=True)
            sub.add_argument("--allow-loopback-http", action="store_true")
            sub.add_argument("--inventory", action="store_true")
        if command == "run":
            sub.add_argument("--once", action="store_true")
            sub.add_argument("--docker-socket", type=Path)
            sub.add_argument("--scan-profile", type=Path)
        if command in {"run", "status", "inventory", "scan-enroll"}:
            sub.add_argument(
                "--expected-server",
                help="require the local enrollment to match this API origin",
            )
        if command == "inventory":
            sub.add_argument("--docker-socket", type=Path, required=True)
            sub.add_argument("--once", action="store_true", required=True)
        if command == "scan-enroll":
            sub.add_argument("--profile-config", type=Path, required=True)
            sub.add_argument("--token-stdin", action="store_true", required=True)
    prepare = commands.add_parser("prepare-scan-profile")
    prepare.add_argument("--binary", type=Path, required=True)
    prepare.add_argument("--cache", type=Path, required=True)
    probe = commands.add_parser(
        "probe", help="check enrollment and heartbeat without credentials"
    )
    probe.add_argument("--server", help="API origin if not configured by the host")
    probe.add_argument("--inventory", action="store_true")
    probe.add_argument("--allow-loopback-http", action="store_true")
    socket_probe = commands.add_parser(
        "probe-inventory-socket",
        help="check the local list-only socket without enrolling",
    )
    socket_probe.add_argument("--docker-socket", type=Path, required=True)
    return parser


def _selected_server(
    option: str | None, configured: str | None, *, allow_loopback_http: bool
) -> str:
    selected = configured if configured is not None else option
    if selected is None:
        raise ClientError("COLLECTOR_SERVER_INVALID")
    origin = server_url(selected, allow_loopback_http=allow_loopback_http)
    if (
        configured is not None
        and option is not None
        and server_url(option, allow_loopback_http=allow_loopback_http) != origin
    ):
        raise ClientError("COLLECTOR_SERVER_MISMATCH")
    return selected


def _read_token() -> str:
    limit = 128
    try:
        if sys.stdin.isatty():
            with warnings.catch_warnings():
                # getpass can otherwise warn and fall back to echoed input.
                warnings.simplefilter("error", getpass.GetPassWarning)
                value = getpass.getpass("Enrollment token: ", stream=sys.stderr)
        else:
            value = sys.stdin.readline(limit + 1)
    except EOFError, OSError, getpass.GetPassWarning:
        raise ClientError("COLLECTOR_TOKEN_INPUT_UNAVAILABLE") from None
    if len(value) > limit:
        raise ClientError("COLLECTOR_TOKEN_INPUT_UNAVAILABLE")
    return value.strip()


def _require_enrolled_server(
    snapshot: dict[str, object], option: str | None, configured: str | None
) -> None:
    enrolled = snapshot.get("server")
    if "credential" not in snapshot or not isinstance(enrolled, str):
        raise StateError()
    loopback = snapshot.get("allowLoopbackHttp") is True
    expected = _selected_server(option, configured, allow_loopback_http=loopback)
    if server_url(enrolled, allow_loopback_http=loopback) != server_url(
        expected, allow_loopback_http=loopback
    ):
        raise ClientError("COLLECTOR_SERVER_MISMATCH")


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    configured_server = os.environ.get("REPOCHECK_COLLECTOR_SERVER")
    manager = None
    try:
        if arguments.command == "probe-inventory-socket":
            try:
                projection = collect_inventory(arguments.docker_socket)
                error = (
                    None
                    if projection["complete"] is True
                    else "invalid_docker_metadata"
                )
            except InventoryError as exc:
                error = exc.code if exc.code in GAPS else "invalid_docker_metadata"
            print(
                json.dumps(
                    {
                        "schemaVersion": "collector-inventory-socket-probe-v1",
                        "complete": error is None,
                        "errorCode": error,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            return 0 if error is None else 2
        if arguments.command == "probe":
            probe = probe_enrollment(
                _selected_server(
                    arguments.server,
                    configured_server,
                    allow_loopback_http=arguments.allow_loopback_http,
                ),
                inventory=arguments.inventory,
                allow_loopback_http=arguments.allow_loopback_http,
            )
            print(json.dumps(probe, sort_keys=True), flush=True)
            return 0 if probe["expectedRefusalsObserved"] else 2
        if arguments.command == "prepare-scan-profile":
            print(
                json.dumps(
                    prepare_manifest(arguments.binary, arguments.cache),
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                flush=True,
            )
            return 0
        path = arguments.state.absolute()
        if arguments.command == "status":
            # Writers replace the state atomically. A snapshot read can coexist
            # with the running client's exclusive writer lock.
            state = load_state(path)
            if arguments.expected_server is not None:
                _require_enrolled_server(
                    state, arguments.expected_server, configured_server
                )
            print(
                json.dumps(
                    {
                        "hostIdentity": state["hostIdentity"],
                        "collectorId": state.get("collectorId"),
                        "localEnrollmentPresent": "credential" in state,
                        "inventoryProfile": state.get("inventoryProfile"),
                        "localScanGrantPresent": "scanCredential" in state,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            return 0
        enrollment_server = (
            _selected_server(
                arguments.server,
                configured_server,
                allow_loopback_http=arguments.allow_loopback_http,
            )
            if arguments.command == "enroll"
            else None
        )
        with locked_state(path):
            try:
                if arguments.command == "identity":
                    print(identity(path)["hostIdentity"], flush=True)
                    return 0
                if enrollment_server is not None:
                    identifier = enroll(
                        path,
                        enrollment_server,
                        _read_token(),
                        allow_loopback_http=arguments.allow_loopback_http,
                        inventory=arguments.inventory,
                    )
                    print(f"Collector enrolled: {identifier}", flush=True)
                    return 0
                if (
                    arguments.expected_server is not None
                    or configured_server is not None
                ):
                    _require_enrolled_server(
                        load_state(path),
                        arguments.expected_server,
                        configured_server,
                    )
                if arguments.command == "inventory":
                    result = inventory_once(path, arguments.docker_socket)
                    print(f"Collector inventory: {result.status}", flush=True)
                    return 0
                if arguments.command == "scan-enroll":
                    identifier = enroll_scan(
                        path,
                        arguments.profile_config.absolute(),
                        _read_token(),
                    )
                    print(f"Collector scan grant connected: {identifier}", flush=True)
                    return 0
                manager = (
                    None
                    if arguments.scan_profile is None
                    else RuntimeScanClient(path, arguments.scan_profile.absolute())
                )
                stopped = threading.Event()

                def stop(_signal: int, _frame: object) -> None:
                    stopped.set()

                signal.signal(signal.SIGTERM, stop)
                signal.signal(signal.SIGINT, stop)
                next_heartbeat, next_inventory = 0.0, 0.0
                while not stopped.is_set():
                    try:
                        if time.monotonic() >= next_heartbeat:
                            next_heartbeat = time.monotonic() + 60
                            status = heartbeat_once(path)
                            if arguments.once and status != "healthy":
                                raise ClientError("COLLECTOR_HEARTBEAT_NOT_HEALTHY")
                            print(f"Collector heartbeat: {status}", flush=True)
                    except ClientError as exc:
                        print(exc.code, file=sys.stderr, flush=True)
                        if (
                            arguments.once
                            or exc.code == "COLLECTOR_AUTHENTICATION_FAILED"
                        ):
                            return 2
                    if (
                        arguments.docker_socket is not None
                        and time.monotonic() >= next_inventory
                    ):
                        next_inventory = time.monotonic() + 300
                        try:
                            result = inventory_once(path, arguments.docker_socket)
                            print(f"Collector inventory: {result.status}", flush=True)
                            if arguments.once:
                                print(
                                    f"Inventory snapshot ID: {result.snapshot_id}",
                                    flush=True,
                                )
                                print(
                                    f"Inventory manifest SHA-256: {result.manifest_digest}",
                                    flush=True,
                                )
                                if result.status != "complete":
                                    raise ClientError(
                                        "COLLECTOR_INVENTORY_NOT_COMPLETE"
                                    )
                        except ClientError as exc:
                            print(exc.code, file=sys.stderr, flush=True)
                            if arguments.once or exc.code in {
                                "COLLECTOR_AUTHENTICATION_FAILED",
                                "COLLECTOR_INVENTORY_NOT_GRANTED",
                            }:
                                return 2
                    if manager is not None:
                        try:
                            manager.tick()
                        except ClientError as exc:
                            print(exc.code, file=sys.stderr, flush=True)
                            if arguments.once:
                                return 2
                            if exc.code == "COLLECTOR_AUTHENTICATION_FAILED":
                                manager.stop()
                                manager = None
                    if arguments.once and (
                        manager is None or manager.completed > 0 or not manager.active
                    ):
                        return (
                            0
                            if manager is None
                            or manager.completed == 0
                            or manager.last_success
                            else 2
                        )
                    deadline = (
                        min(next_heartbeat, next_inventory)
                        if arguments.docker_socket is not None
                        else next_heartbeat
                    )
                    if manager is not None:
                        deadline = min(deadline, time.monotonic() + 5)
                    stopped.wait(max(0.0, deadline - time.monotonic()))
            finally:
                if manager is not None:
                    manager.stop()
    except (ClientError, StateError, RuntimeScanError) as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
