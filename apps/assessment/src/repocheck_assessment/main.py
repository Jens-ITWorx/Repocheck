"""Explicit operator opt-in; an unqualified executor never falls back to native scans."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

from .client import DEFINITIVE, AssessmentClient, ClientError, enroll, load_state
from .executor import environment
from .profile import AssessmentExecutionError, canonical, digest, prepare_manifest
from .state import atomic_json, private_directory, state_lock


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Bounded public repository assessment executor"
    )
    commands = result.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare-profile")
    prepare.add_argument("--image-reference", required=True)
    prepare.add_argument("--binary", type=Path, required=True)
    prepare.add_argument("--cache", type=Path, required=True)
    prepare.add_argument("--docker-binary", type=Path, required=True)
    prepare.add_argument("--docker-socket", type=Path, required=True)
    prepare.add_argument("--work-root", type=Path, required=True)
    prepare.add_argument("--local-config", type=Path, required=True)
    for name in ("enroll", "run"):
        command = commands.add_parser(name)
        command.add_argument("--state", type=Path, required=True)
        command.add_argument("--profile-config", type=Path, required=True)
        if name == "enroll":
            command.add_argument("--server", required=True)
            command.add_argument("--token-stdin", action="store_true", required=True)
            command.add_argument("--allow-loopback-http", action="store_true")
        else:
            command.add_argument("--once", action="store_true")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        if arguments.command == "prepare-profile":
            work = arguments.work_root.absolute()
            private_directory(work)
            local = {
                "dockerBinary": str(arguments.docker_binary.absolute()),
                "dockerSocket": str(arguments.docker_socket.absolute()),
                "workRoot": str(work),
            }
            measured = environment(local, work)
            manifest = prepare_manifest(
                arguments.image_reference,
                arguments.binary.absolute(),
                arguments.cache.absolute(),
                digest(measured),
            )
            atomic_json(
                arguments.local_config.absolute(), {"manifest": manifest, **local}
            )
            print(canonical(manifest).decode(), flush=True)
            return 0
        path = arguments.state.absolute()
        with state_lock(path):
            if arguments.command == "enroll":
                token = sys.stdin.readline(256).strip()
                qualification = enroll(
                    path,
                    arguments.profile_config.absolute(),
                    arguments.server,
                    token,
                    allow_loopback_http=arguments.allow_loopback_http,
                )
                print(f"Assessment executor enrolled: {qualification}", flush=True)
                return 0
            stopped = threading.Event()

            def stop(*_args):
                stopped.set()

            signal.signal(signal.SIGINT, stop)
            signal.signal(signal.SIGTERM, stop)
            manager = AssessmentClient(path, arguments.profile_config.absolute())
            try:
                while not stopped.is_set():
                    try:
                        manager.tick()
                        if arguments.once and (
                            manager.completed > 0 or load_state(path)["pending"] is None
                        ):
                            print(
                                "Assessment report accepted"
                                if manager.last_success
                                else "Assessment executor idle"
                                if manager.completed == 0
                                else "Assessment attempt failed",
                                flush=True,
                            )
                            return (
                                0
                                if manager.last_success or manager.completed == 0
                                else 2
                            )
                    except ClientError as exc:
                        print(exc.code, file=sys.stderr, flush=True)
                        if arguments.once or exc.code in DEFINITIVE:
                            return 2
                        stopped.wait(5)
                    stopped.wait(0.1)
                return 0
            finally:
                manager.stop()  # Thread, guardian and state remain exclusively owned.
    except AssessmentExecutionError as exc:
        print(exc.code, file=sys.stderr, flush=True)
        return 2
    except OSError, ValueError, TypeError, KeyError:
        print("ASSESSMENT_EXECUTOR_FAILED", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
