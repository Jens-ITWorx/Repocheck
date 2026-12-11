"""Explicit local Lab executor opt-in. Credentials enter only through stdin."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

from .client import DEFINITIVE, ClientError, LabClient, enroll
from .describe import describe
from .profile import LabExecutionError, canonical
from .state import private_directory, state_lock


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Qualified isolated provided-candidate Lab executor"
    )
    commands = result.add_subparsers(dest="command", required=True)
    metadata = commands.add_parser("describe")
    metadata.add_argument("--docker-binary", type=Path, required=True)
    metadata.add_argument("--docker-socket", type=Path, required=True)
    metadata.add_argument("--home", type=Path, required=True)
    for name in ("enroll", "run"):
        command = commands.add_parser(name)
        command.add_argument("--state", type=Path, required=True)
        command.add_argument("--allow-loopback-http", action="store_true")
        if name == "enroll":
            command.add_argument("--server", required=True)
            command.add_argument("--profile-config", type=Path, required=True)
            command.add_argument("--token-stdin", action="store_true", required=True)
        else:
            command.add_argument("--once", action="store_true")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        if arguments.command == "describe":
            print(
                canonical(
                    describe(
                        arguments.docker_binary, arguments.docker_socket, arguments.home
                    )
                ).decode("utf-8"),
                flush=True,
            )
            return 0
        path = arguments.state
        if not path.is_absolute():
            raise ClientError("LAB_CLIENT_STATE_INVALID")
        private_directory(path.parent)
        with state_lock(path):
            if arguments.command == "enroll":
                if not arguments.profile_config.is_absolute():
                    raise ClientError("LAB_CLIENT_CONFIG_INVALID")
                raw = sys.stdin.readline(256)
                if len(raw) > 128 or not raw.endswith("\n") and len(raw) >= 255:
                    raise ClientError("LAB_CLIENT_CREDENTIAL_INVALID")
                token = raw.strip("\r\n")
                enroll(
                    path,
                    arguments.profile_config,
                    arguments.server,
                    token,
                    allow_loopback_http=arguments.allow_loopback_http,
                )
                print("Lab executor enrolled", flush=True)
                return 0
            stopped = threading.Event()

            def stop(*_args):
                stopped.set()

            signal.signal(signal.SIGINT, stop)
            signal.signal(signal.SIGTERM, stop)
            manager = LabClient(path, allow_loopback_http=arguments.allow_loopback_http)
            try:
                while not stopped.is_set():
                    try:
                        manager.tick()
                        if (
                            arguments.once
                            and manager.thread is None
                            and manager.state["active"] is None
                        ):
                            print(
                                "Lab result accepted"
                                if manager.last_success
                                else "Lab attempt failed"
                                if manager.completed
                                else "Lab executor idle",
                                flush=True,
                            )
                            return (
                                0
                                if manager.last_success or manager.completed == 0
                                else 2
                            )
                    except ClientError as exc:
                        print(
                            exc.code
                            if exc.code in DEFINITIVE
                            or exc.code.startswith("LAB_CLIENT_")
                            else "LAB_EXECUTOR_FAILED",
                            file=sys.stderr,
                            flush=True,
                        )
                        if arguments.once or exc.code in DEFINITIVE:
                            return 2
                        stopped.wait(5)
                    stopped.wait(0.1)
                return 0
            finally:
                # The owner lock spans cancellation, join, cleanup and the last
                # durable report write; another process cannot steal live work.
                manager.stop()
    except ClientError as exc:
        print(
            exc.code
            if exc.code in DEFINITIVE or exc.code.startswith("LAB_CLIENT_")
            else "LAB_EXECUTOR_FAILED",
            file=sys.stderr,
            flush=True,
        )
        return 2
    except LabExecutionError:
        print("LAB_EXECUTOR_FAILED", file=sys.stderr, flush=True)
        return 2
    except OSError, ValueError, TypeError, KeyError:
        print("LAB_EXECUTOR_FAILED", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
