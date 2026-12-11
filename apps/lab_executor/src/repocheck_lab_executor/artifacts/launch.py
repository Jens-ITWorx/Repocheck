"""Launch only the submitted application with no inherited environment or output."""

import subprocess
import sys


def main():
    subprocess.Popen(
        [sys.executable, "-I", "-B", "-S", "/tmp/app.py"],
        cwd="/work",
        env={},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )


if __name__ == "__main__":
    main()
