#!/bin/bash -p
# Run as root with bash -p. Arguments: bare repository, full commit ID,
# pinned Trivy executable, operator-staged official DB directory. Only a
# complete report goes to stdout. Consume it only when the exit status is 0.
set -euo pipefail
[[ $# == 4 && $EUID == 0 ]] || exit 2
umask 077
exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LC_ALL=C.UTF-8 \
    /usr/bin/timeout --kill-after=5s 310s \
    /usr/bin/unshare --mount --propagation private --net --ipc --pid --fork --kill-child \
    /usr/bin/python3 -IB - "$@" <<'PY'
import ctypes
import fcntl
import hashlib
import json
import os
import re
import resource
import socket
import stat
import struct
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

MIB = 1024 * 1024
BINARY_SHA256 = "93f9da8e4ba5e0c1c76d8234ed2494cf9afb0a96fd21953e424bb795f3299b8e"
ROOT = Path("/dev/shm")
JAIL = ROOT / "jail"
UID = 65534
stage = "inputs"


def require(ok):
    if not ok:
        raise ValueError


def bounded(kind, maximum):
    _, hard = resource.getrlimit(kind)
    if hard != resource.RLIM_INFINITY:
        maximum = min(hard, maximum)
    resource.setrlimit(kind, (maximum, maximum))


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def absolute(arg):
    path = Path(arg)
    require(path.is_absolute() and path.resolve(strict=True) == path)
    require(not path.is_relative_to(ROOT))
    return path


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def checked_copy(source, target, limit):
    before = source.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit)
    digest = hashlib.sha256()
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src, target.open("xb") as dest:
        require(identity(os.fstat(fd)) == identity(before))
        remaining = before.st_size
        while remaining:
            block = src.read(min(remaining, MIB))
            require(block)
            dest.write(block)
            digest.update(block)
            remaining -= len(block)
        require(not src.read(1) and identity(os.fstat(fd)) == identity(before))
    target.chmod(0o444)
    return digest.hexdigest(), identity(before)


def fresh(raw):
    doc = json.loads(raw, object_pairs_hook=unique)
    require(type(doc.get("Version")) is int and doc["Version"] == 2)
    updated, downloaded, deadline = (
        datetime.fromisoformat(doc[key]) for key in ("UpdatedAt", "DownloadedAt", "NextUpdate")
    )
    now = datetime.now(UTC)
    require(now - timedelta(hours=24) <= updated <= downloaded <= now < deadline)


def export_tree(repo, revision):
    # Use an empty Git directory and only the operator's local object database.
    # No checkout, archive filters, repository configuration, hooks or fetching.
    objects = repo / "objects"
    require((repo / "HEAD").is_file() and not (repo / ".git").exists())
    require(absolute(str(objects)).is_dir())
    for name in ("alternates", "http-alternates"):
        require(not os.path.lexists(objects / "info" / name))
    fmt = "sha1" if len(revision) == 40 else "sha256"
    git = ROOT / "git"
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_NO_REPLACE_OBJECTS="1",
               GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    subprocess.run(["/usr/bin/git", "init", "--bare", "--template=", "--object-format=" + fmt, git],
                   env=env, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    env["GIT_OBJECT_DIRECTORY"] = str(objects)
    size = count = 0
    with subprocess.Popen(["/usr/bin/git", "--git-dir=" + str(git), "cat-file", "--batch"],
                          env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        def obj(oid, kind):
            nonlocal size
            proc.stdin.write(oid + b"\n")
            proc.stdin.flush()
            actual, tag, length = proc.stdout.readline(160).split()
            require(actual == oid and tag == kind and length.isdigit())
            n = int(length)
            size += n
            require(n <= 32 * MIB and size <= 192 * MIB)
            data = proc.stdout.read(n)
            require(len(data) == n and proc.stdout.read(1) == b"\n")
            # Recompute the Git object ID, including SHA-1 for SHA-1 repositories.
            digest = hashlib.new(fmt, kind + b" " + length + b"\0", usedforsecurity=False)
            digest.update(data)
            require(digest.hexdigest().encode() == oid)
            return data

        def visit(oid, directory, depth):
            nonlocal count
            require(depth <= 48)
            directory.mkdir()
            directory.chmod(0o555)
            tree = obj(oid, b"tree")
            pos = 0
            while pos < len(tree):
                count += 1
                require(count <= 30000)
                end = tree.index(b"\0", pos)
                mode, raw = tree[pos:end].split(b" ", 1)
                name = raw.decode("utf-8")
                require(name not in ("", ".", "..") and "/" not in name and "\\" not in name)
                require(name.isprintable() and len(str(directory / name)) <= 1024)
                lower = name.casefold()
                require(lower not in {".git", ".gitmodules", "trivy.yaml", "trivy.yml",
                                      ".trivy.yaml", ".trivy.yml", "trivy-secret.yaml"})
                require(not lower.startswith(".trivyignore"))
                pos = end + 1 + len(revision) // 2
                require(pos <= len(tree))
                child = tree[end + 1:pos].hex().encode()
                target = directory / name
                if mode == b"40000":
                    visit(child, target, depth + 1)
                else:
                    require(mode in (b"100644", b"100755"))
                    with target.open("xb") as out:
                        out.write(obj(child, b"blob"))
                    target.chmod(0o444)

        commit = obj(revision.encode(), b"commit")
        line = commit.split(b"\n", 1)[0]
        require(re.fullmatch(rb"tree [0-9a-f]+", line) and len(line) == len(revision) + 5)
        visit(line[5:], JAIL / "source", 0)
        proc.stdin.close()
        require(proc.wait(timeout=5) == 0)


def enter_jail():
    os.chroot(JAIL)
    os.chdir("/work")
    # No host descriptors, capabilities, supplementary groups or setuid transitions.
    require(ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) == 0)  # PR_SET_NO_NEW_PRIVS
    os.setgroups([])
    os.setresgid(UID, UID, UID)
    os.setresuid(UID, UID, UID)
    bounded(resource.RLIMIT_CPU, 240)
    bounded(resource.RLIMIT_NPROC, 96)
    bounded(resource.RLIMIT_NOFILE, 256)
    bounded(resource.RLIMIT_FSIZE, 16 * MIB)
    bounded(resource.RLIMIT_AS, 6 * 1024 * MIB)


def main():
    global stage
    os.closerange(3, 1 << 20)
    os.chdir("/")
    bounded(resource.RLIMIT_CORE, 0)
    bounded(resource.RLIMIT_AS, 8 * 1024 * MIB)
    # Unraid may create a dormant tunl0 in every fresh network namespace.
    # Check flags through this namespace's socket, not the host's sysfs view.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _, name in socket.if_nameindex():
            require(name in {"lo", "tunl0"})
            request = struct.pack("16s24x", name.encode("ascii"))
            reply = fcntl.ioctl(probe, 0x8913, request)  # SIOCGIFFLAGS
            require(not (struct.unpack_from("H", reply, 16)[0] & 1))  # IFF_UP
    repo, revision, binary, db = sys.argv[1:]
    require(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision))
    repo, binary, db = map(absolute, (repo, binary, db))
    lock = os.open(db, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    # Namespace-only tmpfs disappears even after timeout. Copy the two DB files
    # so changes to the staged cache cannot affect an in-flight scan.
    stage = "private filesystem"
    subprocess.run(["/bin/mount", "-t", "tmpfs", "-o",
                    "mode=0700,size=3584m,nr_inodes=50000,nosuid,nodev", "tmpfs", ROOT],
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    JAIL.mkdir()
    JAIL.chmod(0o755)
    cache = JAIL / "cache"
    local = cache / "db"
    for folder in (cache, local, JAIL / "dev"):
        folder.mkdir()
        folder.chmod(0o755)
    null = JAIL / "dev/null"
    null.touch()
    subprocess.run(["/bin/mount", "--bind", "/dev/null", null], check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    work = JAIL / "work"
    work.mkdir()
    os.chown(work, UID, UID)
    stage = "scanner pin"
    executable = JAIL / "trivy"
    require(checked_copy(binary, executable, 256 * MIB)[0] == BINARY_SHA256)
    executable.chmod(0o555)
    stage = "database metadata"
    meta = local / "metadata.json"
    _, meta_id = checked_copy(db / meta.name, meta, 16384)
    raw = meta.read_bytes()
    fresh(raw)
    stage = "database snapshot"
    data = local / "trivy.db"
    _, db_id = checked_copy(db / data.name, data, 2560 * MIB)

    def stable():
        require(identity(db.stat())[:2] == identity(os.fstat(lock))[:2])
        require(identity((db / data.name).lstat()) == db_id)
        require(identity((db / meta.name).lstat()) == meta_id)
        fd = os.open(db / meta.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            require(identity(os.fstat(fd)) == meta_id and source.read(16385) == raw)
        fresh(raw)

    stage = "Git source"
    export_tree(repo, revision)
    stable()
    stage = "isolated Trivy"
    cmd = ["/trivy", "filesystem", "--cache-dir", "/cache", "--cache-backend", "memory",
           "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
           "--skip-version-check", "--disable-telemetry", "--config=", "--ignorefile=",
           "--secret-config=", "--no-progress", "--parallel", "2", "--timeout", "240s",
           "--scanners", "vuln", "--pkg-types", "os,library", "--format", "json", "/source"]
    # Keep output outside the chroot. The child cannot replace it with a link.
    with (ROOT / "report").open("xb") as out, (ROOT / "log").open("xb") as err:
        subprocess.run(cmd, env={"HOME": "/work", "TMPDIR": "/work", "PATH": "/nonexistent",
                                  "GOMAXPROCS": "2", "GOMEMLIMIT": "768MiB"},
                       stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                       preexec_fn=enter_jail, close_fds=True, check=True, timeout=260)
    stage = "report verification"
    log = (ROOT / "log").read_bytes()
    require(len(log) < 16 * MIB)
    # Trivy announces vendor-sourced severities with this fixed informational
    # warning whenever a finding has no NVD severity. Any other warning fails.
    benign = re.compile(rb"^\S+\s+WARN\s+Using severities from other vendors for some "
                        rb"vulnerabilities\. Read https://trivy\.dev/docs/v0\.75/guide/"
                        rb"scanner/vulnerability#severity-selection for details\.$")
    log = b"\n".join(line for line in log.splitlines() if not benign.match(line))
    require(not re.search(rb"\b(WARN(?:ING)?|ERROR|FATAL)\b", log, re.I))
    report = (ROOT / "report").read_bytes()
    require(0 < len(report) < 16 * MIB)
    doc = json.loads(report.decode("utf-8"), object_pairs_hook=unique)
    require(doc["SchemaVersion"] == 2 and doc["Trivy"]["Version"] == "0.75.0")
    require(doc["ArtifactType"] == "filesystem" and doc["ArtifactName"] == "/source")
    rows = doc["Results"]
    require(isinstance(rows, list) and all(
        row.get("Class") in {"lang-pkgs", "os-pkgs"}
        and isinstance(row.get("Type"), str) and row["Type"].strip()
        and isinstance(row.get("Target"), str) and row["Target"].strip()
        for row in rows
    ))
    require(any(row["Class"] == "lang-pkgs" for row in rows))
    stable()
    sys.stdout.buffer.write(report)


try:
    main()
except Exception:
    sys.exit("Source scan failed during " + stage)
PY
