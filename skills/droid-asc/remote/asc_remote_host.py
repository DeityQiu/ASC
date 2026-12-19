#!/usr/bin/env python3
"""Host side of the Droid ASC remote launcher. Standard library only.

Installed by scripts/install_remote.sh to
<root>/<version>/bin/asc_remote_host.py and called over ssh by
scripts/asc_remote.py. It keeps uploaded APKs under <root>/apks/<sha256>/ and
runs `droidasc mcp` inside a memory- and CPU-limited systemd user scope, under
a supervisor that kills the whole scope when stdin closes (ssh gone).

Commands (each prints one JSON line on stdout, except `serve`):
  locate <sha256> <name>   is this APK in the store?
  put <sha256> <name>      store stdin as this APK; the hash is checked
  adopt <abs-path>         register a file that is already on this host
  tools                    the MCP tool list of the installed droidasc
  guide                    docs/AGENT_GUIDE.md of the installed version
  status                   limits and processes of the running instances
  serve <sha256> <name>    run the MCP server on stdio, with limits
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time

SLICE = "droidascremote.slice"
CGROUP_ROOT = Path("/sys/fs/cgroup")
OOM_SCORE_ADJ = 900
SHA_RE = re.compile(r"[0-9a-f]{64}")
SIZE_RE = re.compile(r"[1-9][0-9]*[KMG]")


def version_dir() -> Path:
    return Path(__file__).resolve().parents[1]


def root_dir() -> Path:
    return version_dir().parent


def safe_name(name: str) -> str:
    """A file name that is safe in a shell command and keeps its extension."""
    name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(name)).lstrip(".-")
    return name[-120:] or "input.apk"


def apk_path(sha: str, name: str) -> Path:
    if not SHA_RE.fullmatch(sha):
        raise SystemExit(f"not a sha256: {sha!r}")
    return root_dir() / "apks" / sha / safe_name(name)


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fp:
        for block in iter(lambda: fp.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def cmd_locate(args) -> int:
    path = apk_path(args.sha, args.name)
    emit({"present": path.is_file(), "path": str(path)})
    return 0


def cmd_put(args) -> int:
    path = apk_path(args.sha, args.name)
    if path.is_file():
        emit({"present": True, "path": str(path), "stored": False})
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(f".{path.name}.part.{os.getpid()}")
    digest = hashlib.sha256()
    size = 0
    try:
        with open(part, "wb") as fp:
            for block in iter(lambda: sys.stdin.buffer.read(1 << 20), b""):
                digest.update(block)
                fp.write(block)
                size += len(block)
        if digest.hexdigest() != args.sha:
            raise SystemExit(f"upload hash mismatch: got {digest.hexdigest()} ({size} bytes)")
        os.replace(part, path)
    finally:
        if part.exists():
            part.unlink()
    emit({"present": True, "path": str(path), "stored": True, "size": size})
    return 0


def cmd_adopt(args) -> int:
    """Register a file of this host without copying it: a link in the store.

    The link keeps names and comments (<apk>.asc.json) in the store, so the
    directory of the original file is never written to.
    """
    source = Path(args.path)
    if not source.is_absolute() or not source.is_file():
        raise SystemExit(f"not an absolute path of a file on this host: {args.path}")
    source = source.resolve()
    sha = sha256_of(source)
    path = apk_path(sha, source.name)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(source, path)
    emit({"sha256": sha, "name": path.name, "path": str(path), "size": source.stat().st_size})
    return 0


def manifest() -> dict:
    try:
        return json.loads((version_dir() / "MANIFEST.json").read_text())
    except (OSError, ValueError):
        return {}


def cmd_tools(args) -> int:
    python = version_dir() / "venv" / "bin" / "python"
    code = (
        "import json,sys;from droidasc.mcp_server import MCP_TOOLS;"
        "json.dump(MCP_TOOLS,sys.stdout,separators=(',',':'))"
    )
    tools = json.loads(subprocess.check_output([str(python), "-c", code]))
    emit({"version": version_dir().name, "manifest": manifest(), "tools": tools})
    return 0


def cmd_guide(args) -> int:
    path = version_dir() / "docs" / "AGENT_GUIDE.md"
    emit({"version": version_dir().name, "text": path.read_text(encoding="utf-8")})
    return 0


def slice_cgroup():
    """The cgroup directory of our slice, or None when nothing runs in it."""
    uid = os.getuid()
    path = CGROUP_ROOT / "user.slice" / f"user-{uid}.slice" / f"user@{uid}.service" / SLICE
    return path if path.is_dir() else None


def read_text(path: Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def cmd_status(args) -> int:
    base = slice_cgroup()
    out = {"version": version_dir().name, "manifest": manifest(), "slice": SLICE, "instances": []}
    if base is not None:
        out["slice_memory_max"] = read_text(base / "memory.max")
        out["slice_cpu_max"] = read_text(base / "cpu.max")
        out["slice_memory_current"] = read_text(base / "memory.current")
        for scope in sorted(base.glob("*.scope")):
            procs = []
            for pid in read_text(scope / "cgroup.procs").split():
                cmdline = read_text(Path("/proc") / pid / "cmdline").replace("\0", " ").strip()
                procs.append({
                    "pid": int(pid),
                    "oom_score_adj": read_text(Path("/proc") / pid / "oom_score_adj"),
                    "cmd": cmdline[:160],
                })
            out["instances"].append({
                "scope": scope.name,
                "memory_max": read_text(scope / "memory.max"),
                "memory_high": read_text(scope / "memory.high"),
                "memory_swap_max": read_text(scope / "memory.swap.max"),
                "memory_current": read_text(scope / "memory.current"),
                "memory_peak": read_text(scope / "memory.peak"),
                "cpu_max": read_text(scope / "cpu.max"),
                "cpu_weight": read_text(scope / "cpu.weight"),
                "pids_max": read_text(scope / "pids.max"),
                "oom_group": read_text(scope / "memory.oom.group"),
                "procs": procs,
            })
    emit(out)
    return 0


def high_mark(mem: str) -> str:
    """Seven eighths of a size such as 6G, as a number of bytes."""
    unit = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}[mem[-1]]
    return str(int(mem[:-1]) * unit * 7 // 8)


def cmd_serve(args) -> int:
    """Enter a limited systemd scope, then run the supervisor in it."""
    path = apk_path(args.sha, args.name)
    if not path.is_file():
        raise SystemExit(f"APK is not in the store: {path}")
    for size in (args.mem, args.mem_total):
        if not SIZE_RE.fullmatch(size):
            raise SystemExit(f"expected a size such as 6G or 512M, got {size!r}")
    if not shutil.which("systemd-run"):
        raise SystemExit("systemd-run not found: refusing to start without a memory limit")
    # One cap for all instances together, whatever number of clients start them.
    # --runtime: kept in /run only, gone after a reboot.
    subprocess.run(
        ["systemctl", "--user", "set-property", "--runtime", SLICE,
         f"MemoryMax={args.mem_total}", "MemorySwapMax=0",
         f"CPUQuota={args.cpu}%", "CPUWeight=20"],
        check=True, stdout=subprocess.DEVNULL,
    )
    unit = f"droidasc-remote-{args.sha[:12]}-{os.getpid()}"
    command = [
        "systemd-run", "--user", "--scope", "--quiet", "--collect",
        f"--unit={unit}", f"--slice={SLICE}",
        "-p", f"MemoryMax={args.mem}",
        "-p", f"MemoryHigh={high_mark(args.mem)}",
        "-p", "MemorySwapMax=0",
        "-p", f"CPUQuota={args.cpu}%",
        "-p", "CPUWeight=20",
        "-p", "TasksMax=256",
        "-p", "OOMPolicy=kill",
        "--", sys.executable, str(Path(__file__).resolve()), "_inside",
        str(path), "--threads", str(args.threads), "--idle", str(args.idle),
    ]
    os.execvp(command[0], command)


def server_env() -> dict:
    env = dict(os.environ)
    root = root_dir()
    jdk = root / "jdk" / "current"
    if (jdk / "bin" / "javac").is_file():
        env["JAVA_HOME"] = str(jdk)
        env["PATH"] = f"{jdk / 'bin'}{os.pathsep}{env.get('PATH', '')}"
    jars = sorted(str(jar) for jar in (root / "classpath").glob("*.jar"))
    if jars:
        env["ASC_CLASSPATH"] = os.pathsep.join(jars)
    env.pop("CP", None)
    env["DROIDASC_CACHE_DIR"] = str(root / "cache")
    env["PYTHONUNBUFFERED"] = "1"
    return env


def kill_others(child) -> None:
    """Kill every other process of our scope; without cgroups, the child's group."""
    try:
        own = Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]
        procs = CGROUP_ROOT / own.lstrip("/") / "cgroup.procs"
        in_scope = own.endswith(".scope") and procs.is_file()
    except (OSError, IndexError):
        in_scope = False
    if in_scope:
        for _ in range(3):
            pids = [int(pid) for pid in procs.read_text().split() if int(pid) != os.getpid()]
            if not pids:
                return
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            time.sleep(0.1)
        return
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def cmd_inside(args) -> int:
    """Supervisor: pass stdin on to the server and kill it when stdin ends."""
    try:
        Path("/proc/self/oom_score_adj").write_text(str(OOM_SCORE_ADJ))
    except OSError:
        pass
    try:
        os.nice(10)
    except OSError:
        pass
    apk = Path(args.apk)
    command = [
        str(version_dir() / "venv" / "bin" / "python"), "-m", "droidasc", "mcp", str(apk),
        "--threads", str(args.threads),
        "--project", str(apk.parent / (apk.name + ".asc.json")),
    ]
    # A session of its own, so the fallback of kill_others reaches javac too.
    child = subprocess.Popen(command, stdin=subprocess.PIPE, env=server_env(),
                             start_new_session=True)
    done = threading.Event()

    def finish(reason: str, code: int) -> None:
        if done.is_set():
            return
        done.set()
        try:
            child.stdin.close()
        except OSError:
            pass
        try:
            child.wait(timeout=args.grace)
        except subprocess.TimeoutExpired:
            pass
        kill_others(child)
        sys.stderr.write(f"droidasc-remote: server stopped ({reason})\n")
        sys.stderr.flush()
        os._exit(code)

    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, lambda number, frame: finish(f"signal {number}", 128 + number))

    def relay() -> None:
        last = time.monotonic()
        reason = "stdin closed"
        while True:
            ready, _, _ = select.select([0], [], [], 5.0)
            if not ready:
                if args.idle and time.monotonic() - last > args.idle:
                    reason = f"idle for {args.idle}s"
                    break
                continue
            data = os.read(0, 1 << 16)
            if not data:
                break
            last = time.monotonic()
            try:
                child.stdin.write(data)
                child.stdin.flush()
            except OSError:
                reason = "server closed its input"
                break
        finish(reason, 0)

    threading.Thread(target=relay, daemon=True).start()
    code = child.wait()
    if not done.is_set():
        finish(f"server exited with {code}", code if code >= 0 else 1)
    time.sleep(args.grace + 2)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("locate", "put"):
        p = sub.add_parser(name)
        p.add_argument("sha")
        p.add_argument("name")
    p = sub.add_parser("adopt")
    p.add_argument("path")
    sub.add_parser("tools")
    sub.add_parser("guide")
    sub.add_parser("status")
    p = sub.add_parser("serve")
    p.add_argument("sha")
    p.add_argument("name")
    p.add_argument("--threads", type=int, default=2)
    p.add_argument("--mem", default="6G")
    p.add_argument("--mem-total", default="8G")
    p.add_argument("--cpu", type=int, default=200)
    p.add_argument("--idle", type=int, default=7200)
    p = sub.add_parser("_inside")
    p.add_argument("apk")
    p.add_argument("--threads", type=int, default=2)
    p.add_argument("--idle", type=int, default=7200)
    p.add_argument("--grace", type=float, default=2.0)
    args = parser.parse_args(argv)
    handler = {
        "locate": cmd_locate, "put": cmd_put, "adopt": cmd_adopt, "tools": cmd_tools,
        "guide": cmd_guide,
        "status": cmd_status, "serve": cmd_serve, "_inside": cmd_inside,
    }[args.command]
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
