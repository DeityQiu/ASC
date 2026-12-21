"""Tests of skills/droid-asc: the remote launcher, its proxy, the host helper
and the client setup script. No network: `ssh` is replaced by a local stand-in
that runs the real host helper in a temporary directory and a small fake MCP
server in place of `droidasc mcp`.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "droid-asc"
HOST_SCRIPT = SKILL / "remote" / "asc_remote_host.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


asc_remote = load("asc_remote", SKILL / "scripts" / "asc_remote.py")
setup_clients = load("setup_clients", SKILL / "scripts" / "setup_clients.py")

# Stands in for `ssh host`: gets the remote command line as its last argument.
FAKE_SSH = textwrap.dedent('''
    import json, os, shlex, subprocess, sys
    home = os.environ["FAKE_REMOTE_HOME"]
    words = shlex.split(sys.argv[-1])
    assert words[0] == "python3" and words[1].endswith("/bin/asc_remote_host.py"), words
    script = os.path.join(home, words[1])
    command = words[2]
    with open(os.path.join(home, "calls.log"), "a") as log:
        log.write(command + "\\n")
    if command == "tools":
        tools = [
            {"name": "get_apk_summary", "description": "d", "inputSchema": {"type": "object"}},
            {"name": "echo", "description": "d", "inputSchema": {"type": "object"},
             "annotations": {"readOnlyHint": True}, "futureField": [1, 2]}]
        if os.environ.get("FAKE_REMOTE_OPEN_APK"):
            tools.append({"name": "open_apk", "description": "the server's own",
                          "inputSchema": {"type": "object", "properties": {"apk_path": {"type": "string"}}}})
        print(json.dumps({"version": "abc1234", "tools": tools}))
    elif command == "serve":
        apk = words[4]
        for line in sys.stdin:
            message = json.loads(line)
            if "id" not in message:
                continue
            if message["method"] == "initialize":
                result = {"serverInfo": {"name": "fake", "version": "9"}}
            else:
                name = message["params"]["name"]
                if name == "crash":
                    sys.exit(3)
                if name == "slow":   # reports progress, then runs until it is cancelled
                    token = message["params"]["_meta"]["progressToken"]
                    print(json.dumps({"jsonrpc": "2.0", "method": "notifications/progress",
                                      "params": {"progressToken": token, "progress": 1, "total": 9}}), flush=True)
                    cancel = json.loads(sys.stdin.readline())
                    with open(os.path.join(home, "cancelled.json"), "w") as fp:
                        json.dump({"cancel": cancel, "own_id": message["id"]}, fp)
                    continue   # a cancelled request gets no reply
                payload = {"apk": apk, "tool": name, "args": message["params"].get("arguments"),
                           "pid": os.getpid(), "serve_args": words[5:]}
                result = {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False,
                          "structuredContent": {"new": True}, "_meta": {"server": "1.0.0+abc1234"}}
            print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
    else:
        sys.exit(subprocess.call([sys.executable, script] + words[2:]))
''')


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # a zombie is still listed: ask ps
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
        return bool(state.strip()) and not state.strip().startswith("Z")
    except OSError:
        return True


class RemoteCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="asc-remote-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "remote-home"
        self.version = self.home / ".local/share/droidasc-remote/current"
        (self.version / "bin").mkdir(parents=True)
        shutil.copy(HOST_SCRIPT, self.version / "bin" / "asc_remote_host.py")
        self.store = self.version.parent / "apks"
        fake = self.tmp / "fake_ssh.py"
        fake.write_text(FAKE_SSH)
        os.environ["FAKE_REMOTE_HOME"] = str(self.home)
        self.addCleanup(os.environ.pop, "FAKE_REMOTE_HOME", None)
        self.cfg = asc_remote.Config({"DROIDASC_REMOTE_SSH_MUX": "0"})
        self.cfg.ssh = [sys.executable, str(fake)]
        self.apk = self.make_apk("app one.apk", b"PK\x03\x04 first")

    def make_apk(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def calls(self) -> list:
        log = self.home / "calls.log"
        return log.read_text().split() if log.exists() else []

    def host(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(self.version / "bin" / "asc_remote_host.py"), *args],
                              input=stdin, capture_output=True)


class HostStoreTests(RemoteCase):
    def test_put_checks_the_hash_and_keeps_nothing_on_mismatch(self):
        data = b"PK\x03\x04 payload"
        sha = hashlib.sha256(data).hexdigest()
        bad = self.host("put", "0" * 64, "x.apk", stdin=data)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"hash mismatch", bad.stderr)
        self.assertEqual(list((self.store / ("0" * 64)).iterdir()), [])
        good = json.loads(self.host("put", sha, "x.apk", stdin=data).stdout)
        self.assertTrue(good["stored"])
        self.assertEqual(Path(good["path"]).read_bytes(), data)
        again = json.loads(self.host("put", sha, "x.apk", stdin=b"").stdout)
        self.assertFalse(again["stored"])

    def test_names_are_made_safe_and_stay_in_the_store(self):
        data = b"x"
        sha = hashlib.sha256(data).hexdigest()
        out = json.loads(self.host("put", sha, "../../evil $(x);.apk", stdin=data).stdout)
        path = Path(out["path"])
        self.assertEqual(path.parent, (self.store / sha).resolve())
        self.assertRegex(path.name, r"^[A-Za-z0-9._-]+\.apk$")
        self.assertNotEqual(self.host("locate", "../x", "a.apk").returncode, 0)

    def test_adopt_links_a_host_file_and_leaves_its_directory_alone(self):
        source_dir = self.tmp / "downloads"
        source_dir.mkdir()
        source = source_dir / "Remote.apk"
        source.write_bytes(b"PK remote")
        out = json.loads(self.host("adopt", str(source)).stdout)
        self.assertEqual(out["sha256"], hashlib.sha256(b"PK remote").hexdigest())
        linked = Path(out["path"])
        self.assertTrue(linked.is_symlink())
        self.assertEqual(linked.resolve(), source.resolve())
        self.assertEqual(linked.parent.parent, self.store.resolve())
        self.assertEqual([p.name for p in source_dir.iterdir()], ["Remote.apk"])
        self.assertNotEqual(self.host("adopt", "relative.apk").returncode, 0)

    def test_serve_refuses_a_missing_apk_and_a_bad_size(self):
        self.assertIn(b"not in the store", self.host("serve", "a" * 64, "x.apk").stderr)
        data = b"y"
        sha = hashlib.sha256(data).hexdigest()
        self.host("put", sha, "x.apk", stdin=data)
        bad = self.host("serve", sha, "x.apk", "--mem", "lots")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"expected a size", bad.stderr)

    def test_memory_high_mark(self):
        host = load("asc_remote_host", HOST_SCRIPT)
        self.assertEqual(host.high_mark("8G"), str(7 << 30))
        self.assertEqual(host.high_mark("512M"), str(448 << 20))


class SupervisorTests(RemoteCase):
    """`_inside`: when stdin ends, the server and what it started must be gone."""

    @staticmethod
    def _in_linux_scope() -> bool:
        try:
            own = Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]
            procs = Path("/sys/fs/cgroup") / own.lstrip("/") / "cgroup.procs"
            return own.endswith(".scope") and procs.is_file()
        except (OSError, IndexError):
            return False

    @classmethod
    def _can_spawn_isolated_scope(cls) -> bool:
        if not hasattr(cls, "_isolated_scope_ok"):
            ok = False
            if shutil.which("systemd-run"):
                try:
                    res = subprocess.run(
                        ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "true"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                    )
                    ok = res.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    ok = False
            cls._isolated_scope_ok = ok
        return cls._isolated_scope_ok

    def start(self, server_script: str):
        bin_dir = self.version / "venv" / "bin"
        bin_dir.mkdir(parents=True)
        python = bin_dir / "python"
        python.write_text("#!/bin/sh\n" + server_script)
        python.chmod(0o755)
        apk = self.tmp / "a.apk"
        apk.write_bytes(b"x")
        cmd = [
            sys.executable, str(self.version / "bin" / "asc_remote_host.py"),
            "_inside", str(apk), "--grace", "0.5",
        ]
        # `_inside` calls `kill_others()`, which SIGKILLs every other PID in its
        # Linux systemd `.scope`.  When the test runner itself runs inside a
        # `.scope` (e.g., an SSH `session-*.scope` or an outer `systemd-run
        # --scope`), launching `_inside` directly would inherit the test runner's
        # scope and kill the test process (or hit PermissionError on root sshd).
        # Mirror production `cmd_serve` by isolating `_inside` in its own
        # transient user scope when available, or skip explicitly otherwise.
        if self._in_linux_scope():
            if not self._can_spawn_isolated_scope():
                self.skipTest(
                    "running inside a shared Linux systemd .scope without systemd-run --user "
                    "to isolate _inside; asc_remote_host.kill_others() requires its own scope"
                )
            cmd = ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--", *cmd]
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.stdout.close)
        return proc

    def pids(self) -> list:
        deadline = time.time() + 10
        path = self.tmp / "pids"
        while time.time() < deadline:
            if path.exists() and len(path.read_text().split()) == 2:
                return [int(p) for p in path.read_text().split()]
            time.sleep(0.05)
        self.fail("the fake server did not start")

    def assert_all_gone(self, pids):
        deadline = time.time() + 10
        while time.time() < deadline and any(alive(p) for p in pids):
            time.sleep(0.1)
        self.assertEqual([p for p in pids if alive(p)], [])

    def test_stdin_is_passed_on_and_its_end_kills_the_helper_process_too(self):
        # The server ends by itself at end of input; the helper it started would stay.
        proc = self.start(f'sleep 300 &\necho "$$ $!" > "{self.tmp}/pids"\nexec cat\n')
        pids = self.pids()
        proc.stdin.write(b"hello\n")
        proc.stdin.flush()
        self.assertEqual(proc.stdout.readline(), b"hello\n")
        proc.stdin.close()
        self.assertEqual(proc.wait(timeout=15), 0)
        self.assertIn(b"stdin closed", proc.stderr.read())
        self.assert_all_gone(pids)

    def test_a_server_that_ignores_the_end_of_input_is_killed(self):
        proc = self.start(
            f'sleep 300 &\necho "$$ $!" > "{self.tmp}/pids"\ntrap "" TERM HUP INT\n'
            'while true; do sleep 1; done\n')
        pids = self.pids()
        proc.stdin.close()
        proc.wait(timeout=15)
        self.assert_all_gone(pids)

    def test_the_server_gets_a_project_file_in_the_store_and_the_thread_count(self):
        proc = self.start(f'echo "$$ $$" > "{self.tmp}/pids"\necho "$@"\necho "$DROIDASC_CACHE_DIR"\nexec cat\n')
        self.pids()
        args = proc.stdout.readline().decode().split()
        cache = proc.stdout.readline().decode().strip()
        proc.stdin.close()
        proc.wait(timeout=15)
        apk = str(self.tmp / "a.apk")
        self.assertEqual(args, ["-m", "droidasc", "mcp", apk, "--threads", "2", "--project", apk + ".asc.json"])
        self.assertEqual(Path(cache), (self.version.parent / "cache").resolve())


class ProxyTests(RemoteCase):
    def setUp(self):
        super().setUp()
        self.proxy = asc_remote.Proxy(self.cfg)
        self.addCleanup(self.proxy.close_all)
        self.next_id = 0

    def rpc(self, method, params=None):
        self.next_id += 1
        reply = self.proxy.handle({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}})
        self.assertEqual(reply["id"], self.next_id)
        return reply

    def tool(self, name, **arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})["result"]
        return result["isError"], json.loads(result["content"][0]["text"])

    def test_initialize_and_tool_list(self):
        reply = self.rpc("initialize", {"protocolVersion": "2025-06-18"})["result"]
        self.assertEqual(reply["protocolVersion"], "2025-06-18")
        self.assertEqual(reply["serverInfo"]["name"], "droidasc-remote")
        self.assertIsNone(self.proxy.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = self.rpc("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["open_apk", "get_apk_summary", "echo"])
        self.assertEqual(self.rpc("ping")["result"], {})
        self.assertEqual(self.rpc("no/such")["error"]["code"], -32601)

    def test_unknown_fields_of_a_newer_server_pass_through(self):
        tools = self.rpc("tools/list")["result"]["tools"]
        echo = next(t for t in tools if t["name"] == "echo")
        self.assertEqual(echo["annotations"], {"readOnlyHint": True})
        self.assertEqual(echo["futureField"], [1, 2])
        self.tool("open_apk", path=str(self.apk))
        result = self.rpc("tools/call", {"name": "echo", "arguments": {"x": {"nested": [1]}}})["result"]
        self.assertEqual(result["structuredContent"], {"new": True})
        self.assertEqual(result["_meta"], {"server": "1.0.0+abc1234"})
        self.assertEqual(json.loads(result["content"][0]["text"])["args"], {"x": {"nested": [1]}})
        is_error, payload = self.tool("tool_added_later", a=1)   # not in our list: still forwarded
        self.assertFalse(is_error)
        self.assertEqual(payload["tool"], "tool_added_later")

    def test_the_proxy_gives_way_to_an_open_apk_of_the_server(self):
        os.environ["FAKE_REMOTE_OPEN_APK"] = "1"
        self.addCleanup(os.environ.pop, "FAKE_REMOTE_OPEN_APK", None)
        tools = self.rpc("tools/list")["result"]["tools"]
        listed = [t for t in tools if t["name"] == "open_apk"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["description"], "the server's own")
        # The call still uploads and starts the instance here, with the server's argument name.
        is_error, reply = self.tool("open_apk", apk_path=str(self.apk))
        self.assertFalse(is_error)
        self.assertTrue(reply["uploaded"])
        self.assertEqual(self.tool("echo")[1]["apk"], "app_one.apk")

    def test_the_guide_is_a_resource_read_from_the_installed_version(self):
        docs = self.version / "docs"
        docs.mkdir()
        (docs / "AGENT_GUIDE.md").write_text("# guide of this version\n")
        self.assertIn("resources", self.rpc("initialize")["result"]["capabilities"])
        listed = self.rpc("resources/list")["result"]["resources"]
        self.assertEqual([r["uri"] for r in listed], ["droidasc://guide/asc-comments"])
        content = self.rpc("resources/read", {"uri": listed[0]["uri"]})["result"]["contents"][0]
        self.assertEqual(content["text"], "# guide of this version\n")
        self.assertEqual(content["uri"], listed[0]["uri"])
        self.rpc("resources/read", {"uri": listed[0]["uri"]})
        self.assertEqual(self.calls().count("guide"), 1)   # fetched once, no APK needed

    def test_a_missing_guide_is_an_error_not_a_placeholder(self):
        self.assertIn("cannot read the guide", self.rpc("resources/read", {"uri": "x"})["error"]["message"])

    def test_open_apk_adds_little_to_the_tool_list(self):
        added = len(json.dumps(asc_remote.OPEN_APK_TOOL, separators=(",", ":")))
        self.assertLess(added, 400)

    def test_a_call_before_open_apk_says_what_to_do(self):
        is_error, payload = self.tool("echo")
        self.assertTrue(is_error)
        self.assertIn("open_apk", payload["error"])
        is_error, payload = self.tool("open_apk", path=str(self.tmp / "missing.apk"))
        self.assertTrue(is_error)
        self.assertIn("no such file", payload["error"])

    def test_upload_happens_once_per_content(self):
        is_error, first = self.tool("open_apk", path=str(self.apk))
        self.assertFalse(is_error)
        self.assertTrue(first["uploaded"])
        self.assertFalse(first["reused_instance"])
        self.assertEqual(first["apk"], "app_one.apk")
        self.assertEqual(first["remote_version"], "abc1234")
        self.assertEqual(first["server"], {"name": "fake", "version": "9"})
        self.assertEqual(first["summary"]["tool"], "get_apk_summary")
        _, again = self.tool("open_apk", path=str(self.apk))
        self.assertFalse(again["uploaded"])
        self.assertTrue(again["reused_instance"])
        self.proxy.close_all()
        other = asc_remote.Proxy(self.cfg)   # a later session
        self.addCleanup(other.close_all)
        reply = other.open_apk(str(self.apk))
        self.assertFalse(reply["uploaded"])
        self.assertEqual(self.calls().count("put"), 1)
        stored = Path(first["remote_path"].split(":", 1)[1])
        self.assertEqual(stored.read_bytes(), self.apk.read_bytes())

    def test_calls_go_to_the_open_apk_with_the_limits(self):
        self.tool("open_apk", path=str(self.apk))
        is_error, payload = self.tool("echo", value=1)
        self.assertFalse(is_error)
        self.assertEqual(payload["apk"], "app_one.apk")
        self.assertEqual(payload["args"], {"value": 1})
        self.assertEqual(payload["serve_args"],
                         ["--threads", "2", "--mem", "6G", "--mem-total", "8G", "--cpu", "200"])

    def test_switching_and_the_limit_on_open_instances(self):
        second = self.make_apk("two.apk", b"PK second")
        third = self.make_apk("three.apk", b"PK third")
        self.tool("open_apk", path=str(self.apk))
        pid_one = self.tool("echo")[1]["pid"]
        self.tool("open_apk", path=str(second))
        self.assertEqual(self.tool("echo")[1]["apk"], "two.apk")
        _, back = self.tool("open_apk", path=str(self.apk))
        self.assertTrue(back["reused_instance"])
        self.assertEqual(self.tool("echo")[1]["pid"], pid_one)
        _, reply = self.tool("open_apk", path=str(third))   # max_open is 2: the oldest goes
        self.assertEqual(sorted(reply["open"]), ["app_one.apk", "three.apk"])
        self.assertEqual(len(self.proxy.backends), 2)

    def test_an_instance_that_died_is_started_again(self):
        self.tool("open_apk", path=str(self.apk))
        pid = self.tool("echo")[1]["pid"]
        is_error, payload = self.tool("crash")   # dies; started again; dies again
        self.assertTrue(is_error)
        self.assertIn("BackendDied", payload["error"])
        is_error, payload = self.tool("echo")
        self.assertFalse(is_error)
        self.assertNotEqual(payload["pid"], pid)
        self.assertEqual(self.calls().count("put"), 1)

    def test_an_idle_instance_is_closed_and_comes_back_on_the_next_call(self):
        self.tool("open_apk", path=str(self.apk))
        backend = next(iter(self.proxy.backends.values()))
        pid = self.tool("echo")[1]["pid"]
        backend.last_used -= self.cfg.idle + 1
        self.proxy.close_idle()
        self.assertEqual(self.proxy.backends, {})
        self.assertIsNotNone(backend.proc.poll())
        is_error, payload = self.tool("echo")
        self.assertFalse(is_error)
        self.assertNotEqual(payload["pid"], pid)

    def test_serve_loop_over_pipes_closes_the_instances_at_end_of_input(self):
        to_proxy_r, to_proxy_w = os.pipe()
        from_proxy_r, from_proxy_w = os.pipe()
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": "a", "method": "tools/call",
             "params": {"name": "open_apk", "arguments": {"path": str(self.apk)}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {}}},
        ]
        os.write(to_proxy_w, b"".join(json.dumps(r).encode() + b"\n" for r in requests) + b"not json\n")
        os.close(to_proxy_w)
        self.proxy.serve(to_proxy_r, from_proxy_w)
        os.close(from_proxy_w)
        with os.fdopen(from_proxy_r, "rb") as fp:
            replies = [json.loads(line) for line in fp]
        os.close(to_proxy_r)
        self.assertEqual([r["id"] for r in replies], [1, "a", 3, None])
        self.assertEqual(replies[3]["error"]["code"], -32700)
        pid = json.loads(replies[2]["result"]["content"][0]["text"])["pid"]
        self.assertEqual(self.proxy.backends, {})
        self.assertFalse(alive(pid))

    def test_progress_comes_through_and_a_cancellation_reaches_the_server(self):
        import threading
        to_proxy_r, to_proxy_w = os.pipe()
        from_proxy_r, from_proxy_w = os.pipe()
        thread = threading.Thread(target=self.proxy.serve, args=(to_proxy_r, from_proxy_w))
        thread.start()
        reader = os.fdopen(from_proxy_r, "rb")

        def send(message):
            os.write(to_proxy_w, json.dumps(message).encode() + b"\n")

        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "open_apk", "arguments": {"path": str(self.apk)}}})
            self.assertEqual(json.loads(reader.readline())["id"], 1)
            send({"jsonrpc": "2.0", "id": "slow-1", "method": "tools/call",
                  "params": {"name": "slow", "arguments": {}, "_meta": {"progressToken": "tok"}}})
            progress = json.loads(reader.readline())
            self.assertEqual(progress["method"], "notifications/progress")
            self.assertEqual(progress["params"], {"progressToken": "tok", "progress": 1, "total": 9})
            # Behind the running call: one request that is cancelled before it starts, one that is not.
            send({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 5}})
            send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "slow-1"}})
            send({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            self.assertEqual(json.loads(reader.readline())["id"], 6)   # no reply to "slow-1" or to 5
        finally:
            os.close(to_proxy_w)
            thread.join(timeout=20)
            os.close(from_proxy_w)
            rest = reader.read()
            reader.close()
            os.close(to_proxy_r)
        self.assertFalse(thread.is_alive())
        self.assertEqual(rest, b"")
        seen = json.loads((self.home / "cancelled.json").read_text())
        self.assertEqual(seen["cancel"]["method"], "notifications/cancelled")
        self.assertEqual(seen["cancel"]["params"]["requestId"], seen["own_id"])   # the server's id, not ours

    def test_a_file_on_the_host_is_not_uploaded(self):
        on_host = self.make_apk("on-host.apk", b"PK on host")
        _, reply = self.tool("open_apk", path=f"{self.cfg.host}:{on_host}")
        self.assertFalse(reply["uploaded"])
        self.assertNotIn("put", self.calls())
        self.assertEqual(self.tool("echo")[1]["apk"], "on-host.apk")


class ConfigTests(unittest.TestCase):
    def test_helper_commands_do_not_read_the_mcp_messages_on_stdin(self):
        read_end, write_end = os.pipe()
        os.write(write_end, b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n')
        os.close(write_end)
        saved = os.dup(0)
        os.dup2(read_end, 0)
        try:
            reply = asc_remote.run_json([
                sys.executable, "-c", "import sys, json; print(json.dumps({'read': len(sys.stdin.read())}))"])
            left = os.read(0, 100)
        finally:
            os.dup2(saved, 0)
            os.close(saved)
            os.close(read_end)
        self.assertEqual(reply, {"read": 0})
        self.assertIn(b"initialize", left)

    def test_defaults_and_overrides(self):
        cfg = asc_remote.Config({"DROIDASC_REMOTE_SSH_MUX": "0"})
        self.assertEqual((cfg.host, cfg.version, cfg.threads, cfg.mem), ("bst", "current", 2, "6G"))
        self.assertEqual(cfg.ssh[-1], "bst")
        self.assertNotIn("ControlMaster=auto", cfg.ssh)
        cfg = asc_remote.Config({"DROIDASC_REMOTE_HOST": "h", "DROIDASC_REMOTE_VERSION": "92867df",
                                 "DROIDASC_REMOTE_THREADS": "1", "DROIDASC_REMOTE_SSH_MUX": "0"})
        command = cfg.serve("a" * 64, "x.apk")
        self.assertEqual(command[-2], "h")
        self.assertIn(".local/share/droidasc-remote/92867df/bin/asc_remote_host.py serve", command[-1])
        self.assertIn("--threads 1", command[-1])

    def test_a_version_that_is_not_a_commit_is_refused(self):
        with self.assertRaises(SystemExit):
            asc_remote.Config({"DROIDASC_REMOTE_VERSION": "../x; rm"})

    def test_remote_arguments_are_quoted(self):
        cfg = asc_remote.Config({"DROIDASC_REMOTE_SSH_MUX": "0"})
        self.assertIn("'/a b/$(x).apk'", cfg.remote("adopt", "/a b/$(x).apk")[-1])


class SetupClientsTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="asc-clients-test-"))
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        self.claude = self.home / ".claude.json"
        self.claude.write_text(json.dumps(
            {"numStartups": 3, "mcpServers": {"jadx-ai-mcp": {"command": "uv", "env": {"TOKEN": "secret"}}}},
            indent=2))
        self.agy = self.home / ".gemini/config/mcp_config.json"
        self.agy.parent.mkdir(parents=True)
        self.agy.write_text(json.dumps({"mcpServers": {"ida": {"command": "uvx"}}}, indent=2) + "\n")
        other = self.home / ".claude/skills/other"
        other.mkdir(parents=True)
        (other / "SKILL.md").write_text("theirs")

    def run_setup(self, *args) -> str:
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(setup_clients.main([*args, "--home", str(self.home)]), 0)
        return out.getvalue()

    def snapshot(self) -> dict:
        return {str(p.relative_to(self.home)): p.read_bytes() for p in self.home.rglob("*") if p.is_file()}

    def test_dry_run_writes_nothing_and_shows_only_our_entry(self):
        before = self.snapshot()
        out = self.run_setup("install", "--client", "all", "--dry-run")
        self.assertEqual(self.snapshot(), before)
        self.assertIn('+  "droid-asc": {', out)
        self.assertNotIn("secret", out)
        self.assertIn("dry run", out)

    def test_install_adds_one_entry_and_the_skill_and_is_idempotent(self):
        self.run_setup("install", "--client", "all")
        claude = json.loads(self.claude.read_text())
        self.assertEqual(claude["numStartups"], 3)
        self.assertEqual(claude["mcpServers"]["jadx-ai-mcp"], {"command": "uv", "env": {"TOKEN": "secret"}})
        entry = claude["mcpServers"]["droid-asc"]
        self.assertEqual(entry["type"], "stdio")
        self.assertEqual(entry["args"], [str(self.home / ".claude/skills/droid-asc/scripts/asc_remote.py"), "proxy"])
        agy = json.loads(self.agy.read_text())
        self.assertEqual(agy["mcpServers"]["ida"], {"command": "uvx"})
        self.assertEqual(agy["mcpServers"]["droid-asc"]["args"][0],
                         str(self.home / ".gemini/config/skills/droid-asc/scripts/asc_remote.py"))
        self.assertTrue(self.agy.read_text().endswith("\n"))
        for skills in (".claude/skills", ".gemini/config/skills"):
            self.assertEqual((self.home / skills / "droid-asc/SKILL.md").read_bytes(),
                             (SKILL / "SKILL.md").read_bytes())
        self.assertEqual((self.home / ".claude/skills/other/SKILL.md").read_text(), "theirs")
        self.assertEqual(len(list(self.home.glob(".claude.json.bak-droid-asc-*"))), 1)
        before = self.snapshot()
        out = self.run_setup("install", "--client", "all")
        self.assertEqual(self.snapshot(), before)   # no change, so no new backup either
        self.assertIn("no change", out)

    def test_uninstall_removes_only_ours(self):
        original_agy = json.loads(self.agy.read_text())
        self.run_setup("install", "--client", "all")
        mine = self.home / ".claude/skills/droid-asc/notes.txt"
        mine.write_text("the user's own file")
        self.run_setup("uninstall", "--client", "all")
        self.assertNotIn("droid-asc", json.loads(self.claude.read_text())["mcpServers"])
        self.assertIn("jadx-ai-mcp", json.loads(self.claude.read_text())["mcpServers"])
        self.assertEqual(json.loads(self.agy.read_text()), original_agy)
        self.assertFalse((self.home / ".gemini/config/skills/droid-asc").exists())
        self.assertTrue(mine.exists())   # not ours: kept, and so is its directory
        self.assertFalse((self.home / ".claude/skills/droid-asc/SKILL.md").exists())
        self.assertEqual((self.home / ".claude/skills/other/SKILL.md").read_text(), "theirs")


class SkillFileTests(unittest.TestCase):
    def test_frontmatter_is_valid_and_states_the_jadx_rule(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        match = re.match(r"---\n(.*?)\n---\n", text, re.S)
        self.assertIsNotNone(match)
        front = match.group(1)
        self.assertEqual(re.search(r"(?m)^name: (.+)$", front).group(1), "droid-asc")
        self.assertEqual(SKILL.name, "droid-asc")
        folded = re.search(r"(?ms)^description: >-\n((?:  .*\n?)+)", front + "\n")
        self.assertIsNotNone(folded)
        description = " ".join(line.strip() for line in folded.group(1).splitlines())
        self.assertLessEqual(len(description), 1024)
        self.assertEqual({key for key in re.findall(r"(?m)^([A-Za-z-]+):", front)}, {"name", "description"})
        for needle in ("jadx", "jadx-gui", "jadx-mcp", "use Droid ASC first", "fallback", "APK", "DEX"):
            self.assertIn(needle, description)

    def test_every_tool_the_skill_names_exists(self):
        from droidasc.mcp_server import MCP_TOOLS
        known = {tool["name"] for tool in MCP_TOOLS} | {"open_apk"}
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        arguments = {name for tool in MCP_TOOLS for name in tool["inputSchema"].get("properties", {})}
        named = set(re.findall(r"`((?:get|list|find|search|rename|set|open)_[a-z_]+)`", text)) - arguments
        self.assertTrue(named)
        self.assertEqual(named - known, set())
        self.assertTrue({"open_apk", "find_xrefs", "get_dalvik_bytecode", "search_source"} <= named)

    def test_every_shipped_file_exists(self):
        for rel in setup_clients.SHIPPED:
            self.assertTrue((SKILL / rel).is_file(), rel)


if __name__ == "__main__":
    unittest.main()
