#!/usr/bin/env python3
"""Run Droid ASC's MCP server on a remote host and talk to it from here.

Standard library only; this machine only hashes the APK and passes JSON along.

  asc_remote.py proxy [apk]   one MCP server for any number of APKs: adds the
                              tool `open_apk`, starts or reuses a remote
                              `droidasc mcp` for each APK and forwards the calls
  asc_remote.py mcp <apk>     one MCP server for one APK: plain ssh passthrough
  asc_remote.py status        version, limits and processes on the remote host

An APK is a path on this machine (uploaded once, stored by content hash) or
`<host>:/absolute/path` for a file that is already on the remote host.

Settings (environment):
  DROIDASC_REMOTE_HOST       ssh host                          (bst)
  DROIDASC_REMOTE_VERSION    installed version to run          (current)
  DROIDASC_REMOTE_THREADS    droidasc worker threads           (2)
  DROIDASC_REMOTE_MEM        memory limit of one instance      (6G)
  DROIDASC_REMOTE_MEM_TOTAL  memory limit of all instances     (8G)
  DROIDASC_REMOTE_CPU        CPU limit in percent of one core  (200)
  DROIDASC_REMOTE_MAX_OPEN   instances the proxy keeps open    (2)
  DROIDASC_REMOTE_IDLE       seconds before the proxy closes an idle instance (900)
  DROIDASC_REMOTE_SSH_MUX    0: one ssh connection per command, no shared one (1)
"""
import hashlib
import json
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import time

REMOTE_ROOT = ".local/share/droidasc-remote"
PROXY_VERSION = "1"

OPEN_APK_TOOL = {
    "name": "open_apk",
    "description": (
        "Call first: choose the APK that all other tools work on. `path`: a local file "
        "(uploaded once) or 'host:/abs/path' on the remote host. Returns `summary`. "
        "Call again to switch APKs."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    },
}

GUIDE_RESOURCE = {
    "uri": "droidasc://guide/asc-comments",
    "name": "Droid ASC Synthetic Constructs & Agent Guide",
    "mimeType": "text/markdown",
}

INSTRUCTIONS = (
    "Droid ASC Android decompiler, running on a remote host. Call open_apk(path) first; "
    "every other tool then works on that APK."
)


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.host = env.get("DROIDASC_REMOTE_HOST", "bst")
        self.version = env.get("DROIDASC_REMOTE_VERSION", "current")
        self.threads = int(env.get("DROIDASC_REMOTE_THREADS", "2"))
        self.mem = env.get("DROIDASC_REMOTE_MEM", "6G")
        self.mem_total = env.get("DROIDASC_REMOTE_MEM_TOTAL", "8G")
        self.cpu = int(env.get("DROIDASC_REMOTE_CPU", "200"))
        self.max_open = max(1, int(env.get("DROIDASC_REMOTE_MAX_OPEN", "2")))
        self.idle = int(env.get("DROIDASC_REMOTE_IDLE", "900"))
        if not re.fullmatch(r"[0-9a-f]{7,40}|current|previous", self.version):
            raise SystemExit(f"bad DROIDASC_REMOTE_VERSION: {self.version!r}")
        # -T: no terminal. The keep-alive ends a session whose network is gone,
        # which closes the remote stdin, which makes the remote supervisor kill the server.
        self.ssh = [
            "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
        ]
        if env.get("DROIDASC_REMOTE_SSH_MUX", "1") != "0":
            # One ssh connection shared by our commands (a handshake takes seconds).
            # The socket is ours alone; ~/.ssh/config is not touched. The shared
            # connection closes itself two minutes after its last use.
            sockets = f"/tmp/droidasc-remote-{os.getuid()}"
            os.makedirs(sockets, mode=0o700, exist_ok=True)
            self.ssh += ["-o", "ControlMaster=auto", "-o", f"ControlPath={sockets}/%C",
                         "-o", "ControlPersist=120"]
        self.ssh.append(self.host)

    def remote(self, *args) -> list:
        """The local command that runs one command of asc_remote_host.py on the host."""
        script = f"{REMOTE_ROOT}/{self.version}/bin/asc_remote_host.py"
        return self.ssh + [" ".join(shlex.quote(str(a)) for a in ("python3", script) + args)]

    def serve(self, sha: str, name: str) -> list:
        return self.remote(
            "serve", sha, name, "--threads", self.threads, "--mem", self.mem,
            "--mem-total", self.mem_total, "--cpu", self.cpu,
        )


def run_json(command: list, stdin=None) -> dict:
    # Never our own stdin: it carries the MCP messages, and ssh would read them away.
    proc = subprocess.run(command, stdin=subprocess.DEVNULL if stdin is None else stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(f"remote command failed ({proc.returncode}): {detail[-1] if detail else ''}")
    return json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fp:
        for block in iter(lambda: fp.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def ensure_apk(cfg: Config, spec: str) -> dict:
    """Make the APK available on the host. Returns {sha256, name, path, uploaded}."""
    prefix = cfg.host + ":"
    if spec.startswith(prefix) and spec[len(prefix):].startswith("/"):
        info = run_json(cfg.remote("adopt", spec[len(prefix):]))
        info["uploaded"] = False
        return info
    path = os.path.abspath(os.path.expanduser(spec))
    if not os.path.isfile(path):
        raise FileNotFoundError(
            f"no such file on this machine: {path} (for a file on the host, write {cfg.host}:/abs/path)")
    sha = sha256_file(path)
    name = os.path.basename(path)
    found = run_json(cfg.remote("locate", sha, name))
    uploaded = False
    if not found["present"]:
        with open(path, "rb") as fp:
            found = run_json(cfg.remote("put", sha, name), stdin=fp)
        uploaded = True
    return {"sha256": sha, "name": os.path.basename(found["path"]), "path": found["path"],
            "uploaded": uploaded}


class BackendDied(Exception):
    pass


class Backend:
    """One remote `droidasc mcp`, reached through a child process (ssh)."""

    def __init__(self, command: list, info: dict, protocol: str):
        self.command = command
        self.info = info
        self.next_id = 0
        self.last_used = time.monotonic()
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.fd = self.proc.stdout.fileno()
        self.buffer = b""
        reply = self.request("initialize", {
            "protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "droidasc-remote-proxy", "version": PROXY_VERSION},
        })
        self.server_info = (reply.get("result") or {}).get("serverInfo", {})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message: dict) -> None:
        try:
            self.proc.stdin.write(json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n")
            self.proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise BackendDied(str(exc))

    def request(self, method: str, params: dict, client=None, client_id=None):
        """Send one request and return the whole JSON-RPC reply to it.

        With `client` (the proxy) the wait also watches the client: a
        notification of the server (progress) is passed on to it, and when
        the client cancels request `client_id`, the cancellation is passed to
        the server and None is returned: a cancelled request gets no reply.
        (A client that closes its output is still owed the replies to what
        it sent: the call runs on.)
        """
        self.next_id += 1
        self.last_used = time.monotonic()
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        while True:
            while b"\n" not in self.buffer:
                watched = [self.fd]
                if client is not None and not client.eof:
                    watched.append(client.in_fd)
                ready, _, _ = select.select(watched, [], [])
                if self.fd in ready:
                    data = os.read(self.fd, 1 << 16)
                    if not data:
                        raise BackendDied(f"remote server ended (exit {self.proc.poll()})")
                    self.buffer += data
                elif client.read_client() and client.take_cancel(client_id):
                    self.send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                               "params": {"requestId": self.next_id}})
                    return None
            line, self.buffer = self.buffer.split(b"\n", 1)
            try:
                reply = json.loads(line)
            except ValueError:
                continue
            if not isinstance(reply, dict):
                continue
            if reply.get("id") == self.next_id and "method" not in reply:
                self.last_used = time.monotonic()
                return reply
            if client is not None and "method" in reply and "id" not in reply:
                client.write(reply)

    def close(self) -> None:
        """Closing stdin is what stops the remote server; then make sure ssh is gone."""
        for stream in (self.proc.stdin, self.proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        try:
            self.proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


class Proxy:
    """A stdio MCP server that forwards to one remote instance per APK."""

    def __init__(self, cfg: Config, default_apk: str = None):
        self.cfg = cfg
        self.default_apk = default_apk
        self.protocol = "2024-11-05"
        self.backends = {}   # sha256 -> Backend
        self.active = None   # sha256
        self.active_info = None
        self.tools = None
        self.guide = None
        self.remote_version = None
        self.in_fd = self.out_fd = None   # set by serve()
        self.eof = False
        self.inbuf = b""
        self.pending = []                 # messages of the client not handled yet

    # --- remote instances -------------------------------------------------
    def load_tools(self) -> list:
        if self.tools is None:
            reply = run_json(self.cfg.remote("tools"))
            self.remote_version = reply["version"]
            # Passed on as they are, whatever fields or tools a newer server has. If
            # the server lists an `open_apk` of its own, its definition is the one
            # shown; the call still comes through us, since only this side can upload.
            own = [] if any(t.get("name") == "open_apk" for t in reply["tools"]) else [OPEN_APK_TOOL]
            self.tools = own + reply["tools"]
        return self.tools

    def read_guide(self) -> str:
        if self.guide is None:
            self.guide = run_json(self.cfg.remote("guide"))["text"]
        return self.guide

    def start(self, info: dict) -> Backend:
        while len(self.backends) >= self.cfg.max_open:
            oldest = min(self.backends, key=lambda sha: self.backends[sha].last_used)
            self.backends.pop(oldest).close()
        backend = Backend(self.cfg.serve(info["sha256"], info["name"]), info, self.protocol)
        self.backends[info["sha256"]] = backend
        return backend

    def open_apk(self, spec: str) -> dict:
        info = ensure_apk(self.cfg, spec)
        sha = info["sha256"]
        reused = sha in self.backends and self.backends[sha].proc.poll() is None
        if not reused:
            if sha in self.backends:
                self.backends.pop(sha).close()
            self.start(info)
        self.active, self.active_info = sha, info
        backend = self.backends[sha]
        reply = self.forward("tools/call", {"name": "get_apk_summary", "arguments": {}})
        text = reply["result"]["content"][0]["text"] if "result" in reply else json.dumps(reply.get("error"))
        try:
            summary = json.loads(text)
        except ValueError:
            summary = text
        self.load_tools()
        return {
            "apk": info["name"], "sha256": sha, "remote_path": f"{self.cfg.host}:{info['path']}",
            "uploaded": info["uploaded"], "reused_instance": reused,
            "remote_version": self.remote_version, "server": backend.server_info,
            "open": [b.info["name"] for b in self.backends.values()],
            "summary": summary,
        }

    def forward(self, method: str, params: dict, client_id=None):
        """Forward to the active instance; start it again once if it has gone.
        None when the client cancelled the request."""
        client = self if self.in_fd is not None and client_id is not None else None
        if self.active_info is None:
            raise LookupError("No APK is open. Call open_apk with `path` first.")
        backend = self.backends.get(self.active)
        if backend is None:  # closed for being idle; the APK is still on the host
            backend = self.start(self.active_info)
        try:
            return backend.request(method, params, client, client_id)
        except BackendDied:
            backend.close()
            del self.backends[self.active]
            return self.start(self.active_info).request(method, params, client, client_id)

    def close_idle(self) -> None:
        now = time.monotonic()
        for sha in [s for s, b in self.backends.items() if now - b.last_used > self.cfg.idle]:
            sys.stderr.write(f"droidasc-remote: closing idle instance {self.backends[sha].info['name']}\n")
            self.backends.pop(sha).close()   # the next call starts it again

    def close_all(self) -> None:
        for backend in self.backends.values():
            backend.close()
        self.backends.clear()

    # --- MCP --------------------------------------------------------------
    @staticmethod
    def tool_result(payload, is_error=False) -> dict:
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return {"content": [{"type": "text", "text": text}], "isError": is_error}

    def call_tool(self, params: dict, client_id=None):
        name = params.get("name")
        try:
            if name == "open_apk":
                arguments = params.get("arguments") or {}
                strings = [v for v in arguments.values() if isinstance(v, str)]
                path = arguments.get("path") or (strings[0] if len(strings) == 1 else None)
                if not path:
                    raise ValueError("open_apk needs `path`")
                return {"result": self.tool_result(self.open_apk(path))}
            if self.active is None and self.default_apk:
                self.open_apk(self.default_apk)
            reply = self.forward("tools/call", params, client_id)
            if reply is None:
                return None
            return {key: reply[key] for key in ("result", "error") if key in reply}
        except Exception as exc:  # reported to the agent, the proxy keeps running
            return {"result": self.tool_result({"error": f"{type(exc).__name__}: {exc}"}, True)}

    def handle(self, message: dict):
        method = message.get("method")
        if "id" not in message or method is None:
            return None  # a notification, or a reply to something we never sent
        params = message.get("params") or {}
        out = {"jsonrpc": "2.0", "id": message["id"]}
        if method == "initialize":
            self.protocol = params.get("protocolVersion") or self.protocol
            out["result"] = {
                "protocolVersion": self.protocol,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": "droidasc-remote", "version": PROXY_VERSION},
                "instructions": INSTRUCTIONS,
            }
        elif method == "ping":
            out["result"] = {}
        elif method == "tools/list":
            try:
                out["result"] = {"tools": self.load_tools()}
            except Exception as exc:
                out["error"] = {"code": -32000, "message": f"cannot reach {self.cfg.host}: {exc}"}
        elif method == "tools/call":
            result = self.call_tool(params, message["id"])
            if result is None:
                return None   # cancelled by the client: no reply
            out.update(result)
        elif method == "resources/list":
            out["result"] = {"resources": [GUIDE_RESOURCE]}
        elif method == "resources/read":
            # Read from the installed version, so it works before any APK is open.
            try:
                out["result"] = {"contents": [{
                    "uri": params.get("uri", GUIDE_RESOURCE["uri"]),
                    "mimeType": "text/markdown", "text": self.read_guide()}]}
            except Exception as exc:
                out["error"] = {"code": -32000, "message": f"cannot read the guide on {self.cfg.host}: {exc}"}
        else:
            out["error"] = {"code": -32601, "message": f"Method not found: {method}"}
        return out

    def write(self, message: dict) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        while data:
            data = data[os.write(self.out_fd, data):]

    def read_client(self) -> bool:
        """Take in what the client has sent. Always True: there was something to read."""
        data = os.read(self.in_fd, 1 << 16)
        if not data:
            self.eof = True
            return True
        self.inbuf += data
        while b"\n" in self.inbuf:
            line, self.inbuf = self.inbuf.split(b"\n", 1)
            if line.strip():
                try:
                    self.pending.append(json.loads(line))
                except ValueError:
                    self.pending.append(None)
        return True

    def take_cancel(self, request_id) -> bool:
        """Whether the client has cancelled this request; the notification is used up."""
        for index, message in enumerate(self.pending):
            if (isinstance(message, dict) and message.get("method") == "notifications/cancelled"
                    and (message.get("params") or {}).get("requestId") == request_id
                    and type(message["params"]["requestId"]) is type(request_id)):
                del self.pending[index]
                return True
        return False

    def serve(self, in_fd: int = 0, out_fd: int = 1) -> None:
        self.in_fd, self.out_fd = in_fd, out_fd
        try:
            while True:
                while self.pending:
                    message = self.pending.pop(0)
                    if message is None:
                        reply = {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "Parse error"}}
                    elif "id" in message and self.take_cancel(message["id"]):
                        reply = None   # cancelled while it waited: never started
                    else:
                        reply = self.handle(message)
                    if reply is not None:
                        self.write(reply)
                if self.eof:
                    break
                ready, _, _ = select.select([in_fd], [], [], 30.0)
                if ready:
                    self.read_client()
                self.close_idle()
        finally:
            self.close_all()


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cfg = Config()
    command, rest = argv[0], argv[1:]
    if command == "proxy" and len(rest) <= 1:
        proxy = Proxy(cfg, rest[0] if rest else None)
        signal.signal(signal.SIGTERM, lambda number, frame: sys.exit(0))  # runs close_all
        proxy.serve()
        return 0
    if command == "mcp" and len(rest) == 1:
        info = ensure_apk(cfg, rest[0])
        sys.stderr.write(
            f"droidasc-remote: {info['name']} on {cfg.host} "
            f"({'uploaded' if info['uploaded'] else 'already there'})\n")
        serve = cfg.serve(info["sha256"], info["name"])
        os.execvp(serve[0], serve)
    if command == "status" and not rest:
        status = run_json(cfg.remote("status"))
        status["host"] = cfg.host
        print(json.dumps(status, indent=2))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
