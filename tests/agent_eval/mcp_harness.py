#!/usr/bin/env python3
"""Persistent JSON-RPC 2.0 stdio MCP client harness for `droidasc mcp`.

Keeps a real `droidasc mcp <apk>` subprocess alive across multi-turn agent tool
calls over a local UNIX domain socket (mirroring Claude Code / Codex / Cursor
MCP hosts) and logs exact tool call counts, JSON-RPC packet bytes, payload
bytes (`result.content[0].text`), and wall-clock latencies to a JSONL file.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Tuple


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _append_log(log_path: Path, entry: Dict[str, Any]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


class _McpStdioProcess:
    """Line-delimited JSON-RPC 2.0 stdio transport to `droidasc mcp <apk>`."""

    def __init__(self, apk_path: str, apk_tag: str, log_path: Path) -> None:
        self.apk_path = os.path.abspath(apk_path)
        self.apk_tag = apk_tag
        self.log_path = log_path
        self.rpc_id = 0
        self.call_seq = 0
        env = dict(os.environ)
        repo = str(_repo_root())
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{repo}{os.pathsep}{prev_pp}" if prev_pp else repo
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "droidasc.cli", "mcp", self.apk_path],
            cwd=repo,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self._handshake()

    def _send_rpc(self, method: str, params: Dict[str, Any]) -> Tuple[bytes, Dict[str, Any], float]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.rpc_id += 1
        req = {
            "jsonrpc": "2.0",
            "id": self.rpc_id,
            "method": method,
            "params": params,
        }
        wire = (json.dumps(req, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        t0 = time.perf_counter()
        self.proc.stdin.write(wire)
        self.proc.stdin.flush()
        raw_line = self.proc.stdout.readline()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not raw_line:
            stderr_out = b""
            if self.proc.stderr is not None:
                stderr_out = self.proc.stderr.read()
            raise RuntimeError(
                f"droidasc mcp EOF on {method}: stderr={stderr_out.decode('utf-8', 'replace')}"
            )
        raw_stripped = raw_line.rstrip(b"\r\n")
        return raw_stripped, json.loads(raw_stripped.decode("utf-8")), elapsed_ms

    def _send_notification(self, method: str, params: Dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def _handshake(self) -> None:
        raw_init, _, init_ms = self._send_rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "asc-agent-eval", "version": "1.0"},
            },
        )
        self._send_notification("notifications/initialized", {})
        raw_tools, parsed_tools, list_ms = self._send_rpc("tools/list", {})
        self.tools_list_text = json.dumps(parsed_tools.get("result", {}), separators=(",", ":"), ensure_ascii=False)
        _append_log(
            self.log_path,
            {
                "seq": 0,
                "kind": "handshake",
                "apk_tag": self.apk_tag,
                "initialize_bytes": len(raw_init),
                "tools_list_bytes": len(raw_tools),
                "elapsed_ms": round(init_ms + list_ms, 2),
            },
        )

    def call_tool(
        self, tool_name: str, arguments: Dict[str, Any], task_id: str | None = None
    ) -> Dict[str, Any]:
        self.call_seq += 1
        raw_resp, parsed, elapsed_ms = self._send_rpc(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )
        is_error = False
        if "error" in parsed:
            is_error = True
            text = json.dumps(parsed["error"], ensure_ascii=False)
        else:
            result = parsed.get("result", {})
            is_error = bool(result.get("isError", False))
            content = result.get("content", [])
            text = content[0].get("text", "") if content else json.dumps(result, ensure_ascii=False)
        payload_bytes = len(text.encode("utf-8"))
        rpc_bytes = len(raw_resp)
        rec: Dict[str, Any] = {
            "seq": self.call_seq,
            "kind": "tool_call",
            "apk_tag": self.apk_tag,
            "tool": tool_name,
            "arguments": arguments,
            "payload_bytes": payload_bytes,
            "rpc_response_bytes": rpc_bytes,
            "elapsed_ms": elapsed_ms,
            "is_error": is_error,
        }
        if task_id:
            rec["task_id"] = task_id
        _append_log(self.log_path, rec)
        return {"ok": not is_error, "text": text, "payload_bytes": payload_bytes}

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def _cmd_serve(args: argparse.Namespace) -> int:
    sock_path = Path(args.socket)
    if sock_path.exists():
        sock_path.unlink()
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    mcp = _McpStdioProcess(args.apk, args.apk_tag, Path(args.log))
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(8)
    ready_file = Path(str(sock_path) + ".ready")
    ready_file.write_text(str(os.getpid()), encoding="utf-8")
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                chunks = []
                while True:
                    buf = conn.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
                    if b"\n" in buf:
                        break
                raw_req = b"".join(chunks).split(b"\n", 1)[0]
                if not raw_req:
                    continue
                req = json.loads(raw_req.decode("utf-8"))
                action = req.get("action")
                if action == "ping":
                    conn.sendall(b'{"ok":true}\n')
                elif action == "stop":
                    conn.sendall(b'{"ok":true}\n')
                    break
                elif action == "list_tools":
                    conn.sendall((json.dumps({"ok": True, "text": mcp.tools_list_text}, ensure_ascii=False) + "\n").encode("utf-8"))
                elif action == "call":
                    try:
                        res = mcp.call_tool(
                            req["tool"], req.get("arguments") or {}, task_id=req.get("task_id")
                        )
                    except Exception as exc:
                        res = {"ok": False, "text": f"HARNESS_ERROR: {exc}", "payload_bytes": 0}
                    conn.sendall((json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"))
    finally:
        srv.close()
        mcp.close()
        if sock_path.exists():
            sock_path.unlink()
        if ready_file.exists():
            ready_file.unlink()
    return 0


def _send_socket(sock_path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
        cli.settimeout(120.0)
        cli.connect(sock_path)
        cli.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        chunks = []
        while True:
            buf = cli.recv(65536)
            if not buf:
                break
            chunks.append(buf)
            if b"\n" in buf:
                break
    line = b"".join(chunks).split(b"\n", 1)[0]
    return json.loads(line.decode("utf-8"))


def _cmd_start(args: argparse.Namespace) -> int:
    sock_path = os.path.abspath(args.socket)
    ready_path = Path(sock_path + ".ready")
    if ready_path.exists():
        ready_path.unlink()
    proc = subprocess.Popen(
        [
            sys.executable,
            os.path.abspath(__file__),
            "_serve",
            "--apk",
            os.path.abspath(args.apk),
            "--apk-tag",
            args.apk_tag,
            "--socket",
            sock_path,
            "--log",
            os.path.abspath(args.log),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.time() + 20.0
    while time.time() < deadline:
        if ready_path.exists() and os.path.exists(sock_path):
            ping = _send_socket(sock_path, {"action": "ping"})
            if ping.get("ok"):
                print(json.dumps({"started": True, "pid": proc.pid, "socket": sock_path}))
                return 0
        if proc.poll() is not None:
            raise RuntimeError(f"MCP daemon exited prematurely with code {proc.returncode}")
        time.sleep(0.05)
    raise TimeoutError("Timed out waiting for droidasc mcp daemon startup")


def _cmd_call(args: argparse.Namespace) -> int:
    parsed_args = json.loads(args.args) if args.args else {}
    if not isinstance(parsed_args, dict):
        raise ValueError("--args must decode to a JSON object")
    req_payload: Dict[str, Any] = {
        "action": "call",
        "tool": args.tool,
        "arguments": parsed_args,
    }
    if args.task_id:
        req_payload["task_id"] = args.task_id
    res = _send_socket(os.path.abspath(args.socket), req_payload)
    sys.stdout.write(res.get("text", ""))
    if not res.get("text", "").endswith("\n"):
        sys.stdout.write("\n")
    return 0 if res.get("ok") else 1


def _cmd_list_tools(args: argparse.Namespace) -> int:
    res = _send_socket(os.path.abspath(args.socket), {"action": "list_tools"})
    sys.stdout.write(res.get("text", "") + "\n")
    return 0 if res.get("ok") else 1


def _cmd_stop(args: argparse.Namespace) -> int:
    sock_path = os.path.abspath(args.socket)
    if os.path.exists(sock_path):
        _send_socket(sock_path, {"action": "stop"})
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Instrumented stdio MCP client harness for droidasc mcp")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("start", "_serve"):
        sp = sub.add_parser(name)
        sp.add_argument("--apk", required=True)
        sp.add_argument("--apk-tag", required=True)
        sp.add_argument("--socket", required=True)
        sp.add_argument("--log", required=True)

    sp_call = sub.add_parser("call")
    sp_call.add_argument("--socket", required=True)
    sp_call.add_argument("--tool", required=True)
    sp_call.add_argument("--args", default="{}")
    sp_call.add_argument("--task-id", default="")

    sp_lt = sub.add_parser("list_tools")
    sp_lt.add_argument("--socket", required=True)

    sp_stop = sub.add_parser("stop")
    sp_stop.add_argument("--socket", required=True)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "start":
        return _cmd_start(args)
    if args.cmd == "_serve":
        return _cmd_serve(args)
    if args.cmd == "call":
        return _cmd_call(args)
    if args.cmd == "list_tools":
        return _cmd_list_tools(args)
    if args.cmd == "stop":
        return _cmd_stop(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
