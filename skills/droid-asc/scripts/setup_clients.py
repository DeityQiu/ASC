#!/usr/bin/env python3
"""Add or remove the global `droid-asc` MCP server and skill of an agent client.

  setup_clients.py install   --client claude|agy|all [--dry-run]
  setup_clients.py uninstall --client claude|agy|all [--dry-run]

What it touches, and nothing else:

  client  MCP configuration (the `droid-asc` entry)      skill directory
  claude  ~/.claude.json                                 ~/.claude/skills/droid-asc/
  agy     ~/.gemini/config/mcp_config.json               ~/.gemini/config/skills/droid-asc/

Other MCP servers and other skills are left exactly as they are. Before a
configuration file is changed it is copied to <file>.bak-droid-asc-<time>, and
the change is printed as a diff. Running `install` again changes nothing.
`--dry-run` prints the same diff and writes nothing.

The skill is copied (not linked), so the MCP entry keeps working when this
checkout moves; run `install` again after the skill changes.

Options: --host <ssh host> (default bst) is written into the MCP entry;
         --home <dir> stands in for the home directory (used by the tests).
"""
import argparse
import difflib
import filecmp
import json
import os
from pathlib import Path
import shutil
import sys
import time

NAME = "droid-asc"
SKILL_SOURCE = Path(__file__).resolve().parents[1]
SHIPPED = ("SKILL.md", "scripts/asc_remote.py", "scripts/install_remote.sh",
           "scripts/setup_clients.py", "remote/asc_remote_host.py", "remote/setup_host.sh")

CLIENTS = {
    "claude": {"config": ".claude.json", "skills": ".claude/skills"},
    "agy": {"config": ".gemini/config/mcp_config.json", "skills": ".gemini/config/skills"},
}


def mcp_entry(client: str, skill_dir: Path, host: str) -> dict:
    entry = {
        "command": "python3",
        "args": [str(skill_dir / "scripts" / "asc_remote.py"), "proxy"],
        "env": {"DROIDASC_REMOTE_HOST": host},
    }
    if client == "claude":
        entry = {"type": "stdio", **entry}
    return entry


def dump(servers: dict) -> list:
    return json.dumps(servers, indent=2, ensure_ascii=False).splitlines()


def print_diff(label: str, before: dict, after: dict) -> None:
    # No context lines: the neighbours of our entry can hold other servers' secrets.
    lines = list(difflib.unified_diff(dump(before), dump(after), f"{label} (mcpServers, before)",
                                      f"{label} (mcpServers, after)", lineterm="", n=0))
    print("\n".join(lines) if lines else f"  {label}: mcpServers already as wanted, no change")


def update_config(path: Path, entry, dry_run: bool) -> bool:
    """Set (or with entry=None, remove) our entry. Returns whether the file changes."""
    if path.exists():
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    else:
        raw, data = "", {}
    def wanted(servers: dict) -> dict:
        servers = dict(servers)
        if entry is None:
            servers.pop(NAME, None)
        else:
            servers[NAME] = entry
        return servers

    before = dict(data.get("mcpServers") or {})
    after = wanted(before)
    print_diff(str(path), before, after)
    if after == before:
        return False
    print(f"  other MCP servers kept as they are: {sorted(k for k in before if k != NAME)}")
    if dry_run:
        return True
    if raw:
        backup = path.with_name(f"{path.name}.bak-{NAME}-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(path, backup)
        print(f"  backup: {backup}")
        # A running client can rewrite its file at any time: read it again as
        # late as possible, so that nothing it wrote meanwhile is lost.
        data = json.loads(path.read_text(encoding="utf-8"))
        after = wanted(data.get("mcpServers") or {})
    data["mcpServers"] = after
    text = json.dumps(data, indent=2, ensure_ascii=False) + ("\n" if raw.endswith("\n") or not raw else "")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{NAME}.tmp")
    tmp.write_text(text, encoding="utf-8")
    if raw:
        shutil.copymode(path, tmp)
    os.replace(tmp, path)
    return True


def sync_skill(target: Path, dry_run: bool) -> bool:
    changed = False
    for rel in SHIPPED:
        src, dst = SKILL_SOURCE / rel, target / rel
        if dst.is_file() and filecmp.cmp(src, dst, shallow=False):
            continue
        changed = True
        print(f"  {'update' if dst.exists() else 'add   '} {dst}")
        if not dry_run:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    if not changed:
        print(f"  {target}: skill already up to date, no change")
    return changed


def remove_skill(target: Path, dry_run: bool) -> bool:
    changed = False
    for rel in SHIPPED:
        dst = target / rel
        if dst.is_file():
            changed = True
            print(f"  remove {dst}")
            if not dry_run:
                dst.unlink()
    if not dry_run:
        for directory in (target / "scripts", target / "remote", target):
            if directory.is_dir() and not any(directory.iterdir()):
                directory.rmdir()   # only when nothing of anyone else is left in it
    if not changed:
        print(f"  {target}: no skill installed, no change")
    return changed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("install", "uninstall"))
    parser.add_argument("--client", choices=("claude", "agy", "all"), required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--host", default=os.environ.get("DROIDASC_REMOTE_HOST", "bst"))
    parser.add_argument("--home", type=Path, default=Path.home())
    args = parser.parse_args(argv)
    clients = list(CLIENTS) if args.client == "all" else [args.client]
    changed = False
    for client in clients:
        config = args.home / CLIENTS[client]["config"]
        skill_dir = args.home / CLIENTS[client]["skills"] / NAME
        print(f"== {client}: {args.action}{' (dry run, nothing is written)' if args.dry_run else ''}")
        if args.action == "install":
            changed |= sync_skill(skill_dir, args.dry_run)
            changed |= update_config(config, mcp_entry(client, skill_dir, args.host), args.dry_run)
        else:
            changed |= update_config(config, None, args.dry_run)
            changed |= remove_skill(skill_dir, args.dry_run)
    if changed and not args.dry_run:
        print("done; restart the client (or reconnect its MCP servers) to pick the change up")
    return 0


if __name__ == "__main__":
    sys.exit(main())
