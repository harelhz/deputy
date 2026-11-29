"""Pin tool definitions so a server cannot silently change them after review ("rug pull").

The lockfile stores a hash of each tool's name + description + schema + annotations, plus the
description itself so a change can be shown as a diff.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .models import Finding, ServerInventory, ToolInfo
from .rules import finding

LOCK_VERSION = 1


def tool_hash(tool: ToolInfo) -> str:
    canonical = json.dumps(
        {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.input_schema,
            "annotations": tool.annotations,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def build_lock(inventories: list[ServerInventory]) -> dict:
    servers = {}
    for inv in inventories:
        if not inv.connected:
            continue
        servers[inv.spec.name] = {
            "server": {"name": inv.server_name, "version": inv.server_version},
            "tools": {t.name: {"hash": tool_hash(t), "description": t.description} for t in inv.tools},
        }
    return {
        "deputy_lock": LOCK_VERSION,
        "generated_by": f"deputy {__version__}",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "servers": servers,
    }


def write_lock(path: Path, inventories: list[ServerInventory]) -> dict:
    lock = build_lock(inventories)
    path.write_text(json.dumps(lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return lock


def _diff(old: str, new: str) -> str:
    lines = difflib.unified_diff(old.splitlines(), new.splitlines(), "locked", "live", lineterm="", n=1)
    return "\n".join(list(lines)[2:])[:1500]


def compare(lock: dict, inventories: list[ServerInventory]) -> list[Finding]:
    out: list[Finding] = []
    locked_servers = lock.get("servers", {})
    for inv in inventories:
        if not inv.connected or inv.spec.name not in locked_servers:
            continue
        locked = locked_servers[inv.spec.name].get("tools", {})
        live = {t.name: t for t in inv.tools}
        where = {"server": inv.spec.name, "source": inv.spec.source}
        for name, tool in live.items():
            if name not in locked:
                out.append(finding("DEP-R002", f"`{name}` is not in the lockfile.", tool=name, **where))
            elif locked[name].get("hash") != tool_hash(tool):
                old = locked[name].get("description", "")
                detail = _diff(old, tool.description) if old != tool.description else "schema or annotations changed"
                out.append(
                    finding(
                        "DEP-R001", f"`{name}` no longer matches its pinned hash.", tool=name, evidence=detail, **where
                    )
                )
        for name in locked.keys() - live.keys():
            out.append(finding("DEP-R003", f"`{name}` is in the lockfile but no longer exposed.", tool=name, **where))
    return out
