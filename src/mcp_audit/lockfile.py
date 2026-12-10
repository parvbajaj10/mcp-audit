"""Pin reviewed tool definitions and detect later changes ("rug pulls").

The lockfile stores a SHA-256 of each tool's canonical definition (description +
input schema) keyed by ``server/tool``. It is meant to be committed next to the
MCP config so changes show up in code review and CI.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import rules as R
from .models import Finding, Tool

LOCK_VERSION = 1


def fingerprint(tool: Tool) -> str:
    canonical = json.dumps(
        {"description": tool.description, "inputSchema": tool.input_schema},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build(tools: list[Tool]) -> dict[str, Any]:
    return {
        "version": LOCK_VERSION,
        "generated": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "tools": {f"{t.server}/{t.name}": fingerprint(t) for t in sorted(tools, key=lambda t: (t.server, t.name))},
    }


def write(path: str | Path, tools: list[Tool]) -> dict[str, Any]:
    lock = build(tools)
    Path(path).write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    return lock


def read(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("version") != LOCK_VERSION or not isinstance(data.get("tools"), dict):
        raise ValueError(f"{path}: unsupported lockfile format")
    return data


def compare(lock: dict[str, Any], tools: list[Tool], lock_path: str) -> list[Finding]:
    pinned: dict[str, str] = lock["tools"]
    pinned_servers = {key.split("/", 1)[0] for key in pinned}
    findings: list[Finding] = []
    for tool in tools:
        key = f"{tool.server}/{tool.name}"
        current = fingerprint(tool)
        if key in pinned:
            if pinned[key] != current:
                findings.append(Finding(R.TOOL_CHANGED, f"`{key}` no longer matches {Path(lock_path).name}",
                                        tool.source, server=tool.server, tool=tool.name,
                                        evidence=f"pinned {pinned[key][:19]}..., now {current[:19]}..."))
        elif tool.server in pinned_servers:
            findings.append(Finding(R.TOOL_ADDED, f"`{key}` is not in {Path(lock_path).name}",
                                    tool.source, server=tool.server, tool=tool.name))
    return findings
