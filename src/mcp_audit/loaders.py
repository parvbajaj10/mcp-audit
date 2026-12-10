"""Parse MCP client configs and tool manifests into Server / Tool objects.

Supported client formats
------------------------
* ``mcpServers`` maps: Claude Desktop, Claude Code (.mcp.json, ~/.claude.json
  including per-project entries), Cursor, Windsurf, Cline, Gemini CLI
* ``servers`` maps: VS Code (.vscode/mcp.json, user mcp.json, settings.json "mcp")
* ``[mcp_servers.<name>]`` tables: OpenAI Codex CLI (config.toml)

JSON files may contain comments and trailing commas (VS Code style JSONC).
"""

from __future__ import annotations

import json
import os
import platform
import re
import shlex
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .models import LoadedConfig, Server, Tool

try:  # Python 3.11+
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover
    try:
        import tomli as _toml  # type: ignore[no-redef]
    except ModuleNotFoundError:
        _toml = None  # type: ignore[assignment]


class ConfigError(Exception):
    pass


# ---------------------------------------------------------------- JSONC ----

def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_json(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


# ------------------------------------------------------------- helpers ----

def _client_for(path: Path) -> str:
    p = str(path).replace("\\", "/").lower()
    name = path.name.lower()
    if name == "claude_desktop_config.json":
        return "claude-desktop"
    if name in (".claude.json", ".mcp.json") or "/.claude/" in p:
        return "claude-code"
    if "/.cursor/" in p:
        return "cursor"
    if "windsurf" in p or "codeium" in p:
        return "windsurf"
    if "cline" in p or "claude-dev" in p:
        return "cline"
    if "/.gemini/" in p:
        return "gemini-cli"
    if "/.vscode/" in p or "/code/user/" in p:
        return "vscode"
    if name == "config.toml" and "codex" in p:
        return "codex"
    return "generic"


def find_line(text: str, needle: str) -> int | None:
    idx = text.find(needle)
    if idx == -1:
        return None
    return text.count("\n", 0, idx) + 1


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value if v is not None]


def _as_str_map(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): ("" if v is None else str(v)) for k, v in value.items()}


def parse_server(name: str, cfg: dict[str, Any], source: str, client: str,
                 text: str = "") -> Server:
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    declared = str(cfg.get("type") or cfg.get("transport") or "").lower()
    if url or declared in ("http", "sse", "streamable-http", "streamablehttp"):
        path = urlsplit(str(url)).path.rstrip("/") if url else ""
        transport = declared if declared in ("sse", "http") else ("sse" if path.endswith("/sse") else "http")
    else:
        transport = "stdio"

    command = cfg.get("command")
    args = _as_str_list(cfg.get("args"))
    # Some configs put the whole command line in "command".
    if isinstance(command, str) and not args and " " in command.strip():
        try:
            parts = shlex.split(command)
        except ValueError:
            parts = command.split()
        command, args = parts[0], parts[1:]

    line = find_line(text, f'"{name}"') or find_line(text, f"mcp_servers.{name}")
    return Server(
        name=name,
        source=source,
        client=client,
        transport=transport,
        command=command if isinstance(command, str) else None,
        args=args,
        env=_as_str_map(cfg.get("env")),
        url=str(url) if url else None,
        headers=_as_str_map(cfg.get("headers")),
        raw=cfg,
        line=line,
    )


def _servers_from_map(mapping: Any, source: str, client: str, text: str,
                      prefix: str = "") -> list[Server]:
    servers: list[Server] = []
    if not isinstance(mapping, dict):
        return servers
    for name, cfg in mapping.items():
        if isinstance(cfg, dict):
            server = parse_server(str(name), cfg, source, client, text)
            if prefix:
                server.name = f"{prefix}{server.name}"
            servers.append(server)
    return servers


# -------------------------------------------------------------- configs ----

def load_config(path: str | os.PathLike[str]) -> LoadedConfig:
    p = Path(path).expanduser()
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {p}: {exc.strerror or exc}") from exc
    source = str(p)
    client = _client_for(p)

    if p.suffix.lower() == ".toml":
        if _toml is None:
            raise ConfigError(f"{p}: TOML support needs Python 3.11+ or the 'tomli' package")
        try:
            data = _toml.loads(text)
        except Exception as exc:  # tomllib.TOMLDecodeError
            raise ConfigError(f"{p}: invalid TOML: {exc}") from exc
        servers = _servers_from_map(data.get("mcp_servers"), source, client, text)
        return LoadedConfig(source, client, servers, data, text)

    try:
        data = load_json(text) if text.strip() else {}
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{p}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{p}: expected a JSON object at the top level")

    servers: list[Server] = []
    servers += _servers_from_map(data.get("mcpServers"), source, client, text)
    servers += _servers_from_map(data.get("servers"), source,
                                 "vscode" if client == "generic" else client, text)
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):  # VS Code settings.json
        servers += _servers_from_map(mcp_block.get("servers"), source, "vscode", text)
    projects = data.get("projects")
    if isinstance(projects, dict):  # ~/.claude.json per-project servers
        for project_path, project in projects.items():
            if isinstance(project, dict):
                label = Path(str(project_path)).name or str(project_path)
                servers += _servers_from_map(project.get("mcpServers"), source, client,
                                             text, prefix=f"{label}:")
    return LoadedConfig(source, client, servers, data, text)


def discovery_candidates(cwd: Path | None = None, home: Path | None = None) -> list[Path]:
    """Well-known config locations for the current OS (existing or not)."""
    cwd = cwd or Path.cwd()
    home = home or Path.home()
    system = platform.system()
    if system == "Darwin":
        app_support = home / "Library" / "Application Support"
    elif system == "Windows":
        app_support = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    else:
        app_support = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))

    cline = "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"
    return [
        app_support / "Claude" / "claude_desktop_config.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        cwd / ".mcp.json",
        cwd / ".claude" / "settings.json",
        cwd / ".claude" / "settings.local.json",
        home / ".cursor" / "mcp.json",
        cwd / ".cursor" / "mcp.json",
        cwd / ".vscode" / "mcp.json",
        app_support / "Code" / "User" / "mcp.json",
        app_support / "Code" / "User" / "settings.json",
        app_support / "Code" / "User" / cline,
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".gemini" / "settings.json",
        cwd / ".gemini" / "settings.json",
        home / ".codex" / "config.toml",
    ]


def discover(cwd: Path | None = None, home: Path | None = None) -> list[Path]:
    seen: set[Path] = set()
    found: list[Path] = []
    for candidate in discovery_candidates(cwd, home):
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in seen or not candidate.is_file():
            continue
        seen.add(resolved)
        found.append(candidate)
    return found


# ---------------------------------------------------------------- tools ----

def _tool_list(obj: Any) -> list[dict[str, Any]] | None:
    if isinstance(obj, list) and all(isinstance(t, dict) for t in obj):
        return obj
    if isinstance(obj, dict):
        if isinstance(obj.get("tools"), list):
            return obj["tools"]
        result = obj.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return result["tools"]
    return None


def _make_tools(items: Iterable[dict[str, Any]], server: str, source: str) -> list[Tool]:
    tools = []
    for item in items:
        name = item.get("name")
        if not name:
            continue
        tools.append(Tool(
            name=str(name),
            server=server,
            description=str(item.get("description") or ""),
            input_schema=item.get("inputSchema") or item.get("input_schema") or {},
            source=source,
            raw=item,
        ))
    return tools


def load_tools(path: str | os.PathLike[str], server: str | None = None) -> list[Tool]:
    """Load tool definitions captured from ``tools/list``.

    Accepted shapes: a list of tools, ``{"tools": [...]}``, a JSON-RPC response
    ``{"result": {"tools": [...]}}``, or a multi-server map
    ``{"server-a": {"tools": [...]}, "server-b": [...]}``.
    """
    p = Path(path).expanduser()
    try:
        data = load_json(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {p}: {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{p}: invalid JSON: {exc}") from exc

    source = str(p)
    direct = _tool_list(data)
    if direct is not None:
        return _make_tools(direct, server or p.stem, source)
    if isinstance(data, dict):
        container = data.get("servers") if isinstance(data.get("servers"), dict) else data
        tools: list[Tool] = []
        for name, value in container.items():
            items = _tool_list(value)
            if items is not None:
                tools += _make_tools(items, str(name), source)
        if tools:
            return tools
    raise ConfigError(f"{p}: no tool definitions found (expected tools/list output)")
