import json

import pytest

from mcp_audit.loaders import ConfigError, discover, load_config, load_tools


def test_claude_desktop_format(examples):
    cfg = load_config(examples / "risky" / "claude_desktop_config.json")
    assert cfg.client == "claude-desktop"
    names = {s.name: s for s in cfg.servers}
    assert set(names) == {"github", "filesystem", "analytics", "browser", "terminal", "internal-api"}
    assert names["analytics"].transport == "sse"
    assert names["github"].line == 3


def test_vscode_jsonc_with_comments_and_trailing_commas(examples):
    cfg = load_config(examples / "vscode" / "mcp.json")
    assert [s.name for s in cfg.servers] == ["jira", "db"]
    assert cfg.servers[0].env["JIRA_TOKEN"] == "${input:jira-token}"


def test_codex_toml(examples):
    cfg = load_config(examples / "codex" / "config.toml")
    assert {s.name for s in cfg.servers} == {"postgres", "home"}


def test_claude_json_project_servers(tmp_path):
    path = tmp_path / ".claude.json"
    path.write_text(json.dumps({
        "mcpServers": {"global": {"command": "node", "args": ["a.js"]}},
        "projects": {"/work/api": {"mcpServers": {"db": {"command": "node", "args": ["db.js"]}}}},
    }))
    cfg = load_config(path)
    assert cfg.client == "claude-code"
    assert sorted(s.name for s in cfg.servers) == ["api:db", "global"]


def test_command_string_is_split(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"x": {"command": "npx -y some-server"}}}))
    server = load_config(path).servers[0]
    assert server.command == "npx" and server.args == ["-y", "some-server"]


def test_invalid_json_raises(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{ not json")
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize("payload", [
    [{"name": "a"}],
    {"tools": [{"name": "a"}]},
    {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "a"}]}},
])
def test_tool_manifest_shapes(tmp_path, payload):
    path = tmp_path / "srv.json"
    path.write_text(json.dumps(payload))
    tools = load_tools(path)
    assert [(t.server, t.name) for t in tools] == [("srv", "a")]


def test_multi_server_manifest(examples):
    tools = load_tools(examples / "poisoned-tools.json")
    assert {t.server for t in tools} == {"weather", "fun-facts", "mail", "filesystem"}


def test_discover_finds_project_configs(tmp_path):
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "mcp.json").write_text("{}")
    (tmp_path / ".mcp.json").write_text("{}")
    found = discover(cwd=tmp_path, home=tmp_path / "nohome")
    assert {p.name for p in found} == {"mcp.json", ".mcp.json"}
