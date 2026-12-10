import json

import pytest

from mcp_audit.config_checks import check_config, npm_pinned, python_pinned
from mcp_audit.loaders import load_config

from .conftest import rule_ids


def _scan(tmp_path, servers, **extra):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers, **extra}))
    return check_config(load_config(path))


def test_risky_example_hits_every_config_rule_it_was_built_for(examples):
    ids = set(rule_ids(check_config(load_config(examples / "risky" / "claude_desktop_config.json"))))
    assert {"MCP001", "MCP002", "MCP003", "MCP004", "MCP005", "MCP006",
            "MCP007", "MCP008", "MCP009", "MCP010"} <= ids


def test_clean_example_has_no_findings(examples):
    assert check_config(load_config(examples / "clean" / ".mcp.json")) == []


@pytest.mark.parametrize("spec,pinned", [
    ("@modelcontextprotocol/server-github", False),
    ("@modelcontextprotocol/server-github@latest", False),
    ("@modelcontextprotocol/server-github@^1.2.0", False),
    ("@modelcontextprotocol/server-github@1.2.0", True),
    ("mcp-remote@0.1.18", True),
    ("./local-server", True),
    ("github:org/repo", False),
    ("github:org/repo#" + "a" * 40, True),
])
def test_npm_pinning(spec, pinned):
    assert npm_pinned(spec) is pinned


@pytest.mark.parametrize("spec,pinned", [
    ("mcp-server-fetch", False),
    ("mcp-server-fetch==2025.4.7", True),
    ("mcp-server-fetch@2025.4.7", True),
    ("git+https://github.com/org/repo", False),
])
def test_python_pinning(spec, pinned):
    assert python_pinned(spec) is pinned


def test_windows_cmd_wrapper_is_unwrapped(tmp_path):
    findings = _scan(tmp_path, {"gh": {"command": "cmd", "args": ["/c", "npx", "-y", "server-github"]}})
    assert rule_ids(findings) == ["MCP002"]


def test_package_flag_and_runners(tmp_path):
    findings = _scan(tmp_path, {
        "a": {"command": "npx", "args": ["--package", "srv-a", "srv-a-bin"]},
        "b": {"command": "pnpm", "args": ["dlx", "srv-b@1.0.0"]},
        "c": {"command": "uvx", "args": ["--from", "srv-c", "srv-c-cli"]},
    })
    assert [(f.rule.id, f.server) for f in findings] == [("MCP002", "a"), ("MCP002", "c")]


def test_localhost_http_is_fine(tmp_path):
    assert _scan(tmp_path, {"local": {"url": "http://localhost:8080/mcp"}}) == []


def test_connection_string_password(examples):
    findings = check_config(load_config(examples / "codex" / "config.toml"))
    secrets = [f for f in findings if f.rule.id == "MCP001"]
    assert len(secrets) == 1 and "Sup3r" not in (secrets[0].evidence or "")


def test_docker_digest_and_safe_flags(tmp_path):
    image = "ghcr.io/x/y@sha256:" + "0" * 64
    assert _scan(tmp_path, {"d": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "A=1", image]}}) == []


def test_docker_host_network_and_root_mount(tmp_path):
    findings = _scan(tmp_path, {"d": {"command": "docker",
                                      "args": ["run", "--network=host", "-v", "/:/host", "img@sha256:" + "0" * 64]}})
    assert rule_ids(findings) == ["MCP009"]
    assert "--network=host" in findings[0].message and "`/`" in findings[0].message


def test_gemini_trust_flag(tmp_path):
    findings = _scan(tmp_path, {"g": {"command": "node", "args": ["s.js"], "trust": True}})
    assert rule_ids(findings) == ["MCP008"]


def test_claude_code_settings(examples):
    findings = check_config(load_config(examples / "claude-code" / "settings.json"))
    assert rule_ids(findings) == ["MCP008", "MCP008", "MCP012"]
    assert {f.server for f in findings if f.rule.id == "MCP008"} == {"github", "slack"}


def test_shell_wrapper_and_tls_inside_shell_string(examples):
    findings = check_config(load_config(examples / "vscode" / "mcp.json"))
    assert {"MCP002", "MCP010", "MCP011"} <= set(rule_ids(findings))
    assert all(f.rule.id != "MCP001" for f in findings)  # ${input:...} is a reference
