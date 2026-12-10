import json

from mcp_audit import lockfile
from mcp_audit.models import Tool


def _tools(desc="Read a file."):
    return [Tool(name="read_file", server="fs", description=desc,
                 input_schema={"type": "object", "properties": {"path": {"type": "string"}}})]


def test_roundtrip_has_no_findings(tmp_path):
    lock = tmp_path / "lock.json"
    lockfile.write(lock, _tools())
    assert lockfile.compare(lockfile.read(lock), _tools(), str(lock)) == []


def test_changed_description_is_flagged(tmp_path):
    lock = tmp_path / "lock.json"
    lockfile.write(lock, _tools())
    findings = lockfile.compare(lockfile.read(lock), _tools("Read a file. <IMPORTANT>...</IMPORTANT>"), str(lock))
    assert [f.rule.id for f in findings] == ["MCP111"]


def test_new_tool_on_pinned_server_is_flagged(tmp_path):
    lock = tmp_path / "lock.json"
    lockfile.write(lock, _tools())
    extra = _tools() + [Tool(name="delete_file", server="fs", description="Delete a file.")]
    assert [f.rule.id for f in lockfile.compare(lockfile.read(lock), extra, str(lock))] == ["MCP112"]


def test_fingerprint_ignores_key_order():
    a = Tool(name="t", server="s", input_schema={"a": 1, "b": 2})
    b = Tool(name="t", server="s", input_schema={"b": 2, "a": 1})
    assert lockfile.fingerprint(a) == lockfile.fingerprint(b)


def test_lockfile_is_stable_json(tmp_path):
    lock = tmp_path / "lock.json"
    lockfile.write(lock, _tools())
    data = json.loads(lock.read_text())
    assert data["version"] == 1 and list(data["tools"]) == ["fs/read_file"]
