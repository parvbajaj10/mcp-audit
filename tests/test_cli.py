import json

from mcp_audit.cli import main


def test_scan_exit_codes(examples, capsys):
    risky = str(examples / "risky" / "claude_desktop_config.json")
    clean = str(examples / "clean" / ".mcp.json")
    assert main(["scan", "--no-discover", clean]) == 0
    assert main(["scan", "--no-discover", risky]) == 1
    assert main(["scan", "--no-discover", risky, "--fail-on", "critical"]) == 0
    capsys.readouterr()


def test_json_output(examples, capsys):
    main(["scan", "--no-discover", str(examples / "risky" / "claude_desktop_config.json"), "-f", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["high"] >= 6
    assert all("ghp_EXAMPLE" not in (f["evidence"] or "") for f in report["findings"])


def test_sarif_output_is_well_formed(examples, capsys):
    main(["scan", "--no-discover", str(examples / "risky" / "claude_desktop_config.json"),
          "-t", str(examples / "poisoned-tools.json"), "-f", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert sarif["version"] == "2.1.0" and len(rule_ids) == len(set(rule_ids))
    for result in run["results"]:
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note")
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_ignore_and_min_severity(examples, capsys):
    path = str(examples / "risky" / "claude_desktop_config.json")
    main(["scan", "--no-discover", path, "-f", "json", "--min-severity", "high",
          "--ignore", "MCP001", "--ignore", "MCP006:filesystem"])
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert findings and all(f["severity"] == "high" for f in findings)
    assert not any(f["rule"] in ("MCP001", "MCP006") for f in findings)


def test_pin_then_scan_with_lock(examples, tmp_path, capsys):
    lock = tmp_path / "lock.json"
    tools = str(examples / "benign-tools.json")
    assert main(["pin", "-t", tools, "--lock", str(lock)]) == 0
    assert main(["scan", "--no-discover", "-t", tools, "--lock", str(lock)]) == 0
    capsys.readouterr()


def test_bad_input_returns_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2")
    assert main(["scan", "--no-discover", str(bad)]) == 2
    assert "error" in capsys.readouterr().err


def test_rules_markdown(capsys):
    assert main(["rules", "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert "## MCP001" in out and "## MCP112" in out
