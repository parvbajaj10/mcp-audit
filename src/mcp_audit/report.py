"""Output formats: human text, JSON and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .models import Finding, Severity
from .rules import RULES, SECURITY_SEVERITY

REPO_URL = "https://github.com/parvbajaj10/mcp-audit"

_COLORS = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_DIM, _BOLD, _RESET = "\033[2m", "\033[1m", "\033[0m"


def _use_color(stream: TextIO) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.source, f.server or "", f.tool or "", f.rule.id))


def summary_counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(str(f.severity) for f in findings)
    return {str(s): counts.get(str(s), 0) for s in sorted(Severity, reverse=True)}


def render_text(findings: list[Finding], stats: dict[str, int], stream: TextIO = sys.stdout) -> None:
    color = _use_color(stream)

    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    stream.write(c(_BOLD, f"mcp-audit {__version__}") +
                 f"  scanned {stats.get('configs', 0)} config file(s), {stats.get('servers', 0)} server(s), "
                 f"{stats.get('tools', 0)} tool(s)\n\n")
    if not findings:
        stream.write("No findings.\n")
        return
    for f in sort_findings(findings):
        sev = f"{str(f.severity).upper():<8}"
        stream.write(f"{c(_COLORS[f.severity], sev)}{c(_BOLD, f.rule.id)}  {f.rule.title}\n")
        where = f.source + (f":{f.line}" if f.line else "")
        target = " / ".join(x for x in (f.server, f.tool) if x)
        stream.write(c(_DIM, f"        {target + '  ' if target else ''}{where}") + "\n")
        stream.write(f"        {f.message}\n")
        if f.evidence:
            stream.write(c(_DIM, f"        evidence: {f.evidence}") + "\n")
        stream.write("\n")
    counts = summary_counts(findings)
    parts = [f"{n} {sev}" for sev, n in counts.items() if n]
    stream.write(c(_BOLD, "Summary: ") + ", ".join(parts) + "\n")


def render_json(findings: list[Finding], stats: dict[str, int]) -> str:
    return json.dumps({
        "tool": "mcp-audit",
        "version": __version__,
        "stats": stats,
        "summary": summary_counts(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }, indent=2)


def _sarif_level(sev: Severity) -> str:
    if sev >= Severity.HIGH:
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def _artifact_uri(source: str) -> str:
    try:
        rel = Path(source).resolve().relative_to(Path.cwd().resolve())
        return rel.as_posix()
    except ValueError:
        return Path(source).resolve().as_uri()


def render_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule.id for f in findings})
    rules: list[dict[str, Any]] = []
    for rule_id in used:
        rule = RULES[rule_id]
        rules.append({
            "id": rule.id,
            "name": "".join(w.capitalize() for w in rule.title.replace("-", " ").split()),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation, "markdown": f"**Fix:** {rule.remediation}"},
            "helpUri": f"{REPO_URL}/blob/main/docs/rules.md#{rule.id.lower()}",
            "defaultConfiguration": {"level": _sarif_level(rule.severity)},
            "properties": {
                "security-severity": SECURITY_SEVERITY[rule.severity],
                "tags": ["security", "mcp", *[f"owasp-llm-{x.lower()}" for x in rule.owasp_llm]],
            },
        })
    index = {rule_id: i for i, rule_id in enumerate(used)}
    results = []
    for f in sort_findings(findings):
        text = f.message + (f" (server: {f.server})" if f.server else "") + (f" (tool: {f.tool})" if f.tool else "")
        results.append({
            "ruleId": f.rule.id,
            "ruleIndex": index[f.rule.id],
            "level": _sarif_level(f.severity),
            "message": {"text": text},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(f.source)},
                    "region": {"startLine": f.line or 1},
                }
            }],
            "partialFingerprints": {
                "mcpAudit/v1": f"{f.rule.id}:{f.server or ''}:{f.tool or ''}:{f.message}",
            },
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mcp-audit",
                "version": __version__,
                "informationUri": REPO_URL,
                "rules": rules,
            }},
            "results": results,
        }],
    }, indent=2)


def render_rules_markdown() -> str:
    lines = [
        "# Rule reference",
        "",
        "Generated by `mcp-audit rules --format md`. OWASP IDs refer to the "
        "[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/).",
        "",
        "| ID | Severity | Title | OWASP LLM |",
        "|---|---|---|---|",
    ]
    for rule in RULES.values():
        owasp = ", ".join(rule.owasp_llm) or "-"
        lines.append(f"| [{rule.id}](#{rule.id.lower()}) | {rule.severity} | {rule.title} | {owasp} |")
    for rule in RULES.values():
        lines += [
            "",
            f"## {rule.id}",
            "",
            f"**{rule.title}** ({rule.severity}, {rule.category} rule)",
            "",
            rule.description,
            "",
            f"**Fix:** {rule.remediation}",
        ]
    return "\n".join(lines) + "\n"
