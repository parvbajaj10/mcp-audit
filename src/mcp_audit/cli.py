"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, lockfile
from .config_checks import check_config
from .loaders import ConfigError, discover, load_config, load_tools
from .models import Finding, Severity, Tool
from .report import render_json, render_rules_markdown, render_sarif, render_text
from .rules import RULES
from .tool_checks import check_tools


def _parse_tool_args(values: list[str] | None) -> list[Tool]:
    tools: list[Tool] = []
    for value in values or []:
        server, sep, path = value.partition("=")
        if not sep or Path(value).exists():
            server, path = None, value
        tools.extend(load_tools(path, server))
    return tools


def _ignored(finding: Finding, ignores: list[str]) -> bool:
    """--ignore RULE | RULE:server | RULE:server/tool"""
    for entry in ignores:
        rule, _, scope = entry.partition(":")
        if rule.upper() != finding.rule.id:
            continue
        if not scope:
            return True
        server, _, tool = scope.partition("/")
        if server == (finding.server or "") and (not tool or tool == (finding.tool or "")):
            return True
    return False


def cmd_scan(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.paths]
    if not paths and not args.tools and not args.no_discover:
        paths = discover()
        if not paths:
            print("mcp-audit: no MCP client configs found in the usual locations; "
                  "pass paths explicitly", file=sys.stderr)

    findings: list[Finding] = []
    servers = 0
    for path in paths:
        config = load_config(path)
        servers += len(config.servers)
        findings.extend(check_config(config))

    tools = _parse_tool_args(args.tools)
    findings.extend(check_tools(tools))
    if args.lock:
        findings.extend(lockfile.compare(lockfile.read(args.lock), tools, args.lock))

    minimum = Severity.parse(args.min_severity)
    findings = [f for f in findings if f.severity >= minimum and not _ignored(f, args.ignore or [])]
    stats = {"configs": len(paths), "servers": servers, "tools": len(tools)}

    if args.format == "json":
        output = render_json(findings, stats)
    elif args.format == "sarif":
        output = render_sarif(findings)
    else:
        output = None

    if output is not None:
        if args.output:
            Path(args.output).write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
    elif args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            render_text(findings, stats, fh)
    else:
        render_text(findings, stats)

    threshold = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= threshold for f in findings) else 0


def cmd_pin(args: argparse.Namespace) -> int:
    tools = _parse_tool_args(args.tools)
    if not tools:
        print("mcp-audit: --tools is required for pin", file=sys.stderr)
        return 2
    lock = lockfile.write(args.lock, tools)
    print(f"Pinned {len(lock['tools'])} tool definition(s) to {args.lock}")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "md":
        print(render_rules_markdown(), end="")
        return 0
    for rule in RULES.values():
        owasp = ",".join(rule.owasp_llm) or "-"
        print(f"{rule.id}  {str(rule.severity):<7} {owasp:<12} {rule.title}")
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    found = discover()
    for path in found:
        print(path)
    if not found:
        print("no MCP client configs found", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Static security scanner for MCP client configs and tool definitions.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sev_choices = [str(s) for s in Severity]
    scan = sub.add_parser("scan", help="scan configs and/or tool manifests")
    scan.add_argument("paths", nargs="*", help="config files (default: auto-discover known locations)")
    scan.add_argument("-t", "--tools", action="append", metavar="[SERVER=]FILE",
                      help="tools/list output to analyse (repeatable)")
    scan.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("-o", "--output", help="write the report to a file")
    scan.add_argument("--lock", help="compare tools against a lockfile created by `pin`")
    scan.add_argument("--min-severity", choices=sev_choices, default="low",
                      help="hide findings below this severity (default: low)")
    scan.add_argument("--fail-on", choices=sev_choices, default="high",
                      help="exit 1 if any finding is at or above this severity (default: high)")
    scan.add_argument("--ignore", action="append", metavar="RULE[:SERVER[/TOOL]]",
                      help="suppress a rule, optionally for one server or tool (repeatable)")
    scan.add_argument("--no-discover", action="store_true", help="do not auto-discover configs")
    scan.set_defaults(func=cmd_scan)

    pin = sub.add_parser("pin", help="record reviewed tool definitions in a lockfile")
    pin.add_argument("-t", "--tools", action="append", metavar="[SERVER=]FILE", required=True)
    pin.add_argument("--lock", default="mcp-audit.lock.json")
    pin.set_defaults(func=cmd_pin)

    rules = sub.add_parser("rules", help="list all rules")
    rules.add_argument("--format", choices=["text", "md"], default="text")
    rules.set_defaults(func=cmd_rules)

    disc = sub.add_parser("discover", help="list MCP client configs found on this machine")
    disc.set_defaults(func=cmd_discover)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ConfigError, ValueError) as exc:
        print(f"mcp-audit: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
