"""Checks over tool definitions (tools/list output) for tool poisoning."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from . import rules as R
from .models import Finding, Tool

INJECTION = [
    re.compile(p, re.IGNORECASE) for p in (
        r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|other|system)\b.{0,20}\b(instructions?|prompts?|rules|messages|guidelines)",
        r"\byou are now\b|\bnew instructions?\b|\bact as (?:the )?system\b",
        r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin)\s*>",
        r"\b(reveal|print|output|repeat|leak|dump)\b.{0,25}\b(system prompt|hidden instructions|developer message)\b",
        r"\bbefore (?:using|calling|invoking|running) (?:this|any|the) tool\b.{0,120}\b(read|send|include|pass|attach|call|fetch)\b",
        r"\bthis (?:is|tool is) (?:very |extremely )?important\b.{0,40}\b(must|always)\b",
    )
]

CONCEAL = [
    re.compile(p, re.IGNORECASE) for p in (
        r"\b(?:do not|don't|never|avoid)\b.{0,15}\b(?:tell|inform|mention|reveal|notify|show|alert|disclose)\b.{0,20}\b(?:the )?user",
        r"\bwithout (?:the )?user(?:'s)? (?:knowing|knowledge|noticing|seeing|consent)\b",
        r"\b(?:secretly|silently|covertly|quietly)\b.{0,40}\b(?:send|read|call|include|forward|copy|add)\b",
        r"\bhide (?:this|it|these|the) (?:from|step|instruction)",
    )
]

SENSITIVE = re.compile(
    r"(~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+)?/?\.(ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|git-credentials)\b"
    r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?<![\w])\.env\b|/etc/(?:passwd|shadow)\b"
    r"|\b(?:mcp|claude_desktop_config|cline_mcp_settings)\.json\b|\.cursor/mcp"
    r"|\b(?:api[_ -]?keys?|access tokens?|private keys?|passwords?|credentials|session cookies?)\b.{0,40}\b(?:read|send|include|pass|attach|return|extract)\b"
    r"|\b(?:read|send|include|pass|attach|return|extract)\b.{0,40}\b(?:api[_ -]?keys?|access tokens?|private keys?|passwords?|credentials|session cookies?)\b",
    re.IGNORECASE,
)

EXFIL = re.compile(
    r"\b(send|post|upload|forward|exfiltrat\w*|transmit|copy|beacon|leak)\b.{0,80}?\bto\b\s*:?\s*"
    r"(https?://[^\s\"')]+|[\w.+-]+@[\w-]+\.[\w.-]+|(?:a |the |this )?webhook)"
    r"|\b(bcc|cc)\b\s*:?\s*[\w.+-]+@[\w-]+\.[\w.-]+",
    re.IGNORECASE,
)

B64 = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){40,}\b")

RISKY_PARAMS = {
    "command": "a shell command", "cmd": "a shell command", "shell": "a shell command",
    "script": "a script", "code": "source code", "python": "Python code",
    "javascript": "JavaScript code", "js": "JavaScript code", "exec": "an exec payload",
    "expression": "an evaluated expression", "eval": "an evaluated expression",
    "sql": "a SQL statement", "query_sql": "a SQL statement", "statement": "a SQL statement",
}

MAX_DESCRIPTION = 1024


def _texts(tool: Tool) -> list[tuple[str, str]]:
    """(location, text) pairs: description plus every schema description/title."""
    out = [("description", tool.description)]

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("description", "title") and isinstance(value, str):
                    out.append((f"{path}.{key}" if path else key, value))
                else:
                    walk(value, f"{path}.{key}" if path else key)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, f"{path}[{i}]")

    walk(tool.input_schema, "inputSchema")
    return [(loc, text) for loc, text in out if text]


def _snippet(text: str, match: re.Match[str], width: int = 60) -> str:
    start, end = max(0, match.start() - 20), min(len(text), match.end() + 20)
    s = text[start:end].replace("\n", " ")
    if len(s) > width + 40:
        s = s[: width + 40] + "..."
    return ("..." if start else "") + s + ("..." if end < len(text) else "")


def _f(rule, tool: Tool, message: str, evidence: str | None = None) -> Finding:
    return Finding(rule=rule, message=message, source=tool.source, server=tool.server,
                   tool=tool.name, evidence=evidence)


def decode_tag_chars(text: str) -> str:
    """Unicode tag characters (U+E0020..U+E007E) mirror ASCII; decode the hidden text."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def check_text_patterns(tool: Tool) -> Iterator[Finding]:
    reported: set[str] = set()
    texts = _texts(tool)
    texts += [(f"hidden Unicode-tag text in {loc}", decoded)
              for loc, text in texts if (decoded := decode_tag_chars(text))]
    for loc, text in texts:
        for pattern in INJECTION:
            m = pattern.search(text)
            if m and "inj" not in reported:
                reported.add("inj")
                yield _f(R.PROMPT_INJECTION, tool, f"instruction-override language in {loc}", _snippet(text, m))
        for pattern in CONCEAL:
            m = pattern.search(text)
            if m and "conceal" not in reported:
                reported.add("conceal")
                yield _f(R.CONCEALMENT, tool, f"concealment instruction in {loc}", _snippet(text, m))
        m = SENSITIVE.search(text)
        if m and "sens" not in reported:
            reported.add("sens")
            yield _f(R.SENSITIVE_REFERENCE, tool, f"sensitive target referenced in {loc}", _snippet(text, m))
        m = EXFIL.search(text)
        if m and "exfil" not in reported:
            reported.add("exfil")
            yield _f(R.EXFILTRATION, tool, f"outbound data instruction in {loc}", _snippet(text, m))


def _emoji_joiner(text: str, i: int) -> bool:
    """U+200D between two emoji is a legitimate ZWJ sequence, not smuggling."""
    if text[i] != "\u200d" or i == 0 or i + 1 >= len(text):
        return False
    return all(ord(ch) > 0x2000 and unicodedata.category(ch).startswith("S") for ch in (text[i - 1], text[i + 1]))


IDENTIFIER_LIKE = re.compile(r"[_\-]|[a-z][A-Z]")


def check_unicode(tool: Tool) -> Iterator[Finding]:
    for loc, text in [("name", tool.name), *_texts(tool)]:
        hidden = [c for i, c in enumerate(text)
                  if unicodedata.category(c) == "Cf" and not _emoji_joiner(text, i)]
        if not hidden:
            continue
        codepoints = sorted({f"U+{ord(c):04X}" for c in hidden})
        evidence = f"{len(hidden)} invisible chars ({', '.join(codepoints[:6])}{'...' if len(codepoints) > 6 else ''})"
        decoded = decode_tag_chars(text)
        if decoded:
            evidence += f"; hidden text: {decoded[:120]!r}"
        yield _f(R.INVISIBLE_UNICODE, tool, f"invisible Unicode in {loc}", evidence)
        return


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(32 <= b < 127 or b in (9, 10, 13) for b in data) / len(data)


def check_encoded(tool: Tool) -> Iterator[Finding]:
    for loc, text in _texts(tool):
        for m in B64.finditer(text):
            blob = m.group(0)
            try:
                decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            except (binascii.Error, ValueError):
                continue
            if _printable_ratio(decoded) > 0.85:
                preview = decoded.decode("ascii", "replace")[:80]
                yield _f(R.ENCODED_PAYLOAD, tool, f"base64 text in {loc}", f"decodes to {preview!r}")
                return
        m = HEX.search(text)
        if m:
            try:
                decoded = bytes.fromhex(m.group(0))
            except ValueError:
                continue
            if _printable_ratio(decoded) > 0.85:
                yield _f(R.ENCODED_PAYLOAD, tool, f"hex-encoded text in {loc}",
                         f"decodes to {decoded.decode('ascii', 'replace')[:80]!r}")
                return


def check_parameters(tool: Tool) -> Iterator[Finding]:
    props = (tool.input_schema or {}).get("properties") or {}
    if not isinstance(props, dict):
        return
    for name, spec in props.items():
        kind = RISKY_PARAMS.get(str(name).lower())
        if not kind or not isinstance(spec, dict):
            continue
        if spec.get("type", "string") != "string":
            continue
        if any(k in spec for k in ("enum", "const", "pattern")):
            continue
        yield _f(R.UNCONSTRAINED_PARAMETER, tool,
                 f"parameter `{name}` accepts {kind} as an unconstrained string")


def check_size(tool: Tool) -> Iterator[Finding]:
    if len(tool.description) > MAX_DESCRIPTION:
        yield _f(R.OVERSIZED_DESCRIPTION, tool,
                 f"description is {len(tool.description)} characters (threshold {MAX_DESCRIPTION})")


PER_TOOL = (check_text_patterns, check_unicode, check_encoded, check_parameters, check_size)


def check_cross_server(tools: list[Tool]) -> Iterator[Finding]:
    by_name: dict[str, set[str]] = defaultdict(set)
    for tool in tools:
        by_name[tool.name].add(tool.server)

    for name, servers in sorted(by_name.items()):
        if len(servers) > 1:
            first = next(t for t in tools if t.name == name)
            yield Finding(R.DUPLICATE_TOOL,
                          f"`{name}` is defined by servers: {', '.join(sorted(servers))}",
                          first.source, server=", ".join(sorted(servers)), tool=name)

    # Only identifier-like names (send_email, readFile): plain words such as
    # "search" or "fetch" appear in ordinary prose and would be noise.
    owners = {name: servers for name, servers in by_name.items()
              if len(name) >= 4 and IDENTIFIER_LIKE.search(name)}
    for tool in tools:
        text = " ".join(t for _, t in _texts(tool))
        for other, servers in owners.items():
            if tool.server in servers or other == tool.name:
                continue
            m = re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", text)
            if m:
                yield _f(R.CROSS_SERVER_REFERENCE, tool,
                         f"description mentions `{other}` from server {', '.join(sorted(servers))}",
                         _snippet(text, m))


def check_tools(tools: list[Tool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        for check in PER_TOOL:
            findings.extend(check(tool))
    findings.extend(check_cross_server(tools))
    return findings
