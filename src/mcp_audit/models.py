"""Core data types shared by loaders, rules and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    owasp_llm: tuple[str, ...] = ()
    category: str = "config"


@dataclass
class Server:
    """One MCP server entry from a client configuration file."""

    name: str
    source: str
    client: str
    transport: str = "stdio"
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    line: int | None = None


@dataclass
class Tool:
    """One tool definition as returned by an MCP server's tools/list call."""

    name: str
    server: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    source: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class LoadedConfig:
    path: str
    client: str
    servers: list[Server]
    data: dict[str, Any]
    text: str


@dataclass
class Finding:
    rule: Rule
    message: str
    source: str
    server: str | None = None
    tool: str | None = None
    evidence: str | None = None
    line: int | None = None

    @property
    def severity(self) -> Severity:
        return self.rule.severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule.id,
            "title": self.rule.title,
            "severity": str(self.severity),
            "message": self.message,
            "source": self.source,
            "line": self.line,
            "server": self.server,
            "tool": self.tool,
            "evidence": self.evidence,
            "owasp_llm": list(self.rule.owasp_llm),
            "remediation": self.rule.remediation,
        }
