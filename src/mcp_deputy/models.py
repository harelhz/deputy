"""Core data structures shared by every part of deputy."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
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
        return cls[value.strip().upper()]

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass
class ServerSpec:
    """How to reach an MCP server, as declared by a client config or the CLI."""

    name: str
    transport: str  # "stdio" | "http"
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    source: str | None = None  # config file path, or "cli"
    client: str | None = None  # e.g. "claude-desktop", "cursor"

    @property
    def display(self) -> str:
        if self.transport == "http":
            return self.url or "?"
        return " ".join([self.command or "?", *self.args])


@dataclass
class ToolInfo:
    server: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    capabilities: dict[str, list[str]] = field(default_factory=dict)  # tag -> evidence

    @property
    def ref(self) -> str:
        return f"{self.server}/{self.name}"


@dataclass
class ServerInventory:
    spec: ServerSpec
    connected: bool = False
    error: str | None = None
    server_name: str | None = None
    server_version: str | None = None
    instructions: str | None = None
    tools: list[ToolInfo] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    server: str | None = None
    tool: str | None = None
    source: str | None = None  # file the finding is anchored to
    evidence: str | None = None
    chain: list[str] | None = None  # attack path, as tool refs

    @property
    def location(self) -> str:
        if self.server and self.tool:
            return f"{self.server}/{self.tool}"
        return self.server or self.source or "-"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return {k: v for k, v in d.items() if v is not None}


@dataclass
class ScanResult:
    inventories: list[ServerInventory] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    @property
    def tools(self) -> list[ToolInfo]:
        return [t for inv in self.inventories for t in inv.tools]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.rule_id, f.location))

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)
