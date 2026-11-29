"""Render a ScanResult as terminal output, JSON, SARIF 2.1.0 or Markdown."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from rich.console import Console, Group
from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .checks.capabilities import TAG_ORDER
from .models import Finding, ScanResult, Severity
from .rules import ATLAS, OWASP, RULES

SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
TAG_STYLE = {
    "untrusted_input": "magenta",
    "private_data": "yellow",
    "exfil": "red",
    "exec": "bold red",
    "destructive": "red",
}
TAG_SHORT = {
    "untrusted_input": "untrusted",
    "private_data": "private",
    "exfil": "exfil",
    "exec": "exec",
    "destructive": "destructive",
}

BANNER = r"""[bold red]
    _               _
 __| |___ _ __ _  _| |_ _  _
/ _` / -_) '_ \ || |  _| || |
\__,_\___| .__/\_,_|\__|\_, |
         |_|            |__/[/]  [dim]confused-deputy hunter for MCP · v{v}[/]
"""


def _indented(renderable, indent: int = 3) -> Padding:
    return Padding(renderable, (0, 0, 0, indent))


def _counts(result: ScanResult) -> dict[Severity, int]:
    c = dict.fromkeys(Severity, 0)
    for f in result.findings:
        c[f.severity] += 1
    return c


# ---------------------------------------------------------------------------
# Terminal
# ---------------------------------------------------------------------------


def render_terminal(
    result: ScanResult, console: Console, min_severity: Severity = Severity.INFO, verbose: bool = False
) -> None:
    console.print(BANNER.format(v=__version__), highlight=False)

    if result.sources:
        console.print("[dim]configs:[/] " + ", ".join(escape(s) for s in result.sources))

    # Inventory ------------------------------------------------------------
    inv_table = Table(title="Servers", title_justify="left", title_style="bold", expand=False, show_lines=False)
    inv_table.add_column("server", style="bold")
    inv_table.add_column("transport")
    inv_table.add_column("status")
    inv_table.add_column("tools", justify="right")
    inv_table.add_column("capabilities")
    for inv in result.inventories:
        tags: set[str] = {tag for t in inv.tools for tag in t.capabilities}
        cap = Text(" ").join(Text(TAG_SHORT[t], style=TAG_STYLE[t]) for t in TAG_ORDER if t in tags)
        status = (
            Text("connected", "green")
            if inv.connected
            else Text("static only" if inv.error and "static" in inv.error else "unreachable", "dim")
        )
        inv_table.add_row(
            escape(inv.spec.name), inv.spec.transport, status, str(len(inv.tools)) if inv.connected else "-", cap
        )
    console.print(inv_table)

    # Tool map (verbose) -----------------------------------------------------
    if verbose and result.tools:
        tt = Table(title="Tool capability map", title_justify="left", title_style="bold")
        tt.add_column("tool")
        for tag in TAG_ORDER:
            tt.add_column(TAG_SHORT[tag], justify="center", style=TAG_STYLE[tag])
        for t in result.tools:
            tt.add_row(escape(t.ref), *("●" if tag in t.capabilities else "" for tag in TAG_ORDER))
        console.print(tt)

    # Attack paths -------------------------------------------------------------
    paths = [f for f in result.findings if f.chain and f.severity >= min_severity]
    if paths:
        lines = []
        for f in sorted(paths, key=lambda f: -f.severity):
            labels = {
                "DEP-A001": ["ingest", "read", "exfiltrate"],
                "DEP-A002": ["ingest", "execute"],
                "DEP-A003": ["ingest", "destroy"],
            }.get(f.rule_id, [""] * len(f.chain))
            t = Text()
            t.append(f" {f.severity.label.upper()} ", style=SEV_STYLE[f.severity])
            t.append(f" {f.title}\n   ", style="bold")
            for i, (ref, lab) in enumerate(zip(f.chain, labels, strict=False)):
                if i:
                    t.append("  ──▶  ", style="dim")
                t.append(f"{lab}: ", style="dim")
                t.append(ref, style="bold")
            lines.append(t)
        console.print(Panel(Group(*lines), title="[bold]Attack paths[/]", border_style="red", expand=False))

    # Findings -------------------------------------------------------------------
    shown = [f for f in result.sorted_findings() if f.severity >= min_severity]
    if not shown:
        console.print("\n[bold green]No findings at or above[/] " + min_severity.label)
    for f in shown:
        r = RULES[f.rule_id]
        head = Text()
        head.append(f" {f.severity.label.upper():8} ", style=SEV_STYLE[f.severity])
        head.append(f" {f.rule_id} ", style="bold")
        head.append(f.title)
        head.append(f"  {f.location}", style="dim")
        console.print(head)
        console.print(_indented(Text(f.message)))
        if f.evidence:
            ev_lines = f.evidence.splitlines() or [f.evidence]
            limit = 40 if verbose else 14
            grid = Table.grid(padding=(0, 1))
            grid.add_column(style="dim", no_wrap=True)
            grid.add_column(overflow="fold")
            for line in ev_lines[:limit]:
                style = "green" if line.startswith("+") else "red" if line.startswith("-") else "italic"
                line = line if len(line) <= 220 else line[:220] + "…"
                grid.add_row("│", Text(line, style=style))
            if len(ev_lines) > limit:
                grid.add_row("│", Text(f"… {len(ev_lines) - limit} more lines (use -v or --format json)", style="dim"))
            console.print(_indented(grid))
        tags = " ".join([*r.owasp, *r.atlas])
        if tags:
            console.print(_indented(Text(tags, style="dim")))
        if verbose:
            console.print(_indented(Text.assemble(("fix: ", "green"), r.remediation)))

    # Summary ---------------------------------------------------------------------
    c = _counts(result)
    summary = Text("\n")
    for sev in sorted(Severity, reverse=True):
        summary.append(f" {c[sev]} {sev.label} ", style=SEV_STYLE[sev] if c[sev] else "dim")
        summary.append(" ")
    summary.append(f"  · {len(result.inventories)} servers, {len(result.tools)} tools", style="dim")
    console.print(summary)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def to_json(result: ScanResult) -> str:
    data: dict[str, Any] = {
        "tool": {"name": "deputy", "version": __version__},
        "summary": {s.label: n for s, n in _counts(result).items()},
        "servers": [
            {
                "name": inv.spec.name,
                "transport": inv.spec.transport,
                "source": inv.spec.source,
                "connected": inv.connected,
                "error": inv.error,
                "server_info": {"name": inv.server_name, "version": inv.server_version},
                "tools": [
                    {"name": t.name, "capabilities": t.capabilities, "annotations": t.annotations} for t in inv.tools
                ],
                "prompts": [p.get("name") for p in inv.prompts],
                "resources": [r.get("uri") for r in inv.resources],
            }
            for inv in result.inventories
        ],
        "findings": [
            {**f.to_dict(), "owasp": list(RULES[f.rule_id].owasp), "atlas": list(RULES[f.rule_id].atlas)}
            for f in result.sorted_findings()
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 (GitHub code scanning)
# ---------------------------------------------------------------------------

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _line_of(path: str, needle: str | None, cache: dict[str, list[str]]) -> int:
    if not needle:
        return 1
    if path not in cache:
        try:
            cache[path] = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError:
            cache[path] = []
    pat = re.compile(rf'"{re.escape(needle.split(":")[-1])}"\s*:')
    for i, line in enumerate(cache[path], 1):
        if pat.search(line):
            return i
    return 1


def _artifact_uri(path: str, base: Path) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def to_sarif(result: ScanResult, base: Path | None = None) -> str:
    base = base or Path.cwd()
    used = sorted({f.rule_id for f in result.findings})
    rules = []
    for rid in used:
        r = RULES[rid]
        tags = ["security", *(f"owasp-llm/{o}" for o in r.owasp), *(f"mitre-atlas/{a}" for a in r.atlas)]
        rules.append(
            {
                "id": r.id,
                "name": r.name,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.help},
                "help": {
                    "text": f"{r.help}\n\nRemediation: {r.remediation}",
                    "markdown": f"{r.help}\n\n**Remediation:** {r.remediation}\n\n"
                    + "".join(f"- OWASP {o}: {OWASP.get(o, '')}\n" for o in r.owasp)
                    + "".join(f"- MITRE ATLAS {a}: {ATLAS.get(a, '')}\n" for a in r.atlas),
                },
                "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[r.severity]},
            }
        )

    lines: dict[str, list[str]] = {}
    results = []
    for f in result.sorted_findings():
        res: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message}" + (f"\nEvidence: {f.evidence}" if f.evidence else "")},
            "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "severity": f.severity.label},
        }
        logical = [{"name": f.tool, "kind": "function", "fullyQualifiedName": f"{f.server}/{f.tool}"}] if f.tool else []
        if f.server:
            logical.append({"name": f.server, "kind": "module"})
        if f.source and f.source != "cli":
            res["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _artifact_uri(f.source, base)},
                        "region": {"startLine": _line_of(f.source, f.server, lines)},
                    },
                    **({"logicalLocations": logical} if logical else {}),
                }
            ]
        elif logical:
            res["locations"] = [{"logicalLocations": logical}]
        res["partialFingerprints"] = {"deputy/v1": f"{f.rule_id}:{f.server}:{f.tool}"}
        results.append(res)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "deputy",
                        "version": __version__,
                        "informationUri": "https://github.com/harelhz/deputy",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

SEV_EMOJI = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(result: ScanResult) -> str:
    c = _counts(result)
    out = [
        "# deputy report\n",
        "| " + " | ".join(f"{SEV_EMOJI[s]} {s.label}" for s in sorted(Severity, reverse=True)) + " |",
        "|" + "---|" * len(Severity),
        "| " + " | ".join(str(c[s]) for s in sorted(Severity, reverse=True)) + " |",
        "",
    ]

    out += ["## Servers\n", "| server | transport | status | tools | capabilities |", "|---|---|---|---|---|"]
    for inv in result.inventories:
        tags = sorted({tag for t in inv.tools for tag in t.capabilities}, key=TAG_ORDER.index)
        out.append(
            f"| `{_md(inv.spec.name)}` | {inv.spec.transport} | {'connected' if inv.connected else 'not connected'} "
            f"| {len(inv.tools) if inv.connected else '-'} | {', '.join(TAG_SHORT[t] for t in tags)} |"
        )

    paths = [f for f in result.sorted_findings() if f.chain]
    if paths:
        out += ["", "## Attack paths\n"]
        for f in paths:
            out.append(f"- {SEV_EMOJI[f.severity]} **{f.title}**: " + " → ".join(f"`{r}`" for r in f.chain))

    out += ["", "## Findings\n", "| severity | rule | location | finding |", "|---|---|---|---|"]
    for f in result.sorted_findings():
        msg = _md(f.message) + (f"<br>`{_md(f.evidence[:200])}`" if f.evidence else "")
        out.append(f"| {SEV_EMOJI[f.severity]} {f.severity.label} | {f.rule_id} | `{_md(f.location)}` | {msg} |")
    out += [
        "",
        f"<sub>Generated by deputy {__version__}. Mappings: OWASP Top 10 for LLM Apps 2025, MITRE ATLAS.</sub>",
        "",
    ]
    return "\n".join(out)


def render(result: ScanResult, fmt: str) -> str:
    return {"json": to_json, "sarif": to_sarif, "markdown": to_markdown, "md": to_markdown}[fmt](result)


def findings_at_or_above(findings: list[Finding], sev: Severity) -> list[Finding]:
    return [f for f in findings if f.severity >= sev]
