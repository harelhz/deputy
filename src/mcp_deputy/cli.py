"""deputy command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import anyio
import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import discover_configs, parse_config, spec_from_cli
from .models import ServerSpec, Severity
from .report import render, render_terminal
from .rules import RULES
from .scanner import ScanOptions, scan

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
    help="[bold red]deputy[/] - find confused-deputy attack paths, tool poisoning and rug pulls in MCP servers.",
)
err = Console(stderr=True)

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def _version(value: bool) -> None:
    if value:
        print(f"deputy {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")] = False,
) -> None:
    pass


@app.command("scan")
def scan_cmd(
    configs: Annotated[
        list[Path] | None,
        typer.Argument(
            help="MCP client config files (mcp.json, claude_desktop_config.json, ...).", exists=True, dir_okay=False
        ),
    ] = None,
    discover: Annotated[
        bool,
        typer.Option(
            "--discover",
            "-d",
            help="Find MCP configs of installed clients (Claude, Cursor, VS Code, Windsurf, Gemini CLI).",
        ),
    ] = False,
    stdio: Annotated[
        list[str] | None,
        typer.Option(
            "--stdio", "-s", help='Scan a stdio server command, e.g. "npx -y @scope/server@1.2.3". Repeatable.'
        ),
    ] = None,
    url: Annotated[
        list[str] | None, typer.Option("--url", "-u", help="Scan a Streamable HTTP server URL. Repeatable.")
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="HTTP header for --url servers, 'Name: value'. Repeatable."),
    ] = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Only scan servers with these names. Repeatable.")
    ] = None,
    connect: Annotated[
        bool | None,
        typer.Option(
            "--connect/--no-connect",
            help="Start/contact servers to enumerate tools. Default: on for explicit targets, off for --discover.",
        ),
    ] = None,
    timeout: Annotated[float, typer.Option(help="Per-server enumeration timeout (seconds).")] = 30.0,
    lock: Annotated[
        Path | None,
        typer.Option(
            "--lock", "-l", help="Lockfile: written on first run, compared on later runs (rug-pull detection)."
        ),
    ] = None,
    update_lock: Annotated[
        bool, typer.Option("--update-lock", help="Rewrite the lockfile from the live servers.")
    ] = False,
    fmt: Annotated[str, typer.Option("--format", "-f", help="terminal | json | sarif | markdown")] = "terminal",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to a file (terminal summary still printed).")
    ] = None,
    min_severity: Annotated[
        str, typer.Option("--min-severity", help="Hide findings below this severity in terminal output.")
    ] = "info",
    fail_on: Annotated[
        str, typer.Option("--fail-on", help="Exit 1 if any finding is at/above this severity ('none' to disable).")
    ] = "high",
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show the tool capability map and remediation advice.")
    ] = False,
) -> None:
    """Scan MCP servers and client configs."""
    if fmt not in ("terminal", "json", "sarif", "markdown", "md"):
        raise typer.BadParameter("format must be terminal, json, sarif or markdown", param_hint="--format")
    for name, val in (("--min-severity", min_severity), ("--fail-on", fail_on)):
        if val.lower() not in [*SEVERITIES, "none"]:
            raise typer.BadParameter(f"must be one of {', '.join(SEVERITIES)}", param_hint=name)

    specs: list[ServerSpec] = []
    sources: list[str] = []
    paths = [(None, p) for p in configs or []]
    if discover:
        found = discover_configs()
        if not found:
            err.print("[yellow]No MCP client configs found on this machine.[/]")
        paths += found
    for client, p in paths:
        try:
            parsed = parse_config(p, client)
        except (ValueError, OSError) as e:
            err.print(f"[red]Could not parse {p}: {e}[/]")
            continue
        sources.append(str(p))
        specs += parsed
    for cmd in stdio or []:
        specs.append(spec_from_cli(command=cmd))
    hdrs = dict(h.split(":", 1) for h in header or [] if ":" in h)
    for u in url or []:
        s = spec_from_cli(url=u)
        s.headers = {k.strip(): v.strip() for k, v in hdrs.items()}
        specs.append(s)

    if only:
        specs = [s for s in specs if s.name in only]
    if not specs:
        err.print("[red]Nothing to scan.[/] Pass config files, --discover, --stdio or --url.")
        raise typer.Exit(2)

    if connect is None:
        connect = not discover
        if discover:
            err.print(
                "[dim]--discover runs static checks only. Add --connect to start each server and enumerate its "
                "tools (this executes the commands in your configs).[/]"
            )

    opts = ScanOptions(connect=connect, timeout=timeout, lock_path=lock, update_lock=update_lock, sources=sources)
    lock_existed = bool(lock and lock.exists())
    result = anyio.run(scan, specs, opts)

    if fmt == "terminal":
        console = Console(file=output.open("w", encoding="utf-8"), width=120) if output else Console()
        render_terminal(result, console, Severity.parse(min_severity), verbose)
    else:
        text = render(result, fmt)
        if output:
            output.write_text(text + "\n", encoding="utf-8")
        else:
            sys.stdout.write(text + "\n")
    if output:
        err.print(f"[green]Report written to {output}[/]")
    if lock and (update_lock or not lock_existed) and any(i.connected for i in result.inventories):
        err.print(f"[green]Lockfile written to {lock}[/]  (re-run with --lock to detect changes)")

    if fail_on.lower() != "none":
        worst = result.max_severity()
        if worst is not None and worst >= Severity.parse(fail_on):
            raise typer.Exit(1)


@app.command("rules")
def rules_cmd() -> None:
    """List every detection rule and its framework mappings."""
    t = Table(show_lines=False)
    t.add_column("id", style="bold")
    t.add_column("severity")
    t.add_column("title")
    t.add_column("OWASP LLM")
    t.add_column("MITRE ATLAS")
    for r in RULES.values():
        t.add_row(r.id, r.severity.label, r.title, ", ".join(r.owasp), ", ".join(r.atlas))
    Console().print(t)


if __name__ == "__main__":
    app()
