"""Regenerate docs/demo.svg and examples/ reports from a live scan of the lab.

uv run python scripts/render_demo.py
"""

import io
from pathlib import Path

import anyio
from rich.console import Console

from mcp_deputy.config import parse_config
from mcp_deputy.models import Severity
from mcp_deputy.report import render_terminal, to_markdown, to_sarif
from mcp_deputy.scanner import ScanOptions, scan

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    specs = parse_config(Path("lab/mcp.json"))
    result = anyio.run(scan, specs, ScanOptions(sources=["lab/mcp.json"]))
    console = Console(record=True, width=118, force_terminal=True, file=io.StringIO())
    render_terminal(result, console, Severity.HIGH)
    svg = console.export_svg(title="deputy scan lab/mcp.json --min-severity high")
    # Keep leading spaces (ASCII banner, indents) when browsers / GitHub render the SVG.
    svg = svg.replace("<svg ", '<svg xml:space="preserve" ', 1)
    (ROOT / "docs" / "demo.svg").write_text(svg)
    (ROOT / "examples" / "lab-report.md").write_text(to_markdown(result))
    (ROOT / "examples" / "lab-report.sarif").write_text(to_sarif(result) + "\n")
    print("wrote docs/demo.svg, examples/lab-report.md, examples/lab-report.sarif")


if __name__ == "__main__":
    main()
