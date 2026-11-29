"""Orchestrates a scan: static config checks, live enumeration, analysis, lockfile."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .checks.capabilities import analyze_paths
from .checks.poisoning import check_inventories
from .config import static_checks
from .enumerate import enumerate_all
from .lockfile import compare, write_lock
from .models import ScanResult, ServerInventory, ServerSpec, Severity
from .rules import finding


@dataclass
class ScanOptions:
    connect: bool = True
    timeout: float = 30.0
    lock_path: Path | None = None
    update_lock: bool = False
    sources: list[str] = field(default_factory=list)


async def scan(specs: list[ServerSpec], opts: ScanOptions) -> ScanResult:
    result = ScanResult(sources=opts.sources)
    for spec in specs:
        result.findings += static_checks(spec)

    if opts.connect and specs:
        result.inventories = await enumerate_all(specs, opts.timeout)
    else:
        result.inventories = [ServerInventory(spec=s, error="not connected (static scan)") for s in specs]

    for inv in result.inventories:
        if opts.connect and not inv.connected:
            result.findings.append(
                finding("DEP-E001", f"{inv.spec.display}: {inv.error}", server=inv.spec.name, source=inv.spec.source)
            )

    live = [inv for inv in result.inventories if inv.connected]
    result.findings += check_inventories(live)
    result.findings += analyze_paths(live)

    if opts.lock_path and live:
        if opts.lock_path.exists() and not opts.update_lock:
            lock = json.loads(opts.lock_path.read_text(encoding="utf-8"))
            result.findings += compare(lock, live)
        else:
            write_lock(opts.lock_path, live)

    # A definition that changed *into* something poisoned is an active rug pull, not an update.
    poisoned = {
        (f.server, f.tool) for f in result.findings if f.rule_id.startswith("DEP-P") and f.severity >= Severity.HIGH
    }
    for f in result.findings:
        if f.rule_id in ("DEP-R001", "DEP-R002") and (f.server, f.tool) in poisoned:
            f.severity = Severity.CRITICAL
            f.message += " The new definition is poisoned."
    return result
