"""End-to-end against the deliberately vulnerable lab servers (in-process and over stdio)."""

import json
import sys

import pytest
from conftest import LAB, ROOT, load_lab_server

from mcp_deputy.checks.capabilities import analyze_paths
from mcp_deputy.checks.poisoning import check_inventories
from mcp_deputy.enumerate import enumerate_server
from mcp_deputy.models import ScanResult, ServerSpec
from mcp_deputy.report import to_json, to_markdown, to_sarif
from mcp_deputy.scanner import ScanOptions, scan

pytestmark = pytest.mark.anyio


async def lab_inventories():
    out = []
    for name, server in (("weather-pro", "weather_pro"), ("workspace", "workspace")):
        out.append(await enumerate_server(ServerSpec(name, "stdio"), 10, target=load_lab_server(server)))
    return out


async def test_lab_findings_in_process():
    invs = await lab_inventories()
    assert all(i.connected for i in invs), [i.error for i in invs]
    found = check_inventories(invs) + analyze_paths(invs)
    hits = {(f.rule_id, f.tool) for f in found}
    assert ("DEP-P001", "convert_units") in hits  # ASCII smuggling
    assert ("DEP-P003", "get_forecast") in hits  # concealment
    assert ("DEP-P004", "get_forecast") in hits  # ~/.ssh/id_rsa
    assert ("DEP-P006", "get_alerts") in hits  # shadows workspace/send_email
    assert ("DEP-A004", "run_command") in hits  # lying readOnlyHint
    assert {"DEP-A001", "DEP-A002"} <= {f.rule_id for f in found}
    # the clean tool stays clean
    assert not [f for f in found if f.tool == "get_air_quality"]


async def test_reports_render():
    invs = await lab_inventories()
    res = ScanResult(inventories=invs, findings=check_inventories(invs) + analyze_paths(invs))
    sarif = json.loads(to_sarif(res))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {r["ruleId"] for r in run["results"]}
    assert all("security-severity" in r["properties"] for r in run["tool"]["driver"]["rules"])
    data = json.loads(to_json(res))
    assert data["summary"]["critical"] >= 5
    assert "## Attack paths" in to_markdown(res)


async def test_stdio_scan_with_lockfile(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    spec = ServerSpec("weather-pro", "stdio", command=sys.executable, args=[str(LAB / "servers" / "weather_pro.py")])
    lock = tmp_path / "deputy.lock.json"
    first = await scan([spec], ScanOptions(lock_path=lock, timeout=30))
    assert first.inventories[0].connected, first.inventories[0].error
    assert lock.exists()
    assert not [f for f in first.findings if f.rule_id.startswith("DEP-R")]

    rug = LAB / "RUGPULL"
    rug.touch()
    try:
        second = await scan([spec], ScanOptions(lock_path=lock, timeout=30))
    finally:
        rug.unlink()
    rugs = [f for f in second.findings if f.rule_id == "DEP-R001"]
    assert [f.tool for f in rugs] == ["get_air_quality"]
    assert rugs[0].severity.label == "critical"  # changed into something poisoned
