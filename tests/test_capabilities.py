from mcp_deputy.checks.capabilities import EXEC, EXFIL, PRIVATE, UNTRUSTED, analyze_paths, classify
from mcp_deputy.models import ServerInventory, ServerSpec, ToolInfo


def inv(server, *tools):
    return ServerInventory(
        spec=ServerSpec(server, "stdio"),
        connected=True,
        tools=[t if isinstance(t, ToolInfo) else ToolInfo(server, t) for t in tools],
    )


def tags(name, **kw):
    return set(classify(ToolInfo("s", name, **kw)))


def test_classification():
    assert tags("fetch_url") == {UNTRUSTED}
    assert tags("read_file") == {PRIVATE}
    assert tags("send_email") == {EXFIL}
    assert EXEC in tags("run_shell_command")
    assert tags("get_weather") == set()
    assert EXEC not in tags("execute_sql")
    assert PRIVATE not in tags("delete_file")


def test_trifecta_across_servers():
    found = analyze_paths([inv("web", "fetch_url"), inv("fs", "read_file"), inv("mail", "send_email")])
    tri = [f for f in found if f.rule_id == "DEP-A001"]
    assert len(tri) == 1
    assert tri[0].chain == ["web/fetch_url", "fs/read_file", "mail/send_email"]
    assert tri[0].server is None  # cross-server path
    assert "crosses server boundaries" in tri[0].message


def test_no_trifecta_without_untrusted_input():
    found = analyze_paths([inv("fs", "read_file"), inv("mail", "send_email")])
    assert not [f for f in found if f.rule_id.startswith("DEP-A00")]


def test_injection_to_exec():
    found = analyze_paths([inv("x", "fetch_url", "run_shell_command")])
    assert "DEP-A002" in {f.rule_id for f in found}


def test_misleading_read_only_annotation():
    t = ToolInfo(
        "x",
        "run_command",
        input_schema={"properties": {"command": {"type": "string"}}},
        annotations={"readOnlyHint": True},
    )
    found = analyze_paths([inv("x", t)])
    assert [f.rule_id for f in found] == ["DEP-A004"]
