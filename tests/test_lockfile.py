from mcp_deputy.lockfile import build_lock, compare, tool_hash
from mcp_deputy.models import ServerInventory, ServerSpec, ToolInfo


def inv(*tools):
    return ServerInventory(spec=ServerSpec("srv", "stdio"), connected=True, tools=list(tools))


def test_hash_is_stable_and_sensitive():
    a = ToolInfo("srv", "t", "desc", {"type": "object"})
    assert tool_hash(a) == tool_hash(ToolInfo("srv", "t", "desc", {"type": "object"}))
    assert tool_hash(a) != tool_hash(ToolInfo("srv", "t", "desc!", {"type": "object"}))


def test_compare_detects_changes():
    lock = build_lock(
        [inv(ToolInfo("srv", "keep", "same"), ToolInfo("srv", "change", "v1"), ToolInfo("srv", "gone", "x"))]
    )
    found = compare(
        lock, [inv(ToolInfo("srv", "keep", "same"), ToolInfo("srv", "change", "v2"), ToolInfo("srv", "new", "n"))]
    )
    by = {f.rule_id: f for f in found}
    assert set(by) == {"DEP-R001", "DEP-R002", "DEP-R003"}
    assert "-v1" in by["DEP-R001"].evidence and "+v2" in by["DEP-R001"].evidence
