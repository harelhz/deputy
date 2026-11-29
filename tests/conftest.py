import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "lab"


def load_lab_server(name: str):
    """Import a lab server module and return its MCPServer instance (for in-process scans)."""
    path = LAB / "servers" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"lab_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod.mcp


@pytest.fixture
def anyio_backend():
    return "asyncio"
