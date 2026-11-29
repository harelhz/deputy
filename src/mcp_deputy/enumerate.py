"""Connect to MCP servers and pull their full advertised surface.

deputy only *lists* things. It never calls a tool, reads a resource or renders a prompt,
so enumeration has no side effects beyond starting the server process.
"""

from __future__ import annotations

import os
from typing import Any

import anyio
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from .models import ServerInventory, ServerSpec, ToolInfo

MAX_PAGES = 50


def _dump(model: Any) -> dict[str, Any]:
    if model is None:
        return {}
    if hasattr(model, "model_dump"):
        return model.model_dump(by_alias=True, exclude_none=True)
    return dict(model)


def _transport(spec: ServerSpec, errlog):
    if spec.transport == "http":
        http = create_mcp_http_client(headers=spec.headers or None)
        return streamable_http_client(spec.url, http_client=http)
    params = StdioServerParameters(command=spec.command, args=spec.args, env=spec.env or None)
    return stdio_client(params, errlog=errlog)


async def _paginate(fetch, attr: str) -> list[Any]:
    items, cursor = [], None
    for _ in range(MAX_PAGES):
        page = await fetch(cursor=cursor)
        items.extend(getattr(page, attr))
        cursor = page.next_cursor
        if not cursor:
            break
    return items


async def _collect(client: Client, inv: ServerInventory) -> None:
    info = client.server_info
    if info is not None:
        inv.server_name = getattr(info, "name", None)
        inv.server_version = getattr(info, "version", None)
    inv.instructions = client.instructions
    caps = client.server_capabilities

    if getattr(caps, "tools", None) is not None:
        for t in await _paginate(client.list_tools, "tools"):
            inv.tools.append(
                ToolInfo(
                    server=inv.spec.name,
                    name=t.name,
                    description=t.description or "",
                    input_schema=_dump(t.input_schema) if not isinstance(t.input_schema, dict) else t.input_schema,
                    annotations=_dump(t.annotations),
                )
            )
    if getattr(caps, "prompts", None) is not None:
        inv.prompts = [_dump(p) for p in await _paginate(client.list_prompts, "prompts")]
    if getattr(caps, "resources", None) is not None:
        inv.resources = [_dump(r) for r in await _paginate(client.list_resources, "resources")]


async def enumerate_server(spec: ServerSpec, timeout: float = 30.0, target: Any = None) -> ServerInventory:
    """Enumerate one server. `target` overrides the transport (used for in-process tests)."""
    inv = ServerInventory(spec=spec)
    try:
        with open(os.devnull, "w") as errlog:  # noqa: ASYNC230 - devnull never blocks
            with anyio.fail_after(timeout):
                async with Client(target if target is not None else _transport(spec, errlog)) as client:
                    await _collect(client, inv)
        inv.connected = True
    except TimeoutError:
        inv.error = f"timed out after {timeout:.0f}s"
    except Exception as exc:  # noqa: BLE001 - any failure just means "no live data"
        inv.error = _root_cause(exc)
    return inv


def _root_cause(exc: BaseException) -> str:
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}"[:300]


async def enumerate_all(specs: list[ServerSpec], timeout: float = 30.0) -> list[ServerInventory]:
    results: list[ServerInventory | None] = [None] * len(specs)

    async def run(i: int, spec: ServerSpec) -> None:
        results[i] = await enumerate_server(spec, timeout)

    async with anyio.create_task_group() as tg:
        for i, spec in enumerate(specs):
            tg.start_soon(run, i, spec)
    return [r for r in results if r is not None]
