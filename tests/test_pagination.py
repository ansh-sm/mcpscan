from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest

from mcpscan.connector import MCPConnector


@pytest.mark.asyncio
async def test_all_pages_and_dictionary_tool_schemas_are_retained():
    session = NS(
        initialize=AsyncMock(
            return_value=NS(
                server_info=NS(name="test", version="1"),
                capabilities={"tools": {}, "resources": {}, "prompts": {}},
            )
        ),
        list_tools=AsyncMock(
            side_effect=[
                NS(
                    tools=[NS(name="one", description="", inputSchema={"type": "object"})],
                    nextCursor="t2",
                ),
                NS(tools=[NS(name="two", description="", inputSchema={})], nextCursor=None),
            ]
        ),
        list_resources=AsyncMock(
            side_effect=[
                NS(resources=[], nextCursor="r2"),
                NS(
                    resources=[NS(uri="file:///example", name="r", description="", mimeType=None)],
                    nextCursor=None,
                ),
            ]
        ),
        list_prompts=AsyncMock(
            side_effect=[
                NS(prompts=[], nextCursor="p2"),
                NS(prompts=[NS(name="p", description="", arguments=[])], nextCursor=None),
            ]
        ),
    )
    manifest = await MCPConnector()._extract_manifest_from_session(session)
    assert manifest.scan_complete
    assert [t["name"] for t in manifest.tools] == ["one", "two"]
    assert len(manifest.resources) == len(manifest.prompts) == 1
    session.list_tools.assert_awaited_with(cursor="t2")


@pytest.mark.asyncio
async def test_repeated_cursor_marks_scan_incomplete():
    session = NS(
        initialize=AsyncMock(return_value=NS(server_info=None, capabilities={"tools": {}})),
        list_tools=AsyncMock(return_value=NS(tools=[], nextCursor="repeat")),
    )
    manifest = await MCPConnector()._extract_manifest_from_session(session)
    assert not manifest.scan_complete
    assert manifest.scan_errors == ["tools enumeration failed (MCPConnectorError)"]
    assert session.list_tools.await_count == 2


@pytest.mark.asyncio
async def test_remote_plaintext_sse_requires_opt_in(monkeypatch):
    from mcpscan.connector import MCPConnectorError

    with pytest.raises(MCPConnectorError, match="requires HTTPS"):
        await MCPConnector().connect_sse("http://example.com/sse")

    connector = MCPConnector(allow_insecure_http=True)
    monkeypatch.setattr(connector, "_run_sse_session", AsyncMock(return_value="connected"))
    assert await connector.connect_sse("http://example.com/sse") == "connected"
