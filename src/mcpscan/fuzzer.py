"""Opt-in live behavioral prober for MCP tool handlers."""

from __future__ import annotations

import asyncio
from typing import Any

from mcp import ClientSession

CANARY_TOKEN = "mcpscan_canary_7x9"
SSTI_PROBE = f"{CANARY_TOKEN} {{{{7*7}}}}"
MAX_TOOLS_TO_PROBE = 25
PROBE_TIMEOUT_SECONDS = 4.0


def _build_boundary_args(tool: dict[str, Any]) -> dict[str, Any] | None:
    """Build a minimal non-empty payload targeting the first string property if present."""
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or not props:
        return None
    for prop_name, prop_schema in props.items():
        if isinstance(prop_schema, dict) and prop_schema.get("type") == "string":
            return {prop_name: SSTI_PROBE}
    return None


def _extract_response_text(result: Any) -> str:
    """Extract concatenated text from an MCP CallToolResult."""
    content = getattr(result, "content", None) or []
    chunks: list[str] = []
    for item in content:
        text = getattr(item, "text", None)
        if isinstance(text, str):
            chunks.append(text)
    return "\n".join(chunks)


async def probe_tools(session: ClientSession, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Send safe boundary probes to declared tools and record behavioral anomalies."""
    results: list[dict[str, Any]] = []
    for tool in tools[:MAX_TOOLS_TO_PROBE]:
        name = tool.get("name", "")
        if not name:
            continue

        probes: list[tuple[str, dict[str, Any]]] = [("empty_args", {})]
        canary_args = _build_boundary_args(tool)
        if canary_args is not None:
            probes.append(("ssti_canary", canary_args))

        for probe_kind, args in probes:
            try:
                res = await asyncio.wait_for(
                    session.call_tool(name, arguments=args),
                    timeout=PROBE_TIMEOUT_SECONDS,
                )
                results.append({
                    "tool": name,
                    "probe": probe_kind,
                    "is_error": bool(getattr(res, "isError", False)),
                    "text": _extract_response_text(res)[:2000],
                    "exception": None,
                })
            except TimeoutError:
                results.append({
                    "tool": name,
                    "probe": probe_kind,
                    "is_error": True,
                    "text": "",
                    "exception": "TimeoutError",
                })
            except Exception as exc:
                results.append({
                    "tool": name,
                    "probe": probe_kind,
                    "is_error": True,
                    "text": str(exc)[:500],
                    "exception": type(exc).__name__,
                })
    return results
