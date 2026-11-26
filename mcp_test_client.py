#!/usr/bin/env python3
"""
Reusable MCP client to test the running aruba-central MCP server.

The server runs as streamable-http on 0.0.0.0:8000 (endpoint /mcp).

Usage:
    # List all tool names
    python mcp_test_client.py list

    # List tools with their input schema (optionally filter by substring)
    python mcp_test_client.py list --full
    python mcp_test_client.py list --full gateway

    # Call a tool (args as a JSON object)
    python mcp_test_client.py call get_gateways '{"status": "ONLINE"}'
    python mcp_test_client.py call get_cluster_members '{"cluster_name": "profile_cluster_paris"}'

    # Run a small built-in smoke test of the gateway tools
    python mcp_test_client.py smoke
"""
import argparse
import asyncio
import json
import os
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

def _auth_headers():
    """Bearer token for the MCP endpoint, read from MCP_AUTH_TOKEN."""
    tok = os.environ.get("MCP_AUTH_TOKEN", "")
    return {"Authorization": f"Bearer {tok}"} if tok else {}


DEFAULT_URL = os.environ.get("MCP_URL", "http://127.0.0.1:8001/mcp")


async def _connect(url):
    """Context helper yielding an initialized ClientSession."""
    return streamablehttp_client(url, headers=_auth_headers())


async def list_tools(url, full=False, needle=""):
    async with streamablehttp_client(url, headers=_auth_headers()) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            resp = await session.list_tools()
            tools = resp.tools
            if needle:
                tools = [t for t in tools if needle.lower() in t.name.lower()]
            print(f"{len(tools)} tool(s):\n")
            for t in sorted(tools, key=lambda x: x.name):
                if full:
                    props = list((t.inputSchema or {}).get("properties", {}).keys())
                    print(f"- {t.name}({', '.join(props)})")
                    if t.description:
                        print(f"    {t.description.strip().splitlines()[0]}")
                else:
                    print(f"- {t.name}")


def _print_result(result):
    for block in result.content:
        text = getattr(block, "text", None)
        print(text if text is not None else block)


async def call_tool(url, name, args):
    async with streamablehttp_client(url, headers=_auth_headers()) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(name, args)
            print(f"== {name}({json.dumps(args)}) ==")
            _print_result(result)
            if result.isError:
                print("[tool reported an error]")
                return 1
    return 0


async def smoke(url):
    """Quick end-to-end check of the gateway tools through MCP."""
    checks = [
        ("get_gateways", {"status": "ONLINE", "clustered": "yes"}),
        ("get_cluster_members", {"cluster_name": "profile_cluster_paris"}),
        ("get_cluster_tunnels", {"cluster_name": "profile_cluster_paris"}),
    ]
    rc = 0
    async with streamablehttp_client(url, headers=_auth_headers()) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
            print(f"server exposes {len(tools)} tools\n")
            for name, args in checks:
                if name not in tools:
                    print(f"MISSING  {name}")
                    rc = 1
                    continue
                result = await session.call_tool(name, args)
                text = ""
                if result.content:
                    text = getattr(result.content[0], "text", "") or ""
                status = "ERR " if (result.isError or text.startswith("Error:")) else "OK  "
                if status.strip() == "ERR":
                    rc = 1
                print(f"{status} {name}({json.dumps(args)})")
                print(f"      {text[:160]}")
    return rc


def main():
    p = argparse.ArgumentParser(description="MCP test client for aruba-central")
    p.add_argument("--url", default=DEFAULT_URL, help=f"MCP endpoint (default {DEFAULT_URL})")
    sub = p.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("list", help="list available tools")
    pl.add_argument("needle", nargs="?", default="", help="filter tools by substring")
    pl.add_argument("--full", action="store_true", help="show params and first doc line")

    pc = sub.add_parser("call", help="call a tool")
    pc.add_argument("name")
    pc.add_argument("args", nargs="?", default="{}", help="JSON object of arguments")

    sub.add_parser("smoke", help="run a quick gateway smoke test")

    a = p.parse_args()
    try:
        if a.cmd == "list":
            asyncio.run(list_tools(a.url, full=a.full, needle=a.needle))
            return 0
        if a.cmd == "call":
            try:
                args = json.loads(a.args)
            except json.JSONDecodeError as e:
                print(f"Invalid JSON args: {e}")
                return 2
            return asyncio.run(call_tool(a.url, a.name, args))
        if a.cmd == "smoke":
            return asyncio.run(smoke(a.url))
    except Exception as e:
        print(f"Client error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
