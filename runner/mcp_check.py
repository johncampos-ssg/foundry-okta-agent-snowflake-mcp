"""Check the chain without Foundry: get a token, then call the MCP server directly.

Use this first. If it works, Foundry will work with the same settings.

Usage:  python mcp_check.py [tool-name] [json-arguments]
        python mcp_check.py                  (lists tools only)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from okta_token import Settings, TokenError, get_snowflake_token, safe_summary
from signer import signer_from_env


async def call_mcp(url: str, token: str, tool: str | None, args: dict | None) -> int:
    async with streamablehttp_client(url, headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
        async with ClientSession(r, w) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("tools:", [t.name for t in tools.tools])
            if not tool:
                return 0
            result = await session.call_tool(tool, args or {})
            for item in result.content:
                print(getattr(item, "text", item))
            return 1 if result.isError else 0


def main() -> None:
    url = os.environ.get("SNOWFLAKE_MCP_URL")
    if not url:
        sys.exit("Missing setting: SNOWFLAKE_MCP_URL")
    tool = sys.argv[1] if len(sys.argv) > 1 else None
    args = json.loads(sys.argv[2]) if len(sys.argv) > 2 else None
    settings = Settings.from_env()
    try:
        tok = get_snowflake_token(settings, signer_from_env("RUNNER", os.environ), signer_from_env("AGENT", os.environ))
    except TokenError as err:
        sys.exit(str(err))
    print("token claims:", json.dumps(safe_summary(tok["access_token"])))
    sys.exit(asyncio.run(call_mcp(url, tok["access_token"], tool, args)))


if __name__ == "__main__":
    main()
