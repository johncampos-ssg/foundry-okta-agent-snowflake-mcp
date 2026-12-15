"""Run one autonomous Azure AI Foundry task that uses Snowflake MCP tools.

The runner gets a fresh Snowflake token for the AI agent (okta_token.py), then
passes it to Foundry in the MCP tool's `authorization` field. Foundry calls the
MCP server with that token. The token lives for a few minutes and is not stored.

The tool goes inline on each Responses API request. A saved (named) Foundry
agent rejects request-level tools, so a per-run token needs inline mode.

Usage:  python foundry_run.py "<task prompt>"
        (no argument: uses FOUNDRY_PROMPT or a short default prompt)
"""

from __future__ import annotations

import json
import os
import sys

from okta_token import Settings, TokenError, get_snowflake_token, safe_summary
from signer import signer_from_env

DEFAULT_PROMPT = "List the tables you can see, then tell me which Snowflake user and role you ran as."


def build_mcp_tool(env: dict, token: str) -> dict:
    tool = {
        "type": "mcp",
        "server_label": env.get("MCP_SERVER_LABEL", "snowflake"),
        "server_url": env["SNOWFLAKE_MCP_URL"],
        "require_approval": "never",
        "authorization": token,
    }
    allowed = [t.strip() for t in env.get("MCP_ALLOWED_TOOLS", "").split(",") if t.strip()]
    if allowed:
        # Note: an empty list would allow every tool, so only set it when there is a value.
        tool["allowed_tools"] = allowed
    return tool


def main() -> None:
    from azure.ai.projects import AIProjectClient
    from azure.identity import DefaultAzureCredential

    env = os.environ
    for name in ("FOUNDRY_PROJECT_ENDPOINT", "FOUNDRY_MODEL", "SNOWFLAKE_MCP_URL"):
        if not env.get(name):
            sys.exit(f"Missing setting: {name}")
    prompt = sys.argv[1] if len(sys.argv) > 1 else env.get("FOUNDRY_PROMPT", DEFAULT_PROMPT)

    try:
        tok = get_snowflake_token(Settings.from_env(), signer_from_env("RUNNER", env), signer_from_env("AGENT", env))
    except TokenError as err:
        sys.exit(str(err))
    print("token claims:", json.dumps(safe_summary(tok["access_token"])))

    with AIProjectClient(endpoint=env["FOUNDRY_PROJECT_ENDPOINT"], credential=DefaultAzureCredential()) as project:
        with project.get_openai_client() as client:
            response = client.responses.create(
                model=env["FOUNDRY_MODEL"],
                instructions="You are an autonomous data agent. Use the Snowflake MCP tools to answer.",
                tools=[build_mcp_tool(env, tok["access_token"])],
                input=prompt,
            )

    sys.exit(report(response))


def report(response) -> int:
    """Print the MCP activity and the answer. Return 1 if any MCP step failed."""
    failed = getattr(response, "status", "completed") not in ("completed", None) or bool(getattr(response, "error", None))
    for item in response.output:
        if item.type in ("mcp_call", "mcp_list_tools"):
            error = getattr(item, "error", None)
            failed = failed or bool(error)
            label = getattr(item, "name", None) or getattr(item, "server_label", "")
            print(f"{item.type} {label}: {'ERROR ' + str(error)[:300] if error else 'ok'}")
    print("\nANSWER:", getattr(response, "output_text", ""))
    if failed:
        print("A step failed. If the error says the MCP server is unavailable, check the token claims above "
              "and the Snowflake user mapping.", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    main()
