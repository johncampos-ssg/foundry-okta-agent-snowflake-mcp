"""Prove the controls in your own Okta org. Prints PASS or FAIL for each check.

Default checks (read only, no Okta admin token):
  1. The Snowflake token has sub = the runner service app, cid and act = the agent.
  2. The token is valid for SNOWFLAKE_TOKEN_MINUTES (default 5) or less.
  3. The MCP server accepts the token and shows its tools.
  4. The runner service app cannot get a Snowflake token without the agent.
  5. The MCP server refuses the runner service app's own token.

With --kill-switch (needs OKTA_API_TOKEN). This deactivates the agent for a few
seconds, so do not use it on an agent that does real work:
  6. Deactivate the agent. Okta refuses the next token request.
  7. A token issued before that still works until it expires.
  8. Activate the agent again. Tokens work again.

Usage (from the repository root, after you load settings.local):
  python tests/live_checks.py
  python tests/live_checks.py --kill-switch
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "runner"))
sys.path.insert(0, str(ROOT / "okta"))

from mcp_check import call_mcp  # noqa: E402
from okta_token import ASSERTION_TYPE, Settings, TokenError, claims, get_snowflake_token  # noqa: E402
from signer import client_assertion, signer_from_env  # noqa: E402

results: list[bool] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append(ok)
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""))


def error_of(response: httpx.Response) -> str:
    try:
        body = response.json()
        return f"{response.status_code} {body.get('error', '')}".strip()
    except ValueError:
        return str(response.status_code)


def mcp_works(url: str, token: str) -> bool:
    try:
        return asyncio.run(call_mcp(url, token, None, None)) == 0
    except Exception as err:  # noqa: BLE001 - any failure means the call did not work
        print(f"      MCP error: {err}")
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kill-switch", action="store_true", help="also deactivate and activate the agent")
    args = parser.parse_args()

    mcp_url = os.environ.get("SNOWFLAKE_MCP_URL") or sys.exit("Missing setting: SNOWFLAKE_MCP_URL")
    max_seconds = int(os.environ.get("SNOWFLAKE_TOKEN_MINUTES", "5")) * 60
    s = Settings.from_env()
    runner = signer_from_env("RUNNER", os.environ)
    agent = signer_from_env("AGENT", os.environ)

    # 1 to 3: the normal path
    token = get_snowflake_token(s, runner, agent)["access_token"]
    c = claims(token)
    check("token sub = runner service app", c.get("sub") == s.runner_client_id, str(c.get("sub")))
    check("token cid and act = agent",
          c.get("cid") == s.agent_id and (c.get("act") or {}).get("sub") == s.agent_id, str(c.get("act")))
    check(f"token valid for {max_seconds // 60} minutes or less", c["exp"] - c["iat"] <= max_seconds, f"{c['exp'] - c['iat']}s")
    check("MCP server accepts the token", mcp_works(mcp_url, token))

    # 4: the runner service app asks the Snowflake authorization server directly
    url = f"{s.snowflake_as_issuer}/v1/token"
    r = httpx.post(url, timeout=30, data={
        "grant_type": "client_credentials", "scope": s.snowflake_scope,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": client_assertion(runner, s.runner_client_id, url)})
    check("runner service app cannot skip the agent", r.status_code != 200, error_of(r))

    # 5: the runner service app's own token, sent to the MCP server
    url = f"{s.agent_as_issuer}/v1/token"
    runner_token = httpx.post(url, timeout=30, data={
        "grant_type": "client_credentials", "scope": s.agent_scope, "resource": s.agent_resource_url,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": client_assertion(runner, s.runner_client_id, url)}).json()["access_token"]
    r = httpx.post(mcp_url, timeout=30, headers={
        "Authorization": f"Bearer {runner_token}", "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream"}, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "live-checks", "version": "1"}}})
    check("MCP server refuses the runner service app's own token", r.status_code in (401, 403), error_of(r))

    if args.kill_switch:
        from okta_admin import WP, Okta

        okta = Okta()
        okta.post(f"{WP}/ai-agents/{s.agent_id}/lifecycle/deactivate")
        start = time.time()
        okta.wait(lambda: okta.agent(s.agent_id)["status"] == "INACTIVE", "agent deactivation")
        print(f"      agent INACTIVE after {time.time() - start:.0f}s")
        try:
            # 6 and 7
            try:
                get_snowflake_token(s, runner, agent)
                check("deactivated agent gets no new token", False)
            except TokenError as err:
                check("deactivated agent gets no new token", err.step.startswith("agent ID-JAG"), f"{err.step}: {err.error}")
            check("earlier token still works until it expires", mcp_works(mcp_url, token),
                  f"expires in {c['exp'] - int(time.time())}s")
        finally:
            okta.post(f"{WP}/ai-agents/{s.agent_id}/lifecycle/activate")
            okta.wait(lambda: okta.agent(s.agent_id)["status"] == "ACTIVE", "agent activation")
        # 8: activation can take a few seconds to reach the token endpoint
        for _ in range(10):
            try:
                get_snowflake_token(s, runner, agent)
                check("activated agent gets tokens again", True)
                break
            except TokenError:
                time.sleep(3)
        else:
            check("activated agent gets tokens again", False)

    print(f"\n{sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
