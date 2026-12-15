"""Get a Snowflake access token for one AI agent, with no user involved.

Three requests, all signed with private keys (no client secrets):

  1. The runner service app gets its own token from the agent's custom
     authorization server (client_credentials). The token audience is the
     agent's resource URL. This is Okta "machine access" to the agent.
  2. The AI agent exchanges that token at the Okta org authorization server
     for an ID-JAG (RFC 8693 token exchange). The agent signs the request with
     its own key. A delegation link must allow the service app to delegate to
     the agent. Okta refuses this step if the agent is deactivated.
  3. The AI agent redeems the ID-JAG at the Snowflake custom authorization
     server (jwt-bearer grant). The result is a short-lived access token with
     sub = the service app and act = the agent.

Usage:  python okta_token.py            (prints decoded claims, not the token)
"""

from __future__ import annotations

import base64
import json
import os
import sys
from dataclasses import dataclass

import httpx

from signer import Signer, client_assertion, signer_from_env

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class TokenError(RuntimeError):
    def __init__(self, step: str, response: httpx.Response):
        self.step = step
        self.status = response.status_code
        try:
            body = response.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        self.error = body.get("error") or body.get("errorCode") or "unknown_error"
        self.description = body.get("error_description") or body.get("errorSummary") or ""
        super().__init__(f"{step} failed: HTTP {self.status} {self.error}: {self.description}")


@dataclass
class Settings:
    okta_org_url: str
    agent_id: str
    agent_as_issuer: str
    agent_resource_url: str
    agent_scope: str
    runner_client_id: str
    snowflake_as_issuer: str
    snowflake_scope: str

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Settings":
        env = env if env is not None else os.environ
        names = {
            "okta_org_url": "OKTA_ORG_URL",
            "agent_id": "OKTA_AGENT_ID",
            "agent_as_issuer": "OKTA_AGENT_AS_ISSUER",
            "agent_resource_url": "OKTA_AGENT_RESOURCE_URL",
            "runner_client_id": "OKTA_RUNNER_CLIENT_ID",
            "snowflake_as_issuer": "OKTA_SNOWFLAKE_AS_ISSUER",
        }
        missing = [v for v in names.values() if not env.get(v)]
        if missing:
            raise SystemExit("Missing settings: " + ", ".join(missing))
        values = {k: env[v].rstrip("/") for k, v in names.items()}
        return cls(
            **values,
            agent_scope=env.get("OKTA_AGENT_SCOPE", "agent.invoke"),
            snowflake_scope=env.get("OKTA_SNOWFLAKE_SCOPE", "session:role-any"),
        )


def _post(step: str, url: str, form: dict, timeout: float = 30) -> dict:
    response = httpx.post(url, data=form, timeout=timeout)
    if response.status_code != 200:
        raise TokenError(step, response)
    return response.json()


def get_snowflake_token(settings: Settings, runner: Signer, agent: Signer) -> dict:
    """Run the three steps. Returns the final token response from the Snowflake AS."""
    # 1. runner service app -> agent's authorization server (machine access)
    url1 = f"{settings.agent_as_issuer}/v1/token"
    t1 = _post("runner token (client_credentials)", url1, {
        "grant_type": "client_credentials",
        "scope": settings.agent_scope,
        "resource": settings.agent_resource_url,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": client_assertion(runner, settings.runner_client_id, url1),
    })["access_token"]

    # 2. agent: token exchange at the org authorization server -> ID-JAG.
    # Send `audience` only. Adding `resource` here returns invalid_target.
    url2 = f"{settings.okta_org_url}/oauth2/v1/token"
    id_jag = _post("agent ID-JAG (token exchange)", url2, {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
        "subject_token": t1,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "audience": settings.snowflake_as_issuer,
        "scope": settings.snowflake_scope,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": client_assertion(agent, settings.agent_id, url2),
    })["access_token"]

    # 3. agent: redeem the ID-JAG at the Snowflake authorization server
    url3 = f"{settings.snowflake_as_issuer}/v1/token"
    return _post("Snowflake token (jwt-bearer)", url3, {
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": id_jag,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": client_assertion(agent, settings.agent_id, url3),
    })


def claims(token: str) -> dict:
    """Decode a JWT payload without checking it. For logs and tests only."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def safe_summary(token: str) -> dict:
    """The claims worth logging. Never log the token itself."""
    c = claims(token)
    return {k: c[k] for k in ("iss", "aud", "sub", "cid", "act", "scp", "exp", "iat") if k in c}


def main() -> None:
    settings = Settings.from_env()
    runner = signer_from_env("RUNNER", os.environ)
    agent = signer_from_env("AGENT", os.environ)
    try:
        tok = get_snowflake_token(settings, runner, agent)
    except TokenError as err:
        sys.exit(str(err))
    print(json.dumps(safe_summary(tok["access_token"]), indent=2))


if __name__ == "__main__":
    main()
