"""Onboard one autonomous agent in Okta for AI Agents. Safe to run again.

What it creates or updates:
  1. Runner service app      OIDC service app, client_credentials, private_key_jwt.
                             It starts each run. It holds no access to Snowflake.
  2. AI agent                The workload principal. Platform, resource URL, public key.
  3. Agent authorization     A custom authorization server for the agent ("Machine access").
     server                  Only the runner service app can get a token here.
  4. Delegation link         Lets the runner service app delegate to the agent.
  5. Resource connection     Agent -> the Snowflake custom authorization server
                             (IDENTITY_ASSERTION_CUSTOM_AS).
  6. Snowflake AS policy     A policy on the Snowflake custom authorization server that
                             allows only the agent, only the jwt-bearer grant, 5-minute tokens.

Private keys stay in Azure Key Vault. This script reads only the public keys.

Usage:  python setup_agent.py            (reads the environment, then settings.local)
        python setup_agent.py --check    (report what exists, change nothing)
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "runner"))

from okta_admin import RS, WP, Okta  # noqa: E402
from signer import signer_from_env  # noqa: E402

AGENT_SCOPE = "agent.invoke"
SNOWFLAKE_SCOPE = "session:role-any"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"'))


def need(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        sys.exit(f"Missing setting: {name}")
    return value


def log(msg: str) -> None:
    print(f"  {msg}")


def ensure_runner_app(okta: Okta, label: str, jwk: dict, check: bool) -> dict:
    apps = [a for a in okta.list_all("/api/v1/apps", q=label) if a["label"] == label]
    if apps:
        app = apps[0]
        cid = app["credentials"]["oauthClient"]["client_id"]
        keys = (app["settings"]["oauthClient"].get("jwks") or {}).get("keys") or []
        if not any(k.get("kid") == jwk["kid"] for k in keys):
            if check:
                log("runner app: current public key NOT registered")
            else:
                app["settings"]["oauthClient"]["jwks"] = {"keys": keys + [jwk]}
                app = okta.put(f"/api/v1/apps/{app['id']}", json=app)
                log("runner app: added current public key")
        if app["status"] != "ACTIVE":
            if check:
                log(f"runner app: status {app['status']}")
            else:
                okta.post(f"/api/v1/apps/{app['id']}/lifecycle/activate")
                log("runner app: activated")
        log(f"runner app: {cid} (exists)")
        return app
    if check:
        log("runner app: MISSING")
        return {}
    app = okta.post("/api/v1/apps", json={
        "name": "oidc_client",
        "label": label,
        "signOnMode": "OPENID_CONNECT",
        "credentials": {"oauthClient": {"token_endpoint_auth_method": "private_key_jwt"}},
        "settings": {"oauthClient": {
            "application_type": "service",
            "grant_types": ["client_credentials"],
            "response_types": ["token"],
            "jwks": {"keys": [jwk]},
        }},
    })
    log(f"runner app: {app['credentials']['oauthClient']['client_id']} (created)")
    return app


def ensure_agent(okta: Okta, name: str, resource_url: str, platform: str, external_id: str, check: bool) -> dict:
    agent = okta.find_agent(name)
    if agent:
        log(f"agent: {agent['id']} status {agent['status']} (exists)")
        return agent
    if check:
        log("agent: MISSING")
        return {}
    okta.post(f"{WP}/ai-agents", json={
        "profile": {"name": name, "platform": platform, "externalId": external_id},
        "resourceUrl": resource_url,
    })
    agent = okta.wait(lambda: okta.find_agent(name), "agent registration")
    log(f"agent: {agent['id']} (created)")
    return agent


def ensure_agent_key(okta: Okta, agent_id: str, jwk: dict, check: bool) -> None:
    keys = okta.get(f"{WP}/ai-agents/{agent_id}/credentials/jwks")
    keys = keys.get("data", keys) if isinstance(keys, dict) else keys
    match = [k for k in keys if k.get("kid") == jwk["kid"]]
    if not match:
        if check:
            log("agent key: MISSING")
            return
        key = okta.post(f"{WP}/ai-agents/{agent_id}/credentials/jwks", json=jwk)
        match = [key]
        log(f"agent key: {jwk['kid']} (uploaded)")
    key = match[0]
    if key.get("status") != "ACTIVE" and not check:
        okta.post(f"{WP}/ai-agents/{agent_id}/credentials/jwks/{key['id']}/lifecycle/activate")
        log("agent key: activated")
    else:
        log(f"agent key: {jwk['kid']} {key.get('status')}")


def ensure_auth_server(okta: Okta, name: str, audience: str, scope: str, check: bool) -> dict:
    found = [s for s in okta.get("/api/v1/authorizationServers", params={"q": name}) if s["name"] == name]
    if found:
        asrv = found[0]
        log(f"agent auth server: {asrv['id']} (exists)")
    elif check:
        log("agent auth server: MISSING")
        return {}
    else:
        asrv = okta.post("/api/v1/authorizationServers", json={
            "name": name,
            "description": "Machine access to one AI agent. Only the runner service app may get tokens here.",
            "audiences": [audience],
        })
        log(f"agent auth server: {asrv['id']} (created)")
    ensure_scope(okta, asrv["id"], scope, check)
    return asrv


def ensure_scope(okta: Okta, as_id: str, scope: str, check: bool) -> None:
    names = {s["name"] for s in okta.get(f"/api/v1/authorizationServers/{as_id}/scopes")}
    if scope in names:
        return
    if check:
        log(f"scope {scope} on {as_id}: MISSING")
        return
    okta.post(f"/api/v1/authorizationServers/{as_id}/scopes", json={
        "name": scope, "description": "Used by AI agent machine access",
        "consent": "IMPLICIT", "metadataPublish": "ALL_CLIENTS"})
    log(f"scope {scope}: created on {as_id}")


def ensure_policy(okta: Okta, as_id: str, name: str, clients: list[str], grant: str, scope: str,
                  minutes: int, check: bool) -> None:
    """One policy, one rule: these clients, this grant, this scope, short tokens."""
    pols = [p for p in okta.get(f"/api/v1/authorizationServers/{as_id}/policies") if p["name"] == name]
    if pols:
        pol = pols[0]
        missing = [c for c in clients if c not in pol["conditions"]["clients"]["include"]]
        if missing and check:
            log(f"policy '{name}': MISSING clients {missing}")
        elif missing:
            pol["conditions"]["clients"]["include"] += missing
            okta.put(f"/api/v1/authorizationServers/{as_id}/policies/{pol['id']}", json=pol)
            log(f"policy '{name}': added clients {missing}")
        else:
            log(f"policy '{name}': ok")
    elif check:
        log(f"policy '{name}': MISSING")
        return
    else:
        pol = okta.post(f"/api/v1/authorizationServers/{as_id}/policies", json={
            "type": "OAUTH_AUTHORIZATION_POLICY", "status": "ACTIVE", "name": name, "priority": 1,
            "description": "Managed by setup_agent.py",
            "conditions": {"clients": {"include": clients}}})
        log(f"policy '{name}': created")
    rules = okta.get(f"/api/v1/authorizationServers/{as_id}/policies/{pol['id']}/rules")
    for rule in rules:
        grants = rule["conditions"]["grantTypes"]["include"]
        life = rule["actions"]["token"]["accessTokenLifetimeMinutes"]
        if grants != [grant] or life > minutes:
            print(f"  WARNING: rule '{rule['name']}' in policy '{name}' allows {grants} with "
                  f"{life}-minute tokens. Expected only {grant} and at most {minutes} minutes.")
    if rules or check:
        return
    okta.post(f"/api/v1/authorizationServers/{as_id}/policies/{pol['id']}/rules", json={
        "type": "RESOURCE_ACCESS", "name": f"{grant.rsplit(':', 1)[-1]} only", "priority": 1,
        "conditions": {
            "people": {"groups": {"include": ["EVERYONE"]}},
            "grantTypes": {"include": [grant]},
            "scopes": {"include": [scope]}},
        "actions": {"token": {"accessTokenLifetimeMinutes": minutes,
                              "refreshTokenLifetimeMinutes": 0, "refreshTokenWindowMinutes": 10080}}})
    log(f"rule: {grant} only, scope {scope}, {minutes}-minute tokens")


def warn_on_bypass(okta: Okta, as_id: str, runner_cid: str, own_policy: str) -> None:
    """The runner app must not reach the Snowflake AS directly. Flag other policies that allow it."""
    for pol in okta.get(f"/api/v1/authorizationServers/{as_id}/policies"):
        if pol["name"] == own_policy or pol.get("status") != "ACTIVE":
            continue
        inc = pol["conditions"]["clients"]["include"]
        if "ALL_CLIENTS" not in inc and runner_cid not in inc:
            continue
        for rule in okta.get(f"/api/v1/authorizationServers/{as_id}/policies/{pol['id']}/rules"):
            if rule.get("status") == "ACTIVE" and "client_credentials" in rule["conditions"]["grantTypes"]["include"]:
                print(f"  WARNING: policy '{pol['name']}' rule '{rule['name']}' lets the runner app get "
                      f"Snowflake tokens with client_credentials, which skips the agent. Narrow its clients.")


def ensure_delegation_link(okta: Okta, runner_cid: str, agent_id: str, agent_as_id: str, check: bool) -> None:
    # Delegation links need the org's real ORN partition ("okta", or "oktapreview" on
    # preview orgs). Read it from the ORN that Okta returns for the attached server.
    def attached_orn():
        attached = okta.get(f"{RS}/a2a-servers/{agent_id}/authorization-servers").get("data", [])
        return next((a["orn"] for a in attached if a["id"] == agent_as_id), None)

    as_orn = attached_orn()
    if not as_orn:
        if check:
            log("delegation link: cannot check, agent auth server not attached")
            return
        as_orn = okta.wait(attached_orn, "agent auth server attachment")
    partition, org = as_orn.split(":")[1], okta.org_id
    from_orn = f"orn:{partition}:idp:{org}:apps:oidc_client:{runner_cid}"
    to_orn = f"orn:{partition}:directory:{org}:workload-principals:ai-agents:{agent_id}"
    links = okta.list_all(f"{WP}/delegation-links", filter=f'to.resourceOrn eq "{to_orn}"')
    if any(l["from"].get("clientOrn", "").endswith(runner_cid) for l in links):
        log("delegation link: runner app -> agent (exists)")
        return
    if check:
        log("delegation link: MISSING")
        return
    okta.post(f"{WP}/delegation-links", json={
        "from": {"type": "OKTA_AUTHORIZATION_SERVER", "clientOrn": from_orn, "tokenType": "ACCESS_TOKEN"},
        "to": {"resourceOrn": to_orn, "authorizationServerOrn": as_orn}})
    log("delegation link: runner app -> agent (created)")


def ensure_a2a_auth_server(okta: Okta, agent_id: str, agent_as_id: str, check: bool) -> None:
    attached = okta.get(f"{RS}/a2a-servers/{agent_id}/authorization-servers").get("data", [])
    if any(a["id"] == agent_as_id for a in attached):
        log("machine access: auth server attached to agent (exists)")
        return
    if check:
        log("machine access: auth server NOT attached")
        return
    okta.post(f"{RS}/a2a-servers/{agent_id}/authorization-servers",
              json={"type": "OKTA", "orn": okta.as_orn(agent_as_id)})
    log("machine access: auth server attached to agent")


def ensure_connection(okta: Okta, agent_id: str, sf_as_id: str, resource_indicator: str | None, check: bool) -> None:
    conns = okta.get(f"{WP}/ai-agents/{agent_id}/connections").get("data", [])
    mine = [c for c in conns if c["connectionType"] == "IDENTITY_ASSERTION_CUSTOM_AS"
            and c["authorizationServer"]["orn"].endswith(f":authorization_servers:{sf_as_id}")]
    if mine:
        conn = mine[0]
    elif check:
        log("resource connection: MISSING")
        return
    else:
        body = {"connectionType": "IDENTITY_ASSERTION_CUSTOM_AS",
                "authorizationServer": {"orn": okta.as_orn(sf_as_id)},
                "scopeCondition": "INCLUDE_ONLY", "scopes": [SNOWFLAKE_SCOPE]}
        if resource_indicator:
            body["resourceIndicator"] = resource_indicator
        conn = okta.post(f"{WP}/ai-agents/{agent_id}/connections", json=body)
        log(f"resource connection: {conn['id']} (created)")
    if conn["status"] != "ACTIVE" and not check:
        okta.post(f"{WP}/ai-agents/{agent_id}/connections/{conn['id']}/lifecycle/activate")
    log(f"resource connection: {conn['id']} to Snowflake AS")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="report only, change nothing")
    parser.add_argument("--env-file", default="settings.local")
    args = parser.parse_args()
    load_dotenv(Path(args.env_file))

    agent_name = need("AGENT_NAME")
    resource_url = need("OKTA_AGENT_RESOURCE_URL")
    sf_as_id = need("OKTA_SNOWFLAKE_AS_ID")
    platform = os.environ.get("AGENT_PLATFORM", "MICROSOFT_FOUNDRY")
    token_minutes = int(os.environ.get("SNOWFLAKE_TOKEN_MINUTES", "5"))
    okta = Okta()

    runner_jwk = signer_from_env("RUNNER", os.environ).public_jwk()
    agent_jwk = signer_from_env("AGENT", os.environ).public_jwk()

    print(f"Okta org {okta.org_url}, agent '{agent_name}'{' (check only)' if args.check else ''}")
    runner = ensure_runner_app(okta, f"{agent_name} runner", runner_jwk, args.check)
    agent = ensure_agent(okta, agent_name, resource_url, platform, os.environ.get("AGENT_EXTERNAL_ID", agent_name), args.check)
    if not runner or not agent:
        sys.exit("Stopped: run without --check to create the missing objects.")
    runner_cid = runner["credentials"]["oauthClient"]["client_id"]
    agent_id = agent["id"]

    ensure_agent_key(okta, agent_id, agent_jwk, args.check)
    agent_as = ensure_auth_server(okta, f"{agent_name} machine access", resource_url, AGENT_SCOPE, args.check)
    if not agent_as:
        sys.exit("Stopped: agent authorization server is missing.")
    ensure_policy(okta, agent_as["id"], "Runner service app only", [runner_cid], "client_credentials",
                  AGENT_SCOPE, token_minutes, args.check)
    ensure_a2a_auth_server(okta, agent_id, agent_as["id"], args.check)
    ensure_delegation_link(okta, runner_cid, agent_id, agent_as["id"], args.check)

    ensure_scope(okta, sf_as_id, SNOWFLAKE_SCOPE, args.check)
    sf_policy = os.environ.get("OKTA_SNOWFLAKE_POLICY_NAME", "AI agents (machine access)")
    ensure_policy(okta, sf_as_id, sf_policy, [agent_id], JWT_BEARER, SNOWFLAKE_SCOPE, token_minutes, args.check)
    ensure_connection(okta, agent_id, sf_as_id, os.environ.get("OKTA_SNOWFLAKE_RESOURCE_INDICATOR"), args.check)
    warn_on_bypass(okta, sf_as_id, runner_cid, sf_policy)

    agent = okta.agent(agent_id)
    if agent["status"] != "ACTIVE" and not args.check:
        okta.post(f"{WP}/ai-agents/{agent_id}/lifecycle/activate")
        okta.wait(lambda: okta.agent(agent_id)["status"] == "ACTIVE", "agent activation")
        log("agent: activated")

    sf_issuer = okta.get(f"/api/v1/authorizationServers/{sf_as_id}")["issuer"]
    print("\nRunner settings for this agent (no secrets). Put them on the Container Apps Job:\n")
    for k, v in {
        "OKTA_ORG_URL": okta.org_url,
        "OKTA_AGENT_ID": agent_id,
        "OKTA_AGENT_RESOURCE_URL": resource_url,
        "OKTA_AGENT_AS_ISSUER": agent_as["issuer"],
        "OKTA_RUNNER_CLIENT_ID": runner_cid,
        "OKTA_SNOWFLAKE_AS_ISSUER": sf_issuer,
    }.items():
        print(f"{k}={v}")
    print(f"\nSnowflake: create a TYPE = SERVICE user with LOGIN_NAME = '{runner_cid}'. See snowflake/setup.sql.")


if __name__ == "__main__":
    main()
