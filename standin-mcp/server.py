"""Stand-in for a Snowflake-managed MCP server. For testing only.

Use it to prove the Okta side before Snowflake is ready. It checks a bearer
token the way Snowflake External OAuth does with an Okta custom authorization
server:
  * signature against the authorization server keys, plus iss, aud and exp
  * a session:role:<ROLE> or session:role-any scope must be present
  * one claim (default: sub) maps to a "Snowflake user" from SNOWFLAKE_USERS

The whoami tool returns the claims it received (sub, cid, act, scp), so you can
see which agent made the call. Do not put real data behind this server.
"""

import contextvars
import json
import logging
import os

import jwt
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse

ISSUER = os.environ["OKTA_ISSUER"].rstrip("/")
AUDIENCE = os.environ["EXPECTED_AUDIENCE"]
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:8000").rstrip("/")
MAPPING_CLAIM = os.environ.get("USER_MAPPING_CLAIM", "sub")
# {"<runner client id>": {"user": "SVC_DATA_AGENT", "roles": ["ANALYST"], "default_role": "ANALYST"}}
USERS = json.loads(os.environ.get("SNOWFLAKE_USERS", "{}"))
SCOPES = ["session:role-any", "session:role:ANALYST", "session:role:READER"]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("sf-standin")
jwks = jwt.PyJWKClient(f"{ISSUER}/v1/keys", cache_keys=True)
claims_ctx: contextvars.ContextVar[dict] = contextvars.ContextVar("claims", default={})


def resolve_session(claims: dict) -> dict:
    """Mimic Snowflake: map the token to a user and pick the primary role."""
    scp = claims.get("scp") or []
    if isinstance(scp, str):
        scp = scp.split()
    role_scopes = [s for s in scp if s.startswith("session:role")]
    if not role_scopes:
        raise PermissionError("no session:role scope in token")
    key = claims.get(MAPPING_CLAIM)
    user = USERS.get(key)
    if user is None:
        raise PermissionError(f"no Snowflake user mapped to {MAPPING_CLAIM}={key}")
    named = [s.split(":", 2)[2] for s in role_scopes if s.startswith("session:role:")]
    role = named[0] if named else user["default_role"]
    if "*" not in user["roles"] and role not in user["roles"]:
        raise PermissionError(f"role {role} not granted to {user['user']}")
    return {"snowflake_user": user["user"], "primary_role": role}


mcp = FastMCP(
    "snowflake-standin",
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@mcp.tool()
def whoami() -> dict:
    """Return the identity the MCP server saw on this call (token claims + mapped Snowflake session)."""
    c = claims_ctx.get()
    keep = ["iss", "aud", "sub", "cid", "uid", "act", "sub_profile", "scp", "exp", "iat", "jti"]
    return {"claims": {k: c[k] for k in keep if k in c}, "session": resolve_session(c) if c else None}


@mcp.tool()
def list_tables() -> list[str]:
    """List tables visible to the session's primary role."""
    s = resolve_session(claims_ctx.get())
    base = ["SALES.ORDERS", "SALES.CUSTOMERS"]
    return base + (["FINANCE.LEDGER"] if s["primary_role"] == "ANALYST" else [])


@mcp.tool()
def run_query(sql: str) -> dict:
    """Run a fake read-only SQL query as the mapped Snowflake user. Returns sample rows."""
    s = resolve_session(claims_ctx.get())
    return {"ran_as": s, "sql": sql, "rows": [{"REGION": "EMEA", "TOTAL": 1204500}, {"REGION": "AMER", "TOTAL": 2310200}]}


def prm() -> dict:
    return {
        "resource": AUDIENCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": SCOPES,
        "bearer_methods_supported": ["header"],
    }


def unauthorized(desc: str) -> JSONResponse:
    hdr = f'Bearer error="invalid_token", error_description="{desc}", resource_metadata="{PUBLIC_URL}/.well-known/oauth-protected-resource"'
    return JSONResponse({"error": "invalid_token", "error_description": desc}, status_code=401, headers={"WWW-Authenticate": hdr})


inner = mcp.streamable_http_app()


async def app(scope, receive, send):
    if scope["type"] != "http":
        return await inner(scope, receive, send)
    path = scope["path"]
    if path.startswith("/.well-known/oauth-protected-resource"):
        return await JSONResponse(prm())(scope, receive, send)
    if path == "/healthz":
        return await JSONResponse({"ok": True})(scope, receive, send)
    if not path.startswith("/mcp"):
        return await JSONResponse({"error": "not found"}, status_code=404)(scope, receive, send)

    headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
    auth = headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        log.info("401 no bearer from %s", headers.get("user-agent"))
        return await unauthorized("missing bearer token")(scope, receive, send)
    token = auth.split(" ", 1)[1]
    try:
        key = jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER)
        resolve_session(claims)
    except Exception as e:  # noqa: BLE001 - report any validation failure as 401
        try:
            peek = jwt.decode(token, options={"verify_signature": False})
            log.info("401 %s | iss=%s aud=%s sub=%s scp=%s", e, peek.get("iss"), peek.get("aud"), peek.get("sub"), peek.get("scp"))
        except Exception:  # noqa: BLE001
            log.info("401 %s | opaque/unparseable token", e)
        return await unauthorized(str(e))(scope, receive, send)
    log.info("OK sub=%s cid=%s act=%s scp=%s ua=%s", claims.get("sub"), claims.get("cid"), json.dumps(claims.get("act")), claims.get("scp"), headers.get("user-agent"))
    tok = claims_ctx.set(claims)
    try:
        await inner(scope, receive, send)
    finally:
        claims_ctx.reset(tok)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), proxy_headers=True, forwarded_allow_ips="*")
