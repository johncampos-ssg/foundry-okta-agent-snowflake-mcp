"""Offline tests. No Okta, Azure or Snowflake calls.

Run:  python -m pytest tests -q
"""

import base64
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "runner"))

import foundry_run  # noqa: E402
import okta_token  # noqa: E402
from signer import PemSigner, client_assertion  # noqa: E402

ORG = "https://org.example.com"
SETTINGS = okta_token.Settings(
    okta_org_url=ORG,
    agent_id="wlpAGENT",
    agent_as_issuer=f"{ORG}/oauth2/ausAGENT",
    agent_resource_url="https://agents.example.com/a",
    agent_scope="agent.invoke",
    runner_client_id="0oaRUNNER",
    snowflake_as_issuer=f"{ORG}/oauth2/ausSNOW",
    snowflake_scope="session:role-any",
)


@pytest.fixture()
def pem(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "k.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return str(path)


def fake_jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'none'})}.{enc(claims)}.sig"


def test_assertion_verifies_with_published_jwk(pem):
    signer = PemSigner(pem)
    token = client_assertion(signer, "wlpAGENT", f"{ORG}/oauth2/v1/token")
    public = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(signer.public_jwk()))
    claims = jwt.decode(token, public, algorithms=["RS256"], audience=f"{ORG}/oauth2/v1/token")
    assert claims["iss"] == claims["sub"] == "wlpAGENT"
    assert claims["exp"] - claims["iat"] == 300
    assert jwt.get_unverified_header(token)["kid"] == signer.kid
    jwk = signer.public_jwk()
    assert jwk["use"] == "sig" and jwk["alg"] == "RS256" and "d" not in jwk


def test_three_steps_send_the_right_requests(pem, monkeypatch):
    runner, agent = PemSigner(pem), PemSigner(pem)
    calls = []
    replies = iter([
        {"access_token": "T1"},
        {"access_token": "IDJAG"},
        {"access_token": fake_jwt({"sub": "0oaRUNNER", "cid": "wlpAGENT"}), "expires_in": 300},
    ])

    def fake_post(url, data, timeout):
        calls.append((url, data))
        return httpx.Response(200, json=next(replies))

    monkeypatch.setattr(okta_token.httpx, "post", fake_post)
    out = okta_token.get_snowflake_token(SETTINGS, runner, agent)
    assert out["expires_in"] == 300

    (u1, f1), (u2, f2), (u3, f3) = calls
    assert u1 == f"{ORG}/oauth2/ausAGENT/v1/token"
    assert f1["grant_type"] == "client_credentials" and f1["resource"] == "https://agents.example.com/a"
    assert jwt.decode(f1["client_assertion"], options={"verify_signature": False})["iss"] == "0oaRUNNER"

    assert u2 == f"{ORG}/oauth2/v1/token"
    assert f2["requested_token_type"] == "urn:ietf:params:oauth:token-type:id-jag"
    assert f2["subject_token"] == "T1" and f2["audience"] == f"{ORG}/oauth2/ausSNOW"
    assert "resource" not in f2, "a resource parameter here makes Okta return invalid_target"
    assert jwt.decode(f2["client_assertion"], options={"verify_signature": False})["iss"] == "wlpAGENT"

    assert u3 == f"{ORG}/oauth2/ausSNOW/v1/token"
    assert f3["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer" and f3["assertion"] == "IDJAG"


def test_deactivated_agent_error_is_clear(pem, monkeypatch):
    replies = iter([
        httpx.Response(200, json={"access_token": "T1"}),
        httpx.Response(400, json={"errorCode": "invalid_client", "errorSummary": "Invalid value for 'client_id' parameter."}),
    ])
    monkeypatch.setattr(okta_token.httpx, "post", lambda url, data, timeout: next(replies))
    with pytest.raises(okta_token.TokenError) as err:
        okta_token.get_snowflake_token(SETTINGS, PemSigner(pem), PemSigner(pem))
    assert err.value.step.startswith("agent ID-JAG") and err.value.error == "invalid_client"


def test_safe_summary_never_includes_token():
    token = fake_jwt({"sub": "0oaRUNNER", "cid": "wlpAGENT", "act": {"sub": "wlpAGENT"}, "scp": ["session:role-any"]})
    summary = okta_token.safe_summary(token)
    assert summary["act"] == {"sub": "wlpAGENT"}
    assert token not in json.dumps(summary)


def test_settings_report_missing_values():
    with pytest.raises(SystemExit) as err:
        okta_token.Settings.from_env({"OKTA_ORG_URL": ORG})
    assert "OKTA_AGENT_ID" in str(err.value)


def test_mcp_tool_shape():
    env = {"SNOWFLAKE_MCP_URL": "https://mcp.example.com/mcp", "MCP_ALLOWED_TOOLS": "list_tables, run_query"}
    tool = foundry_run.build_mcp_tool(env, "TOKEN")
    assert tool == {"type": "mcp", "server_label": "snowflake", "server_url": "https://mcp.example.com/mcp",
                    "require_approval": "never", "authorization": "TOKEN",
                    "allowed_tools": ["list_tables", "run_query"]}
    assert "allowed_tools" not in foundry_run.build_mcp_tool({"SNOWFLAKE_MCP_URL": "x"}, "T")


@pytest.mark.parametrize("fail_at,step", [(0, "runner token"), (2, "Snowflake token")])
def test_failures_at_each_step_name_the_step(pem, monkeypatch, fail_at, step):
    good = [httpx.Response(200, json={"access_token": "T1"}), httpx.Response(200, json={"access_token": "IDJAG"})]
    replies = good[:fail_at] + [httpx.Response(401, json={"error": "access_denied", "error_description": "Policy"})]
    it = iter(replies)
    monkeypatch.setattr(okta_token.httpx, "post", lambda url, data, timeout: next(it))
    with pytest.raises(okta_token.TokenError) as err:
        okta_token.get_snowflake_token(SETTINGS, PemSigner(pem), PemSigner(pem))
    assert err.value.step.startswith(step) and err.value.error == "access_denied"


@pytest.mark.parametrize("resp", [httpx.Response(502, text="<html>bad gateway</html>"), httpx.Response(400, json=["x"])])
def test_non_json_or_odd_error_bodies_do_not_crash(pem, monkeypatch, resp):
    monkeypatch.setattr(okta_token.httpx, "post", lambda url, data, timeout: resp)
    with pytest.raises(okta_token.TokenError) as err:
        okta_token.get_snowflake_token(SETTINGS, PemSigner(pem), PemSigner(pem))
    assert err.value.error == "unknown_error"


class _Item:
    def __init__(self, type, name="", error=None):
        self.type, self.name, self.error = type, name, error


class _Resp:
    def __init__(self, items, status="completed"):
        self.output, self.status, self.error, self.output_text = items, status, None, "answer"


def test_foundry_exit_codes(capsys):
    assert foundry_run.report(_Resp([_Item("mcp_list_tools"), _Item("mcp_call", "whoami")])) == 0
    assert foundry_run.report(_Resp([_Item("mcp_list_tools", error="target MCP server unavailable")])) == 1
    assert foundry_run.report(_Resp([_Item("mcp_call", "x", error="boom")])) == 1
    assert foundry_run.report(_Resp([], status="failed")) == 1


def test_keyvault_signer_signs_sha256_digest(monkeypatch):
    import hashlib
    import types
    import signer

    seen = {}

    class FakeCrypto:
        def __init__(self, key, cred):
            pass

        def sign(self, alg, digest):
            seen["alg"], seen["digest"] = alg, digest
            return types.SimpleNamespace(signature=b"sig")

    class FakeKeyClient:
        def __init__(self, url, cred):
            pass

        def get_key(self, name):
            return types.SimpleNamespace(properties=types.SimpleNamespace(version="v1"),
                                         key=types.SimpleNamespace(n=b"\x01\x00\x01", e=b"\x01\x00\x01"))

    import azure.keyvault.keys as kv
    import azure.keyvault.keys.crypto as kvc
    monkeypatch.setattr(kv, "KeyClient", FakeKeyClient)
    monkeypatch.setattr(kvc, "CryptographyClient", FakeCrypto)
    s = signer.KeyVaultSigner("https://vault.example", "k", credential=object())
    assert s.sign_rs256(b"header.payload") == b"sig"
    assert seen["digest"] == hashlib.sha256(b"header.payload").digest()
    assert str(seen["alg"]).lower().endswith("rs256")
    assert s.public_jwk()["kid"] == "v1" and "d" not in s.public_jwk()
