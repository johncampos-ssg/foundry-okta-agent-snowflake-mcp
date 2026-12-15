"""Offline tests for okta/setup_agent.py with a fake Okta API."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "okta"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "runner"))

import setup_agent  # noqa: E402

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


class FakeOkta:
    def __init__(self):
        self.policies, self.rules, self.writes = {}, {}, []
        self._n = 0

    def _id(self):
        self._n += 1
        return f"id{self._n}"

    def get(self, path, **kw):
        if path.endswith("/policies"):
            return list(self.policies.values())
        if path.endswith("/rules"):
            return self.rules.get(path.split("/policies/")[1].split("/")[0], [])
        raise AssertionError(path)

    def post(self, path, json=None, **kw):
        self.writes.append(("POST", path))
        if path.endswith("/policies"):
            pid = self._id()
            self.policies[pid] = dict(json, id=pid)
            return self.policies[pid]
        if path.endswith("/rules"):
            pid = path.split("/policies/")[1].split("/")[0]
            self.rules.setdefault(pid, []).append(dict(json, id=self._id(), status="ACTIVE"))
            return {}
        raise AssertionError(path)

    def put(self, path, json=None, **kw):
        self.writes.append(("PUT", path))
        self.policies[json["id"]] = json
        return json


def test_policy_is_created_once_and_rerun_changes_nothing():
    okta = FakeOkta()
    setup_agent.ensure_policy(okta, "aus1", "AI agents", ["wlpA"], JWT_BEARER, "session:role-any", 5, False)
    first = list(okta.writes)
    assert [w[0] for w in first] == ["POST", "POST"]
    rule = okta.rules["id1"][0]
    assert rule["conditions"]["grantTypes"]["include"] == [JWT_BEARER]
    assert rule["actions"]["token"]["accessTokenLifetimeMinutes"] == 5
    setup_agent.ensure_policy(okta, "aus1", "AI agents", ["wlpA"], JWT_BEARER, "session:role-any", 5, False)
    assert okta.writes == first


def test_check_mode_never_writes(capsys):
    okta = FakeOkta()
    setup_agent.ensure_policy(okta, "aus1", "AI agents", ["wlpA"], JWT_BEARER, "session:role-any", 5, True)
    assert okta.writes == [] and "MISSING" in capsys.readouterr().out


def test_rule_drift_is_reported(capsys):
    okta = FakeOkta()
    setup_agent.ensure_policy(okta, "aus1", "AI agents", ["wlpA"], JWT_BEARER, "session:role-any", 5, False)
    okta.rules["id1"][0]["conditions"]["grantTypes"]["include"].append("client_credentials")
    setup_agent.ensure_policy(okta, "aus1", "AI agents", ["wlpA"], JWT_BEARER, "session:role-any", 5, True)
    assert "WARNING" in capsys.readouterr().out


def test_bypass_rule_is_reported(capsys):
    okta = FakeOkta()
    okta.policies["p0"] = {"id": "p0", "name": "Old", "status": "ACTIVE", "conditions": {"clients": {"include": ["ALL_CLIENTS"]}}}
    okta.rules["p0"] = [{"name": "open", "status": "ACTIVE", "conditions": {"grantTypes": {"include": ["client_credentials"]}}}]
    setup_agent.warn_on_bypass(okta, "aus1", "0oaRUNNER", "AI agents")
    assert "skips the agent" in capsys.readouterr().out
