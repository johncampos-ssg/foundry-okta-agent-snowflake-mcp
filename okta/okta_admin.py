"""Small Okta admin API client used by the setup and offboard scripts.

Authentication: an Okta API token in OKTA_API_TOKEN (SSWS). For production,
use an OAuth 2.0 service app with the needed okta.* scopes instead.
"""

from __future__ import annotations

import json
import os
import sys
import time

import httpx

WP = "/workload-principals/api/v1"
RS = "/resource-servers/api/v1"


class Okta:
    def __init__(self, org_url: str | None = None, api_token: str | None = None):
        self.org_url = (org_url or os.environ.get("OKTA_ORG_URL", "")).rstrip("/")
        token = api_token or os.environ.get("OKTA_API_TOKEN")
        if not self.org_url or not token:
            sys.exit("Set OKTA_ORG_URL and OKTA_API_TOKEN.")
        self.http = httpx.Client(
            base_url=self.org_url,
            headers={"Authorization": f"SSWS {token}", "Accept": "application/json"},
            timeout=30,
        )
        self._org_id: str | None = None

    # ---- generic -------------------------------------------------------
    def request(self, method: str, path: str, ok=(200, 201, 202, 204), **kw):
        if method == "PATCH" and "json" in kw:
            kw["content"] = json.dumps(kw.pop("json"))
            kw["headers"] = {"Content-Type": "application/merge-patch+json"}
        r = self.http.request(method, path, **kw)
        if r.status_code not in ok:
            raise RuntimeError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else {}

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def put(self, path, **kw):
        return self.request("PUT", path, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    def list_all(self, path: str, **params) -> list:
        """Follow `next` links. Works for both plain arrays and {data: [...]} pages."""
        out, url = [], path
        while url:
            r = self.http.get(url, params=params if url == path else None)
            if r.status_code != 200:
                raise RuntimeError(f"GET {url} -> HTTP {r.status_code}: {r.text[:300]}")
            body = r.json()
            out.extend(body["data"] if isinstance(body, dict) else body)
            nxt = None
            if isinstance(body, dict):
                nxt = ((body.get("_links") or {}).get("next") or {}).get("href")
            elif "next" in r.links:
                nxt = r.links["next"]["url"]
            url = nxt
        return out

    @property
    def org_id(self) -> str:
        if not self._org_id:
            self._org_id = httpx.get(f"{self.org_url}/.well-known/okta-organization", timeout=30).json()["id"]
        return self._org_id

    def as_orn(self, auth_server_id: str) -> str:
        # Connection and A2A attach requests accept the "okta" partition on every org
        # type. Delegation links do not: they need the org's real partition.
        return f"orn:okta:idp:{self.org_id}:authorization_servers:{auth_server_id}"

    def wait(self, check, what: str, tries: int = 30, delay: float = 3):
        for _ in range(tries):
            value = check()
            if value:
                return value
            time.sleep(delay)
        raise RuntimeError(f"Timed out waiting for {what}")

    # ---- AI agents -----------------------------------------------------
    def find_agent(self, name: str) -> dict | None:
        for agent in self.list_all(f"{WP}/ai-agents", limit=200):
            if agent["profile"]["name"] == name:
                return agent
        return None

    def agent(self, agent_id: str) -> dict:
        return self.get(f"{WP}/ai-agents/{agent_id}")
