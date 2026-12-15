"""Stop or remove one AI agent.

  --deactivate   Kill switch. Okta stops issuing tokens for the agent at once.
                 Tokens it already has stay valid until they expire (5 minutes
                 by default). Reverse it with --activate.
  --activate     Turn the agent back on.
  --retire       Full offboarding: deactivate the agent, deactivate the runner
                 service app, and remove the agent's resource connection and
                 delegation link. Delete the Key Vault keys and the Snowflake
                 user yourself (the script prints the commands).

Usage:  python offboard_agent.py --deactivate
"""

from __future__ import annotations

import argparse
import os
import sys

from okta_admin import WP, Okta
from setup_agent import load_dotenv, need
from pathlib import Path


def set_status(okta: Okta, agent_id: str, active: bool) -> None:
    action, want = ("activate", "ACTIVE") if active else ("deactivate", "INACTIVE")
    okta.post(f"{WP}/ai-agents/{agent_id}/lifecycle/{action}")
    okta.wait(lambda: okta.agent(agent_id)["status"] == want, f"agent {action}")
    print(f"agent {agent_id}: {want}")


def retire(okta: Okta, agent: dict, runner_label: str) -> None:
    agent_id = agent["id"]
    if agent["status"] == "ACTIVE":
        set_status(okta, agent_id, False)
    for conn in okta.get(f"{WP}/ai-agents/{agent_id}/connections").get("data", []):
        if conn["status"] == "ACTIVE":
            okta.post(f"{WP}/ai-agents/{agent_id}/connections/{conn['id']}/lifecycle/deactivate")
        okta.delete(f"{WP}/ai-agents/{agent_id}/connections/{conn['id']}")
        print(f"resource connection {conn['id']}: removed")
    # The list call needs a filter. Both ORN partitions are accepted in the filter.
    to_orn = f"orn:okta:directory:{okta.org_id}:workload-principals:ai-agents:{agent_id}"
    for link in okta.list_all(f"{WP}/delegation-links", filter=f'to.resourceOrn eq "{to_orn}"'):
        okta.delete(f"{WP}/delegation-links/{link['id']}")
        print(f"delegation link {link['id']}: removed")
    for app in okta.get("/api/v1/apps", params={"q": runner_label}):
        if app["label"] == runner_label and app["status"] == "ACTIVE":
            okta.post(f"/api/v1/apps/{app['id']}/lifecycle/deactivate")
            print(f"runner app {app['id']}: deactivated")
    print("\nFinish by hand:")
    print("  az keyvault key delete --vault-name <vault> --name <runner key>")
    print("  az keyvault key delete --vault-name <vault> --name <agent key>")
    print("  Snowflake: ALTER USER <service user> SET DISABLED = TRUE;  (or DROP USER)")
    print("  Okta: delete the agent's 'machine access' authorization server and its policy")
    print("        on the Snowflake authorization server when you no longer need them.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--deactivate", action="store_true")
    group.add_argument("--activate", action="store_true")
    group.add_argument("--retire", action="store_true")
    parser.add_argument("--env-file", default="settings.local")
    args = parser.parse_args()
    load_dotenv(Path(args.env_file))

    okta = Okta()
    name = need("AGENT_NAME")
    agent = okta.find_agent(name)
    if not agent:
        sys.exit(f"No AI agent named '{name}'.")
    if args.deactivate:
        set_status(okta, agent["id"], False)
    elif args.activate:
        set_status(okta, agent["id"], True)
    else:
        retire(okta, agent, f"{name} runner")


if __name__ == "__main__":
    main()
