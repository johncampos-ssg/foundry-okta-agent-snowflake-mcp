# Autonomous Azure AI Foundry agents to a Snowflake MCP server, governed by Okta for AI Agents

This sample connects an autonomous AI agent in Azure AI Foundry to a
Snowflake-managed MCP server. No person signs in at run time. Okta for AI Agents
registers the agent as a workload principal, and each Snowflake token names
that agent.

The sample uses only public, documented Okta APIs. It contains no keys and no
secrets.

![One agent run, step by step](docs/architecture.png)

## How a run works

1. A Container Apps Job starts. Its managed identity can use two RSA keys in
   Azure Key Vault, one for the runner service app and one for the agent. Key Vault signs with the keys, and the private halves
   never leave the vault.
2. The runner service app gets a token from the agent's authorization
   server in Okta. This is Okta "machine access" to the agent. The token only
   lets the runner call the agent.
3. The AI agent exchanges that token at the Okta org authorization server
   for an ID-JAG (identity assertion). The agent signs this request with its own
   key. Okta checks that the agent is active and that a delegation link lets the
   runner delegate to the agent.
4. The agent redeems the ID-JAG at the Snowflake authorization server (an
   Okta custom authorization server). It gets a 5-minute access token:
   `sub` = the runner service app, `cid` and `act` = the AI agent,
   `scp` = `session:role-any`.
5. The runner gives the token to Foundry in the MCP tool `authorization`
   field. Foundry calls the Snowflake MCP server. Snowflake maps `sub` to a
   SERVICE user and uses that user's default role.

The runner holds no client secret and no refresh token. Every run gets new
tokens.

### Words used in this sample

| Word | What it means here |
|---|---|
| AI agent (workload principal) | The agent's identity in Okta. It has an owner, a platform, a status and its own key. |
| Runner service app | An API Services app that starts each run. It cannot get a Snowflake token alone. |
| Machine access | An Okta setting on the agent: one app may call the agent. Here only the runner service app may. |
| Delegation link | The Okta object that lets the runner service app hand off to the agent. |
| ID-JAG | An identity assertion from Okta. The agent trades it for the Snowflake token. |
| Resource connection | The authorization servers and scopes that the agent may get tokens for. |

## What Okta for AI Agents does here

| Control | Where |
|---|---|
| The agent is a registered workload principal, with owner, platform and status | Okta, AI agents |
| The agent proves its identity with its own key on every token request | Okta, agent credentials |
| Only the runner service app can call the agent (machine access) | Okta, agent authorization server policy |
| Only the agent can get Snowflake tokens | Okta, Snowflake authorization server policy |
| The agent may reach only the Snowflake authorization server it is connected to | Okta, agent resource connection |
| Kill switch: deactivate the agent and no new token is issued | Okta, agent lifecycle |
| Every Snowflake token names the agent (`cid`, `act`) | Okta tokens and System Log |

## Repository layout

```
okta/setup_agent.py      Onboard one agent in Okta (safe to run again). --check reports only.
okta/offboard_agent.py   --deactivate (kill switch), --activate, --retire
runner/okta_token.py     The three token requests. Run it alone to print the token claims.
runner/signer.py         Key Vault signing (and a local PEM signer for development)
runner/mcp_check.py      Get a token and call the MCP server directly, without Foundry
runner/foundry_run.py    The job entry point: get a token, run one Foundry task
runner/Dockerfile        Runner image. No keys or secrets in it.
azure/deploy.sh          Key Vault keys, image build, Container Apps Job, role assignments
snowflake/setup.sql      External OAuth integration, role, SERVICE user
standin-mcp/             Optional test MCP server that checks tokens like Snowflake does
tests/                   Offline tests (install requirements-dev.txt, then python -m pytest tests -q)
tests/live_checks.py     Prove the controls in your own org (PASS or FAIL for each check)
settings.example         Every setting, with comments. Copy to settings.local.
```

## Before you start

- An Okta org with Okta for AI Agents, and a super admin for setup.
- An Okta custom authorization server for Snowflake. Snowflake External OAuth
  trusts this server. Note its ID (`aus...`) and its audience.
- A Snowflake account with a Snowflake-managed MCP server.
- An Azure subscription with Azure AI Foundry (a project and a model
  deployment), a Key Vault that uses the Azure RBAC permission model, a
  container registry, and a Container Apps environment.
- Python 3.11 or later, and the Azure CLI.
- A bash or zsh shell. On Windows, use WSL or Azure Cloud Shell.

Okta admin access: `setup_agent.py` and `offboard_agent.py` use an Okta API
token from a super admin. Set it in your shell only, for setup. The runner
never gets it, and it is not in any file.

## Try it on your laptop first (optional)

You can test the Okta side before you set up Azure or Snowflake. Use local PEM
keys and the stand-in MCP server. You still need the Okta org and the Snowflake
authorization server in Okta.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt -r standin-mcp/requirements.txt
mkdir -p local-keys                       # local-keys/ is in .gitignore
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out local-keys/runner.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out local-keys/agent.pem
cp settings.example settings.local
# In settings.local: remove the *_KEY_NAME lines, set RUNNER_PEM_PATH and AGENT_PEM_PATH,
# and set SNOWFLAKE_MCP_URL=http://localhost:8000/mcp
set -a; . ./settings.local; set +a
export OKTA_API_TOKEN=...                 # setup only
.venv/bin/python okta/setup_agent.py      # add the printed values to settings.local, then load it again
```

Start the stand-in in a second shell. Use the issuer and audience of the
Snowflake authorization server, and the runner client ID that setup printed:

```bash
OKTA_ISSUER=<OKTA_SNOWFLAKE_AS_ISSUER> EXPECTED_AUDIENCE=<audience> \
SNOWFLAKE_USERS='{"<OKTA_RUNNER_CLIENT_ID>": {"user": "SVC_DATA_AGENT", "roles": ["ANALYST"], "default_role": "ANALYST"}}' \
.venv/bin/python standin-mcp/server.py
```

If port 8000 is in use, add `PORT=8010` before the command. Then use that port
in `SNOWFLAKE_MCP_URL`.

Then run step 5 below and `tests/live_checks.py`. When you move to Key Vault,
run `setup_agent.py` again with the Key Vault key names. It adds the new public
keys. Then deactivate the old PEM keys in Okta: on the AI agent (Client
registration) and on the runner service app.

## Setup

![What you set up, and where](docs/setup.png)

### 1. Settings

```bash
cp settings.example settings.local      # settings.local is in .gitignore
# edit settings.local
set -a; . ./settings.local; set +a
python3 -m venv .venv && .venv/bin/pip install -r runner/requirements.txt
```

### 2. Keys in Azure Key Vault

```bash
cp azure/deploy.env.example azure/deploy.env   # edit it
set -a; . azure/deploy.env; set +a
./azure/deploy.sh          # first run: creates the two non-exportable RSA keys, then stops
```

Your own Azure account needs **Key Vault Crypto Officer** on the vault for this
step, and **Key Vault Crypto User** to read the public keys in step 3.

### 3. Okta

```bash
export OKTA_API_TOKEN=...                  # setup only, keep it out of files
.venv/bin/python okta/setup_agent.py       # creates everything, prints the runner settings
```

The script creates the runner service app, the AI agent and its public key, the
agent authorization server (machine access), the delegation link, the resource
connection, and a policy on the Snowflake authorization server. Add the
printed values to `settings.local`.

The script does the same steps that you can do in the Admin Console:

- **Applications > Create App Integration > API Services.** Client
  authentication: public key / private key. This is the runner service app.
- **Directory > AI Agents > Register AI agent.** On the agent, open
  **Client registration** and add the public key. Open **Machine access**,
  configure the agent authorization server and the resource URL, then
  **Add caller** and pick the runner service app.
- **Resource connections > Add connection > Authorization server.** Pick the
  Snowflake authorization server and the `session:role-any` scope.
- **Security > API > Authorization Servers > (Snowflake server) > Access
  Policies.** One policy for the AI agent only. One rule: grant type JWT
  Bearer only, scope `session:role-any`, access token lifetime 5 minutes.

Important: make sure that no other rule on the Snowflake authorization server
allows the Client Credentials grant for the runner service app. If one does, the runner can
get Snowflake tokens without the agent. `setup_agent.py` warns you if it
finds such a rule.

### 4. Snowflake

Run [`snowflake/setup.sql`](snowflake/setup.sql) with your values. The main points:

- `EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'sub'` and
  `EXTERNAL_OAUTH_SNOWFLAKE_USER_MAPPING_ATTRIBUTE = 'LOGIN_NAME'`.
- The SERVICE user's `LOGIN_NAME` is the runner service app client ID.
- `session:role-any` needs `EXTERNAL_OAUTH_ANY_ROLE_MODE = 'ENABLE'` (or
  `ENABLE_FOR_PRIVILEGE`). The session then uses the user's `DEFAULT_ROLE`.
- The user needs `DEFAULT_WAREHOUSE`. Each MCP tool needs its own grant.
- Set `OAUTH_AUTHORIZATION_SERVER` on the schema of the MCP server.

### 5. Test without Foundry

```bash
cd runner
../.venv/bin/python okta_token.py          # prints the claims of a Snowflake token
../.venv/bin/python mcp_check.py           # lists the MCP tools
```

Check that `sub` is the runner service app client ID and `act.sub` is the agent ID.
The output of `okta_token.py` looks like this:

```json
{
  "iss": "https://your-org.okta.com/oauth2/aus...",
  "aud": "<audience of the Snowflake authorization server>",
  "sub": "0oa...runner-client-id",
  "cid": "wlp...agent-id",
  "act": { "sub": "wlp...agent-id", "sub_profile": "ai_agent" },
  "scp": ["session:role-any"],
  "exp": 1767225900,
  "iat": 1767225600
}
```

Then prove the controls:

```bash
.venv/bin/python tests/live_checks.py                 # read only: claims, lifetime, MCP call, two bypass attempts
.venv/bin/python tests/live_checks.py --kill-switch   # also deactivates the agent for a few seconds
```

Every line must say PASS. Do not use `--kill-switch` on an agent that does real
work.

### 6. Run in Azure

```bash
SKIP_KEYS=1 ./azure/deploy.sh              # image, job, managed identity, roles
az containerapp job start -n "$JOB_NAME" -g "$RESOURCE_GROUP"
```

The job's managed identity gets:

| Role | Scope |
|---|---|
| Key Vault Crypto User | each of the two keys, not the whole vault |
| Foundry User | the Foundry project (set `FOUNDRY_PROJECT_ID`), or the account |
| AcrPull | the container registry |

To run on a schedule, set `CRON` in `deploy.env` (five fields, UTC).

## Onboard another agent

Use a new `AGENT_NAME`, new key names, and a new job name. Run steps 2, 3, 4
and 6 again. Each agent gets its own runner service app, keys, Snowflake
SERVICE user and role.

## Offboard an agent

```bash
.venv/bin/python okta/offboard_agent.py --deactivate   # kill switch
.venv/bin/python okta/offboard_agent.py --activate     # undo
.venv/bin/python okta/offboard_agent.py --retire       # remove the agent's access
```

- **Deactivate** stops new tokens within seconds. Okta refuses the next token request
  with `invalid_client`. A Snowflake token that was already issued stays valid
  until it expires, which is 5 minutes at most.
- For an immediate stop in Snowflake as well:
  `ALTER USER <service user> SET DISABLED = TRUE;`
- **Retire** also removes the resource connection and the delegation link and
  deactivates the runner service app. Then delete the two Key Vault keys and
  the Snowflake user.

## Troubleshooting

Each token step names itself in the error, for example
`agent ID-JAG (token exchange) failed: HTTP 400 ...`. Run
`okta/setup_agent.py --check` first. It reports what is missing and changes nothing.

| What you see | Cause | What to do |
|---|---|---|
| `Missing setting: ...` | The settings are not loaded in this shell. | `set -a; . ./settings.local; set +a` |
| `agent ID-JAG (token exchange) failed: HTTP 400 invalid_client: Invalid value for 'client_id' parameter.` | The agent is not ACTIVE, or its current public key is not registered and active. This is also what the kill switch looks like. | `setup_agent.py --check`. To turn the agent on: `offboard_agent.py --activate`. |
| `agent ID-JAG ... invalid_target` | The agent has no ACTIVE resource connection to the Snowflake authorization server. Or a `resource` parameter was added to step 2. | Run `setup_agent.py`. Send only `audience` in step 2. |
| `agent ID-JAG ... invalid_scope: The following scopes are not allowed for this request` | The resource connection does not list `session:role-any`. | Add the scope to the connection: AI agent > Resource connections. |
| `runner token (client_credentials) failed: HTTP 401 access_denied` | The policy on the agent authorization server does not include the runner service app. | `setup_agent.py --check`, then run it without `--check`. |
| `Snowflake token (jwt-bearer) failed: HTTP 401 access_denied` | The policy on the Snowflake authorization server does not include the agent, or its rule does not allow JWT Bearer with `session:role-any`. | `setup_agent.py --check`. Read the WARNING lines. |
| `WARNING: policy ... lets the runner app get Snowflake tokens with client_credentials` | Another policy lets the runner service app skip the agent. | Remove the runner service app (or ALL_CLIENTS) from that policy. Check 4 in `live_checks.py` fails until you do. |
| Key Vault says `Forbidden` | The identity has no Key Vault Crypto User role on that key. Setup uses your account. The job uses its managed identity. | Add the role on each key. A new role assignment can take a few minutes. |
| The MCP server returns 401 | Snowflake: wrong audience, a LOGIN_NAME that is not the runner client ID, or no `OAUTH_AUTHORIZATION_SERVER` on the schema. Stand-in: its log line gives the reason. | In Snowflake: `SELECT SYSTEM$VERIFY_EXTERNAL_OAUTH_TOKEN('<access token>');` |
| Snowflake session errors about a warehouse | The SERVICE user has no `DEFAULT_WAREHOUSE`. | Set `DEFAULT_WAREHOUSE` on the user. |
| `foundry_run.py` prints `mcp_call ... ERROR` | Foundry cannot use the MCP server. | Run `mcp_check.py` with the same settings. If it works, make sure the MCP URL can be reached from Azure. Give the stand-in at least one replica. |
| Foundry says that it has no access to a tool | The tool is not in `MCP_ALLOWED_TOOLS`. | This is correct behavior. Add the tool to the list if the agent needs it. |

## Limits

- **A token already issued stays valid until it expires.** Snowflake checks
  the token signature. It does not ask Okta if the agent is still active. Keep
  the Snowflake token lifetime short (5 minutes in this sample).
- **The Snowflake token subject is the runner service app.** The agent is in
  `cid` and `act`. Snowflake maps `sub`, so each agent needs
  its own runner service app.
- **Named Foundry agents reject tools at request time.** A per-run token needs
  the MCP tool on the request, so the sample uses the Responses API without a
  saved agent.
- **Foundry tool filtering limits only what the model calls.**
  `MCP_ALLOWED_TOOLS` keeps the model on task. Snowflake grants control access.
- **One job identity can sign as both the runner and the agent.** It has
  Key Vault Crypto User on both keys. Okta still checks the agent status, the
  delegation link and both policies on every run. If you want the two keys
  held by different identities, run the runner step and the agent step in
  separate jobs.
- **Okta does not let you deactivate an agent's last active key.** To rotate the
  agent key: add the new key in Key Vault and run `setup_agent.py`. It uploads
  and activates the new public key. Then deactivate the old key.
- **Foundry MCP calls time out after 100 seconds** (non-streaming).
- **The stand-in MCP server is for tests only.** It mimics the Snowflake token
  checks. Do not put real data behind it.

## How this sample was tested

Tested end to end in an Okta preview org and an Azure subscription, with the
stand-in MCP server in place of Snowflake. The setup is the one in
[docs/setup.png](docs/setup.png).

`tests/live_checks.py` runs the token, bypass and kill switch checks in your
own org. What we checked:

- `setup_agent.py` ran twice. The second run changed nothing.
- `mcp_check.py` with Key Vault signing: token `sub` = runner service app client ID,
  `act.sub` = agent ID, lifetime 300 seconds, MCP tools listed and called.
- The runner service app could not get a Snowflake token directly
  (`401 access_denied`).
- The MCP server refused the runner's own token (`401`).
- Agent deactivated: the next token request failed with `invalid_client`
  within seconds. The token issued before that still worked until it expired.
- Agent reactivated: tokens worked again.
- The Container Apps Job ran `foundry_run.py`. Foundry called the MCP tools
  with the agent's token.
- Agent deactivated before a job run: the job failed at the agent step with
  `invalid_client`.
- Foundry `allowed_tools`: a prompt that asked for a tool not on the list did
  not call it.
- Retire, then onboard again, then retire: each step worked.
- Offline tests: `.venv/bin/pip install -r requirements-dev.txt`, then
  `.venv/bin/python -m pytest tests -q`.

## License

MIT. See [LICENSE](LICENSE).
