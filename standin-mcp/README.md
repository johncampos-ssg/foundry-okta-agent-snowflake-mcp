# Stand-in MCP server (tests only)

A small MCP server that checks tokens the way Snowflake External OAuth does.
Use it to prove the Okta setup before you connect a real Snowflake account.
It returns sample rows, not real data.

Settings:

| Variable | Value |
|---|---|
| `OKTA_ISSUER` | Issuer of the Snowflake authorization server in Okta |
| `EXPECTED_AUDIENCE` | Audience on that authorization server |
| `PUBLIC_URL` | The public base URL of this server |
| `USER_MAPPING_CLAIM` | Claim to map, default `sub` |
| `SNOWFLAKE_USERS` | JSON map, for example `{"<runner client id>": {"user": "SVC_DATA_AGENT", "roles": ["ANALYST"], "default_role": "ANALYST"}}` |

Run it locally with `python server.py`, or build the Dockerfile and run it on
Azure Container Apps. Set at least one replica: a cold start can make the first
call fail.

The `whoami` tool returns the token claims it received, so you can see `sub`,
`cid` and `act`.
