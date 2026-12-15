-- Snowflake side: trust tokens from the Okta custom authorization server and
-- map each AI agent's runner service app to a SERVICE user.
--
-- Replace every <...> value. Run as a role that can create integrations and
-- users (for example SECURITYADMIN, then ACCOUNTADMIN for the integration).
--
-- Token that arrives (example):
--   iss = https://<okta-org>/oauth2/<snowflake-auth-server-id>
--   aud = the audience on that authorization server (see note 1)
--   sub = <runner service app client ID>   <- Snowflake maps this to the user
--   cid = <AI agent ID>                    act = { sub: <AI agent ID> }
--   scp = ["session:role-any"]             <- the session uses the user's DEFAULT_ROLE

-- 1. External OAuth integration (one per Okta authorization server)
CREATE SECURITY INTEGRATION IF NOT EXISTS okta_ai_agents
  TYPE = EXTERNAL_OAUTH
  ENABLED = TRUE
  EXTERNAL_OAUTH_TYPE = OKTA
  EXTERNAL_OAUTH_ISSUER = 'https://<okta-org>/oauth2/<snowflake-auth-server-id>'
  EXTERNAL_OAUTH_JWS_KEYS_URL = 'https://<okta-org>/oauth2/<snowflake-auth-server-id>/v1/keys'
  EXTERNAL_OAUTH_AUDIENCE_LIST = ('<audience on the Okta authorization server>')
  EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'sub'
  EXTERNAL_OAUTH_SNOWFLAKE_USER_MAPPING_ATTRIBUTE = 'LOGIN_NAME'
  -- session:role-any needs this. ENABLE_FOR_PRIVILEGE is stricter: then grant
  -- USE_ANY_ROLE ON INTEGRATION okta_ai_agents to each agent role.
  EXTERNAL_OAUTH_ANY_ROLE_MODE = 'ENABLE';

-- 2. Make the Snowflake-managed MCP server accept tokens from this integration.
--    Set it on the schema that holds the MCP server (or on the database or account).
ALTER SCHEMA <db>.<schema> SET OAUTH_AUTHORIZATION_SERVER = okta_ai_agents;

-- 3. One role per agent. Grant only what this agent needs.
CREATE ROLE IF NOT EXISTS ai_agent_data_reader;
GRANT USAGE ON WAREHOUSE <warehouse> TO ROLE ai_agent_data_reader;
GRANT USAGE ON DATABASE <db> TO ROLE ai_agent_data_reader;
GRANT USAGE ON SCHEMA <db>.<schema> TO ROLE ai_agent_data_reader;
GRANT USAGE ON MCP SERVER <db>.<schema>.<mcp-server> TO ROLE ai_agent_data_reader;
-- USAGE on the MCP server does not give access to its tools. Grant each tool
-- its own privilege, for example:
--   GRANT USAGE ON CORTEX SEARCH SERVICE <db>.<schema>.<service> TO ROLE ai_agent_data_reader;
--   GRANT SELECT ON SEMANTIC VIEW <db>.<schema>.<view> TO ROLE ai_agent_data_reader;
--   GRANT DATABASE ROLE SNOWFLAKE.CORTEX_AGENT_USER TO ROLE ai_agent_data_reader;  -- SQL tools

-- 4. One SERVICE user per agent. LOGIN_NAME is the runner service app client ID
--    that setup_agent.py prints. SERVICE users cannot use passwords.
CREATE USER IF NOT EXISTS svc_ai_data_agent
  TYPE = SERVICE
  LOGIN_NAME = '<runner service app client ID>'
  DEFAULT_ROLE = ai_agent_data_reader
  DEFAULT_WAREHOUSE = <warehouse>       -- required: sessions fail without it
  COMMENT = 'AI agent <agent name>, Okta agent ID <AI agent ID>';
GRANT ROLE ai_agent_data_reader TO USER svc_ai_data_agent;

-- Snowflake-side stop (use with the Okta kill switch):
--   ALTER USER svc_ai_data_agent SET DISABLED = TRUE;
--
-- Notes
--  1. With EXTERNAL_OAUTH_TYPE = OKTA, Snowflake accepts the account URL plus
--     one audience from EXTERNAL_OAUTH_AUDIENCE_LIST. Use the same value as the
--     audience on the Okta authorization server.
--  2. Do not set EXTERNAL_OAUTH_SCOPE_MAPPING_ATTRIBUTE. It applies only to
--     EXTERNAL_OAUTH_TYPE = CUSTOM.
--  3. ACCOUNTADMIN, ORGADMIN, GLOBALORGADMIN and SECURITYADMIN are blocked for
--     External OAuth by default. Keep it that way.
--  4. CREATE OR REPLACE MCP SERVER drops all grants on the server.
--  5. Test a token before you go live:
--     SELECT SYSTEM$VERIFY_EXTERNAL_OAUTH_TOKEN('<access token>');
