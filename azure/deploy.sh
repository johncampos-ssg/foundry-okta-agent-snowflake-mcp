#!/usr/bin/env bash
# Build the runner image and create the Container Apps Job for one AI agent.
#
# What it does:
#   1. Creates two RSA keys in Key Vault (non-exportable): runner key and agent key.
#   2. Builds the runner image in Azure Container Registry.
#   3. Creates a Container Apps Job with a system-assigned managed identity.
#   4. Gives that identity:
#        Key Vault Crypto User  (role 12338af0-...) on the two keys only
#        Foundry User           (role 53ca6127-...) on the Foundry project (or account)
#        AcrPull                on the container registry
#
# Run setup_agent.py after step 1 (it reads the public keys), then run this
# script again with SKIP_KEYS=1 to create the job with the printed settings.
#
# Required environment variables: see azure/deploy.env.example
set -euo pipefail

: "${RESOURCE_GROUP:?}" "${LOCATION:?}" "${KEY_VAULT_NAME:?}" "${ACR_NAME:?}"
: "${CONTAINERAPPS_ENV:?}" "${JOB_NAME:?}" "${AGENT_SLUG:?}" "${FOUNDRY_ACCOUNT_ID:?}"

KEY_VAULT_ID=$(az keyvault show -n "$KEY_VAULT_NAME" --query id -o tsv)
KEY_VAULT_URL=$(az keyvault show -n "$KEY_VAULT_NAME" --query properties.vaultUri -o tsv)
ACR_SERVER=$(az acr show -n "$ACR_NAME" --query loginServer -o tsv)
RUNNER_KEY="${AGENT_SLUG}-runner-key"
AGENT_KEY="${AGENT_SLUG}-agent-key"
IMAGE="${ACR_SERVER}/agent-runner:${IMAGE_TAG:-v1}"
CRYPTO_USER=12338af0-0e69-4776-bea7-57ae8d297424
FOUNDRY_USER=53ca6127-db72-4b80-b1b0-d745d6d5456d

if [[ "${SKIP_KEYS:-0}" != "1" ]]; then
  for key in "$RUNNER_KEY" "$AGENT_KEY"; do
    if ! az keyvault key show --vault-name "$KEY_VAULT_NAME" -n "$key" -o none 2>/dev/null; then
      az keyvault key create --vault-name "$KEY_VAULT_NAME" -n "$key" \
        --kty RSA --size 2048 --ops sign verify --exportable false -o none
      echo "created key $key"
    fi
  done
  echo "Keys are ready. Run okta/setup_agent.py now, then run this script with SKIP_KEYS=1."
  exit 0
fi

: "${OKTA_ORG_URL:?}" "${OKTA_AGENT_ID:?}" "${OKTA_AGENT_RESOURCE_URL:?}" "${OKTA_AGENT_AS_ISSUER:?}"
: "${OKTA_RUNNER_CLIENT_ID:?}" "${OKTA_SNOWFLAKE_AS_ISSUER:?}" "${SNOWFLAKE_MCP_URL:?}"
: "${FOUNDRY_PROJECT_ENDPOINT:?}" "${FOUNDRY_MODEL:?}"

az acr build -r "$ACR_NAME" -t "${IMAGE#*/}" "$(dirname "$0")/../runner" -o none
echo "built $IMAGE"

ENV_VARS=(
  "OKTA_ORG_URL=$OKTA_ORG_URL"
  "OKTA_AGENT_ID=$OKTA_AGENT_ID"
  "OKTA_AGENT_RESOURCE_URL=$OKTA_AGENT_RESOURCE_URL"
  "OKTA_AGENT_AS_ISSUER=$OKTA_AGENT_AS_ISSUER"
  "OKTA_RUNNER_CLIENT_ID=$OKTA_RUNNER_CLIENT_ID"
  "OKTA_SNOWFLAKE_AS_ISSUER=$OKTA_SNOWFLAKE_AS_ISSUER"
  "KEY_VAULT_URL=${KEY_VAULT_URL%/}"
  "RUNNER_KEY_NAME=$RUNNER_KEY"
  "AGENT_KEY_NAME=$AGENT_KEY"
  "SNOWFLAKE_MCP_URL=$SNOWFLAKE_MCP_URL"
  "FOUNDRY_PROJECT_ENDPOINT=$FOUNDRY_PROJECT_ENDPOINT"
  "FOUNDRY_MODEL=$FOUNDRY_MODEL"
)
[[ -n "${MCP_ALLOWED_TOOLS:-}" ]] && ENV_VARS+=("MCP_ALLOWED_TOOLS=$MCP_ALLOWED_TOOLS")

TRIGGER=(--trigger-type Manual)
[[ -n "${CRON:-}" ]] && TRIGGER=(--trigger-type Schedule --cron-expression "$CRON")

if ! az containerapp job show -n "$JOB_NAME" -g "$RESOURCE_GROUP" -o none 2>/dev/null; then
  # Create the job with a public placeholder image first. A new managed identity
  # has no AcrPull role yet, so it cannot pull the runner image on create.
  az containerapp job create -n "$JOB_NAME" -g "$RESOURCE_GROUP" --environment "$CONTAINERAPPS_ENV" \
    "${TRIGGER[@]}" --replica-timeout 600 --replica-retry-limit 0 \
    --replica-completion-count 1 --parallelism 1 \
    --image mcr.microsoft.com/k8se/quickstart-jobs:latest \
    --mi-system-assigned --cpu 0.5 --memory 1Gi -o none
  echo "created job $JOB_NAME"
fi

PRINCIPAL=$(az containerapp job show -n "$JOB_NAME" -g "$RESOURCE_GROUP" --query identity.principalId -o tsv)
ACR_ID=$(az acr show -n "$ACR_NAME" --query id -o tsv)
az role assignment create --role AcrPull --assignee-object-id "$PRINCIPAL" \
  --assignee-principal-type ServicePrincipal --scope "$ACR_ID" -o none
az containerapp job registry set -n "$JOB_NAME" -g "$RESOURCE_GROUP" \
  --server "$ACR_SERVER" --identity system -o none
az containerapp job update -n "$JOB_NAME" -g "$RESOURCE_GROUP" --image "$IMAGE" \
  --replace-env-vars "${ENV_VARS[@]}" -o none
TRIGGER_NOW=$(az containerapp job show -n "$JOB_NAME" -g "$RESOURCE_GROUP" --query properties.configuration.triggerType -o tsv)
if [[ -n "${CRON:-}" && "$TRIGGER_NOW" == "Schedule" ]]; then
  az containerapp job update -n "$JOB_NAME" -g "$RESOURCE_GROUP" --cron-expression "$CRON" -o none
elif [[ -n "${CRON:-}" && "$TRIGGER_NOW" != "Schedule" ]] || [[ -z "${CRON:-}" && "$TRIGGER_NOW" == "Schedule" ]]; then
  echo "NOTE: the job trigger is $TRIGGER_NOW. To change the trigger type, delete the job and run this script again."
fi
echo "job $JOB_NAME uses $IMAGE"

for key in "$RUNNER_KEY" "$AGENT_KEY"; do
  az role assignment create --role "$CRYPTO_USER" --assignee-object-id "$PRINCIPAL" \
    --assignee-principal-type ServicePrincipal --scope "$KEY_VAULT_ID/keys/$key" -o none
done
# Scope Foundry User to one project when FOUNDRY_PROJECT_ID is set (recommended).
az role assignment create --role "$FOUNDRY_USER" --assignee-object-id "$PRINCIPAL" \
  --assignee-principal-type ServicePrincipal --scope "${FOUNDRY_PROJECT_ID:-$FOUNDRY_ACCOUNT_ID}" -o none
echo "roles assigned to $PRINCIPAL"
echo "Start a run:  az containerapp job start -n $JOB_NAME -g $RESOURCE_GROUP"
