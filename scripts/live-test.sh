#!/usr/bin/env bash
# Exercise both TEST audiences without modifying the user's profile or printing tenant data.
set -euo pipefail
: "${FWDI_TEST_CLIENT_ID:?Set the TEST service account ID}"
: "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:?GitHub Actions OIDC required}"
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?GitHub Actions OIDC required}"
export FWDI_BASE_URL=https://api.test.fwdi.ai
export FWDI_GRID_URL=https://bff.test.fwdi.ai
export FWDI_AUTH_URL="${FWDI_TEST_AUTH_URL:-https://auth.test.fwdi.ai}"
case "$FWDI_AUTH_URL" in
  https://auth.test.fwdi.ai|https://auth.test.forlex.ai) ;;
  *) echo 'Only canonical TEST issuer (https://auth.test.fwdi.ai) or its legacy migration alias is allowed' >&2; exit 1 ;;
esac
unset FWDI_CLIENT_SECRET FWDI_API_KEY FORWARD_API_KEY FORLEX_API_KEY FWDI_ORG_ID FWDI_PROFILE
export FWDI_CLIENT_ID="$FWDI_TEST_CLIENT_ID"
umask 077
scratch=$(mktemp -d)
trap 'rm -f "$scratch/profile.json"; rmdir "$scratch"' EXIT
export FWDI_CONFIG_PATH="$scratch/profile.json"
cli=${1:-target/debug/fwdi}
"$cli" auth login --oidc-provider github_actions >/dev/null
"$cli" models list 2>/dev/null | jq -e '.data | type == "array"' >/dev/null || {
  echo "TEST model discovery failed" >&2
  exit 1
}
"$cli" deployments list --limit 1 2>/dev/null | jq -e '.deployments | type == "array" and length <= 1' >/dev/null || {
  echo "TEST deployment listing failed" >&2
  exit 1
}
echo "TEST model discovery and deployment listing passed."
