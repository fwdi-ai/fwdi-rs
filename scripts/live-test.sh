#!/usr/bin/env bash
# Exercise read-only TEST inference and control-plane endpoints without modifying
# the user's profile or printing tenant data.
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

unset FWDI_CLIENT_SECRET FORWARD_CLIENT_SECRET FWDI_API_KEY FORWARD_API_KEY FORLEX_API_KEY \
  FWDI_GRID_TOKEN FORWARD_GRID_TOKEN FWDI_ORG_ID FORWARD_ORG_ID FWDI_PROFILE FORWARD_PROFILE
export FWDI_CLIENT_ID="$FWDI_TEST_CLIENT_ID"

umask 077
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export FWDI_CONFIG_PATH="$scratch/profile.json"

cli=${1:-target/debug/fwdi}
require_all_scopes="${FWDI_TEST_REQUIRE_ALL_SCOPES:-0}"
passed_checks=0
scope_gated_checks=0

run_required_check() {
  local label="$1"
  local jq_filter="$2"
  shift 2
  local out_file="$scratch/out.json"
  local rc=0
  "$cli" "$@" >"$out_file" 2>/dev/null || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    rm -f "$out_file"
    echo "TEST ${label} failed (exit ${rc})" >&2
    exit 1
  fi
  if ! jq -e "$jq_filter" "$out_file" >/dev/null 2>&1; then
    rm -f "$out_file"
    echo "TEST ${label} failed (unexpected response schema)" >&2
    exit 1
  fi
  rm -f "$out_file"
  passed_checks=$((passed_checks + 1))
  echo "TEST ${label}: passed"
}

run_scoped_check() {
  local label="$1"
  local required_scope="$2"
  local jq_filter="$3"
  shift 3
  local out_file="$scratch/out.json"
  local err_file="$scratch/err.json"
  local rc=0
  "$cli" "$@" >"$out_file" 2>"$err_file" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    if ! jq -e "$jq_filter" "$out_file" >/dev/null 2>&1; then
      rm -f "$out_file" "$err_file"
      echo "TEST ${label} failed (unexpected response schema)" >&2
      exit 1
    fi
    rm -f "$out_file" "$err_file"
    passed_checks=$((passed_checks + 1))
    echo "TEST ${label}: passed"
    return 0
  fi
  if [[ "$rc" -eq 4 ]] && jq -e '.errorDetail.httpStatus == 403 and .errorDetail.code == "MISSING_SCOPE"' "$err_file" >/dev/null 2>&1; then
    rm -f "$out_file" "$err_file"
    if [[ "$require_all_scopes" == "1" ]]; then
      echo "TEST ${label} failed (service account lacks required scope ${required_scope})" >&2
      exit 1
    fi
    scope_gated_checks=$((scope_gated_checks + 1))
    echo "TEST ${label}: scope-gated (403 MISSING_SCOPE for ${required_scope} verified)"
    return 0
  fi
  rm -f "$out_file" "$err_file"
  echo "TEST ${label} failed (exit ${rc})" >&2
  exit 1
}

"$cli" auth login --oidc-provider github_actions >/dev/null

# Core health, public catalog, and always-required OIDC endpoints across both TEST audiences.
run_required_check "doctor" '.status == "ok" and (.probes | type == "array" and length == 3 and all(.reachable == true))' doctor
run_required_check "status/public" '(.status | type == "string" and length > 0) and (.components | type == "array")' status --public
run_required_check "models" '.data | type == "array"' models list
run_required_check "deployments" '.deployments | type == "array" and length <= 1' deployments list --limit 1
run_required_check "compute/skus" '.skus | type == "array"' compute skus
run_required_check "clusters/catalog" '(.catalog | type == "array") and (.regions | type == "array")' clusters catalog
run_required_check "yield/listings" '.listings | type == "array"' yield listings
run_required_check "sandboxes/capabilities" 'type == "object" and (.runtimeEnabled | type == "boolean")' capabilities sandboxes

# Expanded read-only control-plane parity checks matching the Python and TypeScript SDK gates.
run_scoped_check "templates" "templates:read" '.templates | type == "array"' templates list
run_scoped_check "clusters" "clusters:read" '.clusters | type == "array"' clusters list
run_scoped_check "clusters/storage-availability" "clusters:read" '.regionalCells | type == "array"' clusters storage-availability
run_scoped_check "volumes" "volumes:read" '.volumes | type == "array"' volumes list
run_scoped_check "environments" "evaluations:read" '.environments | type == "array"' env list
run_scoped_check "training/jobs" "training:read" '.jobs | type == "array"' train list
run_scoped_check "training/artifacts" "training:read" '.artifacts | type == "array"' train artifacts list
run_scoped_check "evaluations/hosted" "evaluations:read" '.runs | type == "array"' eval list
run_scoped_check "traces" "traces:read" '.traces | type == "array"' traces list --limit 1
run_scoped_check "architect/workspace" "agent:read" '.plans | type == "array"' architect workspace
run_scoped_check "reimaginer/workspace" "agent:read" '.engagements | type == "array"' reimaginer workspace

echo "TEST live parity passed (${passed_checks} passed, ${scope_gated_checks} scope-gated)."
