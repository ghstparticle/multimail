#!/usr/bin/env bash
# Read-only Cloudflare preflight verifier for MultiMail v2 (`agents.multimail.dev`).
#
# Performs STRICTLY HTTP GET requests against the Cloudflare REST API (zero mutations).
# Required environment variables (never hardcode or commit credentials):
#   CLOUDFLARE_API_TOKEN    Scoped read-only Cloudflare API token
#   CLOUDFLARE_ACCOUNT_ID   Cloudflare account ID
# Optional environment variables:
#   CLOUDFLARE_ZONE_NAME          Zone name to inspect (default: multimail.dev)
#   CLOUDFLARE_API_BASE           Override API base URL (must be https:// unless
#                                 CF_PREFLIGHT_ALLOW_INSECURE=1 for local mock tests)
#   CF_PREFLIGHT_ALLOW_INSECURE   Set to 1 ONLY for local mock HTTP tests

set -euo pipefail

readonly API_BASE="${CLOUDFLARE_API_BASE:-https://api.cloudflare.com/client/v4}"
readonly ALLOW_INSECURE="${CF_PREFLIGHT_ALLOW_INSECURE:-0}"
readonly ZONE_NAME="${CLOUDFLARE_ZONE_NAME:-multimail.dev}"
readonly MAX_SENDING_SUBDOMAINS_EXCLUSIVE=29

case "${API_BASE}" in
  https://*)
    ;;
  http://*)
    if [ "${ALLOW_INSECURE}" != "1" ]; then
      echo "ERROR: Refusing insecure HTTP CLOUDFLARE_API_BASE='${API_BASE}' (requires https://; set CF_PREFLIGHT_ALLOW_INSECURE=1 only for local mock tests)." >&2
      exit 1
    fi
    ;;
  *)
    echo "ERROR: Invalid CLOUDFLARE_API_BASE='${API_BASE}' (must start with https://)." >&2
    exit 1
    ;;
esac

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required command '$1' is not installed or not in PATH." >&2
    exit 1
  fi
}

require_env() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    echo "ERROR: Required environment variable '${name}' is unset or empty." >&2
    exit 1
  fi
}

require_cmd curl
require_cmd jq
require_env CLOUDFLARE_API_TOKEN
require_env CLOUDFLARE_ACCOUNT_ID

FAILURES=0

pass() {
  echo "[PASS] $*"
}

fail() {
  echo "[FAIL] $*" >&2
  FAILURES=$((FAILURES + 1))
}

info() {
  echo "[INFO] $*"
}

# Read-only Cloudflare REST API GET helper. Passes auth token via stdin config
# so the token never appears in process arguments.
cf_get() {
  local path="$1"
  local url="${API_BASE}${path}"
  local response
  response="$(
    curl --silent --show-error --fail \
      --request GET \
      --config <(printf 'header = "Authorization: Bearer %s"\n' "${CLOUDFLARE_API_TOKEN}") \
      --header "Accept: application/json" \
      "${url}"
  )"
  if ! printf '%s' "${response}" | jq -e '.success == true' >/dev/null 2>&1; then
    local err_msg
    err_msg="$(printf '%s' "${response}" | jq -r '(.errors // []) | map(.message // tostring) | join("; ")' 2>/dev/null || true)"
    echo "ERROR: Cloudflare API GET ${path} returned success!=true (${err_msg:-unknown error})" >&2
    return 1
  fi
  printf '%s' "${response}"
}

# Fetch all pages for a paginated Cloudflare list endpoint returning `.result` as an array.
cf_get_all_pages() {
  local base_path="$1"
  local sep="?"
  if [[ "${base_path}" == *"?"* ]]; then
    sep="&"
  fi

  local page=1
  local total_pages=1
  local combined="[]"
  local reported_total=0

  while [ "${page}" -le "${total_pages}" ]; do
    local body
    body="$(cf_get "${base_path}${sep}page=${page}&per_page=100")"
    local page_items
    page_items="$(printf '%s' "${body}" | jq -c 'if (.result | type) == "array" then .result else [] end')"
    combined="$(jq -cn --argjson acc "${combined}" --argjson next "${page_items}" '$acc + $next')"

    local tp
    tp="$(printf '%s' "${body}" | jq -r '.result_info.total_pages // 1')"
    if [[ "${tp}" =~ ^[0-9]+$ ]] && [ "${tp}" -gt "${total_pages}" ]; then
      total_pages="${tp}"
    fi

    local tc
    tc="$(printf '%s' "${body}" | jq -r '.result_info.total_count // 0')"
    if [[ "${tc}" =~ ^[0-9]+$ ]] && [ "${tc}" -gt "${reported_total}" ]; then
      reported_total="${tc}"
    fi

    page=$((page + 1))
  done

  jq -cn --argjson items "${combined}" --argjson total_count "${reported_total}" \
    '{items: $items, count: ($items | length), total_count: $total_count}'
}

echo "=== MultiMail v2 Cloudflare Email Preflight (Read-Only) ==="
info "Zone: ${ZONE_NAME}"
info "Account: ${CLOUDFLARE_ACCOUNT_ID}"
echo ""

# ---------------------------------------------------------------------------
# 1. Resolve Zone ID
# ---------------------------------------------------------------------------
ZONE_NAME_ENCODED="$(jq -rn --arg v "${ZONE_NAME}" '$v | @uri')"
ZONES_JSON="$(cf_get "/zones?name=${ZONE_NAME_ENCODED}")"
ZONE_ID="$(printf '%s' "${ZONES_JSON}" | jq -r '.result[0].id // empty')"
if [ -z "${ZONE_ID}" ]; then
  echo "ERROR: Zone '${ZONE_NAME}' not found in account ${CLOUDFLARE_ACCOUNT_ID}." >&2
  exit 1
fi
info "Resolved Zone ID: ${ZONE_ID}"

# ---------------------------------------------------------------------------
# 2. Zone TLS 1.3, SSL strict, DNSSEC active
# ---------------------------------------------------------------------------
MIN_TLS="$(cf_get "/zones/${ZONE_ID}/settings/min_tls_version" | jq -r '.result.value // empty')"
if [ "${MIN_TLS}" = "1.3" ]; then
  pass "Zone min_tls_version == 1.3"
else
  fail "Zone min_tls_version is '${MIN_TLS:-unset}' (expected '1.3')"
fi

SSL_MODE="$(cf_get "/zones/${ZONE_ID}/settings/ssl" | jq -r '.result.value // empty')"
if [ "${SSL_MODE}" = "strict" ]; then
  pass "Zone ssl == strict"
else
  fail "Zone ssl is '${SSL_MODE:-unset}' (expected 'strict')"
fi

DNSSEC_STATUS="$(cf_get "/zones/${ZONE_ID}/dnssec" | jq -r '.result.status // empty')"
if [ "${DNSSEC_STATUS}" = "active" ]; then
  pass "Zone dnssec == active"
else
  fail "Zone dnssec is '${DNSSEC_STATUS:-unset}' (expected 'active')"
fi

echo ""

# ---------------------------------------------------------------------------
# 3. Email Routing status & existing routing rules (confirm apex rules exist)
# ---------------------------------------------------------------------------
ROUTING_JSON="$(cf_get "/zones/${ZONE_ID}/email/routing")"
ROUTING_STATUS="$(printf '%s' "${ROUTING_JSON}" | jq -r '.result.status // empty')"
ROUTING_ENABLED="$(printf '%s' "${ROUTING_JSON}" | jq -r '.result.enabled // false')"
if [ "${ROUTING_STATUS}" = "ready" ] && [ "${ROUTING_ENABLED}" = "true" ]; then
  pass "Email Routing status == ready (enabled=true)"
else
  fail "Email Routing status='${ROUTING_STATUS:-unset}', enabled='${ROUTING_ENABLED}' (expected ready/true)"
fi

RULES_DATA="$(cf_get_all_pages "/zones/${ZONE_ID}/email/routing/rules")"
RULES_COUNT="$(printf '%s' "${RULES_DATA}" | jq -r '.count')"
APEX_RULES_COUNT="$(
  printf '%s' "${RULES_DATA}" | jq -r --arg zone "${ZONE_NAME}" '
    [
      .items[]
      | select(
          any(.matchers[]?;
            (.type == "all")
            or ((.value // "") | ascii_downcase | endswith("@" + ($zone | ascii_downcase)))
          )
        )
    ] | length
  '
)"

info "Existing Email Routing rules: ${RULES_COUNT} total (${APEX_RULES_COUNT} apex/catch-all on ${ZONE_NAME})"
printf '%s' "${RULES_DATA}" | jq -r '
  .items[]
  | "  - id=\(.id // "-") enabled=\(.enabled // false) name=\(.name // "(unnamed)") matchers=\((.matchers // []) | map("\(.type):\(.field // "")=\(.value // "*")") | join(",")) actions=\((.actions // []) | map("\(.type):\((.value // []) | join(","))") | join(","))"
'

if [ "${APEX_RULES_COUNT}" -gt 0 ]; then
  pass "Confirmed ${APEX_RULES_COUNT} existing apex Email Routing rule(s) on ${ZONE_NAME} (do NOT modify apex rules)"
else
  fail "Zero apex Email Routing rules detected on ${ZONE_NAME} — verify zone routing before proceeding"
fi

echo ""

# ---------------------------------------------------------------------------
# 4. Email Sending subdomains (30-domain budget guard: refuse if count >= 29)
# ---------------------------------------------------------------------------
SENDING_DATA="$(cf_get_all_pages "/zones/${ZONE_ID}/email/sending/subdomains")"
SENDING_ITEMS_COUNT="$(printf '%s' "${SENDING_DATA}" | jq -r '.count')"
SENDING_REPORTED_TOTAL="$(printf '%s' "${SENDING_DATA}" | jq -r '.total_count')"
SENDING_COUNT="${SENDING_ITEMS_COUNT}"
if [ "${SENDING_REPORTED_TOTAL}" -gt "${SENDING_COUNT}" ]; then
  SENDING_COUNT="${SENDING_REPORTED_TOTAL}"
fi

info "Existing Email Sending subdomains: ${SENDING_COUNT} (budget guard refuses >= ${MAX_SENDING_SUBDOMAINS_EXCLUSIVE} of 30)"
printf '%s' "${SENDING_DATA}" | jq -r '
  .items[]
  | "  - domain=\(.name // .domain // .id // "(unknown)") status=\(.status // "unknown") enabled=\(.enabled // "unknown")"
'

if [ "${SENDING_COUNT}" -ge "${MAX_SENDING_SUBDOMAINS_EXCLUSIVE}" ]; then
  fail "30-domain budget guard tripped: ${SENDING_COUNT} Email Sending subdomains already exist (>= ${MAX_SENDING_SUBDOMAINS_EXCLUSIVE}). Refusing to proceed!"
else
  pass "Email Sending subdomain budget OK (${SENDING_COUNT} < ${MAX_SENDING_SUBDOMAINS_EXCLUSIVE})"
fi

echo ""

# ---------------------------------------------------------------------------
# 5. Inventory existing mmv2-* account resources (Workers, D1, R2, Queues)
# ---------------------------------------------------------------------------
echo "=== Existing mmv2-* Account Resources ==="

WORKERS_JSON="$(cf_get "/accounts/${CLOUDFLARE_ACCOUNT_ID}/workers/scripts")"
MMV2_WORKERS="$(printf '%s' "${WORKERS_JSON}" | jq -r '(.result // [])[] | select((.id // "") | startswith("mmv2-")) | "  - \(.id) (modified=\(.modified_on // "-"))"')"
info "Workers (mmv2-*):"
if [ -n "${MMV2_WORKERS}" ]; then
  printf '%s\n' "${MMV2_WORKERS}"
else
  echo "  (none)"
fi

D1_DATA="$(cf_get_all_pages "/accounts/${CLOUDFLARE_ACCOUNT_ID}/d1/database")"
MMV2_D1="$(printf '%s' "${D1_DATA}" | jq -r '.items[] | select((.name // "") | startswith("mmv2-")) | "  - \(.name) (uuid=\(.uuid // "-"))"')"
info "D1 databases (mmv2-*):"
if [ -n "${MMV2_D1}" ]; then
  printf '%s\n' "${MMV2_D1}"
else
  echo "  (none)"
fi

R2_JSON="$(cf_get "/accounts/${CLOUDFLARE_ACCOUNT_ID}/r2/buckets")"
MMV2_R2="$(printf '%s' "${R2_JSON}" | jq -r '((.result.buckets // .result // []) | if type == "array" then . else [] end)[] | select((.name // "") | startswith("mmv2-")) | "  - \(.name) (created=\(.creation_date // "-"))"')"
info "R2 buckets (mmv2-*):"
if [ -n "${MMV2_R2}" ]; then
  printf '%s\n' "${MMV2_R2}"
else
  echo "  (none)"
fi

QUEUES_DATA="$(cf_get_all_pages "/accounts/${CLOUDFLARE_ACCOUNT_ID}/queues")"
MMV2_QUEUES="$(printf '%s' "${QUEUES_DATA}" | jq -r '.items[] | select((.queue_name // "") | startswith("mmv2-")) | "  - \(.queue_name) (id=\(.queue_id // "-"))"')"
info "Queues (mmv2-*):"
if [ -n "${MMV2_QUEUES}" ]; then
  printf '%s\n' "${MMV2_QUEUES}"
else
  echo "  (none)"
fi

echo ""
if [ "${FAILURES}" -gt 0 ]; then
  echo "PREFLIGHT FAILED: ${FAILURES} check(s) failed." >&2
  exit 1
fi

echo "PREFLIGHT PASSED: all read-only zone, Email Routing, 30-domain budget, and mmv2-* inventory checks succeeded."
