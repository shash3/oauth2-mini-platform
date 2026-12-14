#!/usr/bin/env bash
# End-to-end demo: token -> /hello -> key rotation -> /hello with old and new tokens.
# Exits non-zero as soon as a response isn't what it should be, so it doubles as a smoke test.
#
# Usage:  scripts/demo.sh
#         AUTH_URL=http://localhost:9001 RS_URL=http://localhost:8082 scripts/demo.sh
# Needs:  curl, jq, and both servers running.
set -euo pipefail

AUTH_URL="${AUTH_URL:-http://localhost:9000}"
RS_URL="${RS_URL:-http://localhost:8081}"
CLIENT="${CLIENT:-demo-client:demo-secret}"
ADMIN="${ADMIN:-admin:admin-secret}"
# Must exceed the resource server's resource-server.jwt.jwks-min-refresh-interval (10 s):
# Nimbus allows at most 2 JWKS fetches per window, and steps 3 and 5 use both.
REFETCH_WAIT="${REFETCH_WAIT:-11}"

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✘ %s\033[0m\n' "$*"; exit 1; }

# Prints the decoded JWT header (base64url -> base64, padded).
jwt_header() {
  local h
  h=$(printf '%s' "$1" | cut -d. -f1 | tr '_-' '/+')
  while (( ${#h} % 4 )); do h="$h="; done
  printf '%s' "$h" | base64 -d
}

get_token() {
  # Form-encoded, as RFC 6749 specifies for token requests (curl -d sets the content type).
  curl -sf -u "$CLIENT" --data-urlencode "subject=$1" "$AUTH_URL/oauth2/token" | jq -r .access_token
}

# expect_hello <expected status> <description> [token]
expect_hello() {
  local expected=$1 what=$2 token=${3:-} status
  if [[ -n "$token" ]]; then
    status=$(curl -s -o /tmp/hello.$$ -w '%{http_code}' -H "Authorization: Bearer $token" "$RS_URL/hello")
  else
    status=$(curl -s -o /tmp/hello.$$ -w '%{http_code}' "$RS_URL/hello")
  fi
  if [[ "$status" == "$expected" ]]; then
    ok "$what -> $status $(cat /tmp/hello.$$)"
  else
    fail "$what -> expected $expected, got $status"
  fi
  rm -f /tmp/hello.$$
}

bold "1. Published keys (JWKS)"
curl -sf "$AUTH_URL/.well-known/jwks.json" | jq -c '[.keys[] | {kid, kty, alg, use}]'

bold "2. Get a token for subject 'Demo'"
TOKEN_1=$(get_token Demo)
KID_1=$(jwt_header "$TOKEN_1" | jq -r .kid)
ok "token signed with kid=$KID_1"
jwt_header "$TOKEN_1" | jq -c .

bold "3. Call /hello"
expect_hello 200 "with the token" "$TOKEN_1"
expect_hello 401 "without a token"
expect_hello 401 "with a garbage token" "not.a.jwt"

bold "4. Rotate the signing key (admin)"
ROTATION=$(curl -sf -X POST -u "$ADMIN" "$AUTH_URL/admin/keys/rotate")
echo "$ROTATION" | jq -c .
KID_2=$(echo "$ROTATION" | jq -r .active_kid)

bold "5. New token: signed with the new key, unknown to the resource server so far"
TOKEN_2=$(get_token Demo)
[[ "$(jwt_header "$TOKEN_2" | jq -r .kid)" == "$KID_2" ]] || fail "token not signed with the new key"
ok "token signed with kid=$KID_2"
expect_hello 200 "new-key token (resource server refetched the JWKS)" "$TOKEN_2"
expect_hello 200 "old-key token (previous key still published)" "$TOKEN_1"

bold "6. Rotate again: the first key is no longer published"
curl -sf -X POST -u "$ADMIN" "$AUTH_URL/admin/keys/rotate" | jq -c .
TOKEN_3=$(get_token Demo)
echo "  waiting ${REFETCH_WAIT}s: the resource server allows at most 2 JWKS fetches per 10 s window, and both are used"
sleep "$REFETCH_WAIT"
expect_hello 200 "newest token (refetch picks up the third key)" "$TOKEN_3"
expect_hello 401 "first token (its key was removed)" "$TOKEN_1"
expect_hello 200 "second token (its key is still published)" "$TOKEN_2"

bold "Demo complete."
