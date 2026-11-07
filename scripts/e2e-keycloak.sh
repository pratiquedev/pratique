#!/usr/bin/env bash
# Runs Pratique against a real identity provider: Keycloak on this machine, with no Docker, signing in over
# OIDC and SAML through its real login pages. Needs Java 21 or newer. Keycloak has no SCIM or LDAP server, so
# those aren't covered here.
set -u
cd "$(dirname "$0")/.."

KC_VERSION=26.8.2
KC_PORT=18480
PQ_PORT=18485
PQ="http://127.0.0.1:$PQ_PORT"
KC="http://127.0.0.1:$KC_PORT"
CACHE="${TMPDIR:-/tmp}/pratique-keycloak-$KC_VERSION"
work=$(mktemp -d)
pids=()

cleanup() {
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

for port in $KC_PORT $PQ_PORT; do
  if lsof -nP -t -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then echo "port $port is in use"; exit 1; fi
done

if [ ! -x "$CACHE/keycloak-$KC_VERSION/bin/kc.sh" ]; then
  echo "--- Downloading Keycloak $KC_VERSION"
  mkdir -p "$CACHE"
  base="https://github.com/keycloak/keycloak/releases/download/$KC_VERSION/keycloak-$KC_VERSION.tar.gz"
  curl -fsSL -o "$CACHE/kc.tar.gz" "$base" || exit 1
  want=$(curl -fsSL "$base.sha1") || exit 1
  got=$(shasum -a 1 "$CACHE/kc.tar.gz" | cut -d' ' -f1)
  if [ "$want" != "$got" ]; then echo "checksum mismatch: $got, wanted $want"; rm -f "$CACHE/kc.tar.gz"; exit 1; fi
  tar -xzf "$CACHE/kc.tar.gz" -C "$CACHE" && rm -f "$CACHE/kc.tar.gz"
fi

echo "--- Starting Keycloak"
KC_HOME="$work/keycloak"
cp -R "$CACHE/keycloak-$KC_VERSION" "$KC_HOME"
mkdir -p "$KC_HOME/data/import"
SECRET=e2e-client-secret-0123456789abcdef
user() { # email, verified, groups
  printf '{"username":"%s","email":"%s","emailVerified":%s,"enabled":true,"firstName":"Test","lastName":"User","credentials":[{"type":"password","value":"pw-%s","temporary":false}],"groups":[%s],"requiredActions":[]}' "$1" "$1" "$2" "$1" "$3"
}
cat > "$KC_HOME/data/import/realm.json" <<EOF
{"realm":"pratique","enabled":true,"sslRequired":"none","loginWithEmailAllowed":true,
 "groups":[{"name":"pratique-admins"},{"name":"developers"}],
 "users":[
  $(user dev@example.com true '"/developers"'),
  $(user dev2@example.com true '"/developers"'),
  $(user boss@example.com true ''),
  $(user sec@example.com true '"/pratique-admins"'),
  $(user unverified@example.com false ''),
  $(user outsider@other.example true '')
 ],
 "clients":[
  {"clientId":"pratique","protocol":"openid-connect","publicClient":false,"secret":"$SECRET","standardFlowEnabled":true,"directAccessGrantsEnabled":false,
   "redirectUris":["$PQ/auth/callback"],"webOrigins":[],
   "protocolMappers":[{"name":"groups","protocol":"openid-connect","protocolMapper":"oidc-group-membership-mapper","config":{"claim.name":"groups","full.path":"false","id.token.claim":"true","access.token.claim":"true","userinfo.token.claim":"true"}}]},
  {"clientId":"$PQ/auth/saml/metadata","protocol":"saml","enabled":true,"frontchannelLogout":false,
   "redirectUris":["$PQ/auth/saml/acs"],
   "attributes":{"saml.client.signature":"false","saml.assertion.signature":"true","saml.server.signature":"true","saml.encrypt":"false","saml.authnstatement":"true","saml.force.post.binding":"true","saml_name_id_format":"email","saml_force_name_id_format":"true","saml_assertion_consumer_url_post":"$PQ/auth/saml/acs"},
   "protocolMappers":[
    {"name":"groups","protocol":"saml","protocolMapper":"saml-group-membership-mapper","config":{"attribute.name":"groups","attribute.nameformat":"Basic","single":"false","full.path":"false"}},
    {"name":"email","protocol":"saml","protocolMapper":"saml-user-property-mapper","config":{"user.attribute":"email","attribute.name":"email","attribute.nameformat":"Basic"}}]}
 ]}
EOF
"$KC_HOME/bin/kc.sh" start-dev --import-realm --http-port=$KC_PORT --http-host=127.0.0.1 --hostname-strict=false >"$work/keycloak.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 180); do
  curl -fs -o /dev/null "$KC/realms/pratique/.well-known/openid-configuration" && break
  perl -e 'select(undef,undef,undef,0.5)'
done
if ! curl -fs -o /dev/null "$KC/realms/pratique/.well-known/openid-configuration"; then
  echo "Keycloak didn't start"; tail -20 "$work/keycloak.log" | cut -c1-200; exit 1
fi

echo "--- Starting Pratique"
go build -o "$work/pratique" ./cmd/pratique || exit 1
PRATIQUE_LISTEN=127.0.0.1:$PQ_PORT PRATIQUE_PUBLIC_URL=$PQ PRATIQUE_DATA="$work/data" PRATIQUE_REQUIRE_TOKENS=true \
  PRATIQUE_OIDC_ISSUER="$KC/realms/pratique" PRATIQUE_OIDC_CLIENT_ID=pratique PRATIQUE_OIDC_CLIENT_SECRET=$SECRET \
  PRATIQUE_OIDC_ALLOWED=@example.com PRATIQUE_ADMINS=boss@example.com PRATIQUE_ADMIN_GROUPS=pratique-admins \
  PRATIQUE_SAML_METADATA="$KC/realms/pratique/protocol/saml/descriptor" PRATIQUE_SAML_ENTITY_ID="$PQ/auth/saml/metadata" \
  "$work/pratique" >"$work/pratique.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 60); do
  curl -fs -o /dev/null "$PQ/healthz" && break
  perl -e 'select(undef,undef,undef,0.25)'
done

node scripts/e2e-keycloak.mjs "$PQ"
code=$?
if [ "$code" -ne 0 ]; then
  echo "--- Pratique's log"
  grep -E " (ERROR|WARN) " "$work/pratique.log" | tail -12 | cut -c1-260
fi
exit "$code"
