#!/usr/bin/env bash
# Runs two replicas from the real Docker image against shared Postgres and S3-compatible storage,
# and drives them with the real Composer and npm clients from their official images.
set -u
cd "$(dirname "$0")/.."

NET=pratique-e2e
ADMIN=cluster-admin-token-0123456789
PG_URL="postgres://postgres:test@pratique-e2e-pg:5432/pratique?sslmode=disable"
A_PORT=18601
B_PORT=18602
work=$(mktemp -d "${TMPDIR:-/tmp}/pratique-e2e.XXXXXX")
chmod 777 "$work"

cleanup() {
  docker rm -f pratique-a pratique-b pratique-e2e-pg pratique-e2e-s3 >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  rm -rf "$work" 2>/dev/null
}
trap cleanup EXIT
cleanup >/dev/null 2>&1
work=$(mktemp -d "${TMPDIR:-/tmp}/pratique-e2e.XXXXXX")
chmod 777 "$work"

fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "$2" | tail -8 | sed 's/^/      /'; fails=$((fails + 1)); }
pause() { perl -e "select(undef,undef,undef,$1)"; }

docker build -q -t pratique:e2e . >/dev/null || exit 1
# The clients run in containers on files made here. With Docker in a VM (Colima, Docker Desktop) the temp
# directory may not be shared with it, and every client check would fail without saying why.
touch "$work/shared"
if docker run --rm -v "$work:/w" pratique:e2e config check /w/shared 2>&1 | grep -q "no such file"; then
  echo "Docker can't see $work. Set TMPDIR to a directory Docker shares, such as one under \$HOME."; exit 1
fi
docker network create "$NET" >/dev/null || exit 1

docker run -d --name pratique-e2e-pg --network "$NET" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=pratique postgres:16-alpine >/dev/null || exit 1
docker run -d --name pratique-e2e-s3 --network "$NET" --user 0:0 --tmpfs /data \
  -e MINIO_ROOT_USER=testaccesskey -e MINIO_ROOT_PASSWORD=testsecretkey123 cgr.dev/chainguard/minio server /data >/dev/null || exit 1
for _ in $(seq 60); do docker exec pratique-e2e-pg pg_isready -q -U postgres 2>/dev/null && break; pause 0.5; done
for _ in $(seq 60); do docker logs pratique-e2e-s3 2>&1 | grep -q "API:" && break; pause 0.5; done
docker run --rm --network "$NET" --entrypoint sh cgr.dev/chainguard/minio-client:latest-dev -c \
  'mc alias set s http://pratique-e2e-s3:9000 testaccesskey testsecretkey123 >/dev/null && mc mb -q s/packages' >/dev/null || exit 1

keys=$(docker run --rm pratique:e2e audit-keygen)
AUDIT_KEY=$(echo "$keys" | sed -n 's/^PRATIQUE_AUDIT_KEY=//p')
AUDIT_PUB=$(echo "$keys" | sed -n 's/^Public key, for verify-log: //p')

replica() { # name host-port
  docker run -d --name "$1" --network "$NET" -p "127.0.0.1:$2:8484" \
    -e PRATIQUE_PUBLIC_URL="http://$1:8484" \
    -e PRATIQUE_ADMIN_TOKEN="$ADMIN" \
    -e PRATIQUE_AUDIT_KEY="$AUDIT_KEY" \
    -e PRATIQUE_RESERVED='@pratique-e2e/*,pratique-e2e/*' \
    -e PRATIQUE_DATABASE_URL="$PG_URL" \
    -e PRATIQUE_S3_BUCKET=packages -e PRATIQUE_S3_ENDPOINT=pratique-e2e-s3:9000 -e PRATIQUE_S3_INSECURE=true \
    -e PRATIQUE_S3_ACCESS_KEY=testaccesskey -e PRATIQUE_S3_SECRET_KEY=testsecretkey123 \
    pratique:e2e >/dev/null
}
replica pratique-a "$A_PORT"
replica pratique-b "$B_PORT"

cat > "$work/ready.mjs" <<'EOF'
const [port] = process.argv.slice(2);
for (let i = 0; i < 120; i++) {
  try { if ((await fetch(`http://127.0.0.1:${port}/readyz`)).ok) process.exit(0); } catch {}
  await new Promise((d) => setTimeout(d, 500));
}
process.exit(1);
EOF
echo "--- Replicas"
if node "$work/ready.mjs" "$A_PORT" && node "$work/ready.mjs" "$B_PORT"; then pass "two replicas from the Docker image are ready on Postgres and S3"; else fail "replicas ready" "$(docker logs pratique-a 2>&1 | tail -5)"; fi

status=starting
for _ in $(seq 90); do status=$(docker inspect -f '{{.State.Health.Status}}' pratique-a); [ "$status" = healthy ] && break; pause 1; done
if [ "$status" = healthy ]; then pass "the image's Docker health check reports healthy"; else fail "health check" "$status"; fi

cat > "$work/admin.mjs" <<EOF
const auth = 'Basic ' + btoa('x:$ADMIN');
const a = 'http://127.0.0.1:$A_PORT', b = 'http://127.0.0.1:$B_PORT';
const form = (base, path, fields) => fetch(base + path, {method: 'POST', redirect: 'manual', body: new URLSearchParams(fields), headers: {Authorization: auth}});
const mint = async (fields) => (await (await form(a, '/tokens', fields)).text()).match(/prq_[0-9a-f]{48}/)[0];
const publish = await mint({name: 'ci', publish: 'on', expires_days: '30'});
const read = await mint({name: 'dev', expires_days: '30'});

// A session made on one replica works on the other.
const login = await fetch(a + '/login', {method: 'POST', redirect: 'manual', body: new URLSearchParams({token: '$ADMIN'})});
const cookie = login.headers.get('set-cookie').split(';')[0];
const onB = await fetch(b + '/settings', {redirect: 'manual', headers: {Cookie: cookie}});
const labels = await onB.text();
console.log(JSON.stringify({publish, read, sessionShared: onB.status === 200, usesBackends: labels.includes('Postgres') && labels.includes('S3 bucket packages') && labels.includes('Signed and chained')}));
EOF
state=$(node "$work/admin.mjs")
TOKEN=$(node -p "JSON.parse(process.argv[1]).publish" "$state")
READ=$(node -p "JSON.parse(process.argv[1]).read" "$state")
if [ "$(node -p "JSON.parse(process.argv[1]).sessionShared" "$state")" = true ]; then pass "a sign-in on replica A works on replica B"; else fail "shared session" "$state"; fi
if [ "$(node -p "JSON.parse(process.argv[1]).usesBackends" "$state")" = true ]; then pass "settings report Postgres, S3 and a signed audit log"; else fail "settings report the backends" "$state"; fi

auth_b64=$(printf 'token:%s' "$TOKEN" | base64 | tr -d '\n') # Linux wraps the output
if code=$(node -e "fetch('http://127.0.0.1:$B_PORT/npm/lodash',{headers:{Authorization:'Bearer $READ'}}).then(r=>console.log(r.status))") && [ "$code" = 200 ]; then pass "a token from replica A works on replica B"; else fail "token across replicas" "$code"; fi
if code=$(node -e "fetch('http://127.0.0.1:$B_PORT/npm/lodash').then(r=>console.log(r.status))") && [ "$code" = 401 ]; then pass "a non-loopback server refuses clients with no token"; else fail "anonymous access on non-loopback" "$code"; fi

echo "--- Real Composer client"
python3 -I -c "
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w') as z:
    z.writestr('pkg/composer.json', '{\"name\": \"pratique-e2e/core\", \"description\": \"e2e\", \"autoload\": {\"psr-4\": {\"E2e\\\\\\\\\": \"src/\"}}}')
    z.writestr('pkg/src/Core.php', '<?php namespace E2e; class Core {}')
" "$work/core.zip"
cat > "$work/upload.mjs" <<EOF
import { readFileSync } from 'node:fs';
const r = await fetch('http://127.0.0.1:$B_PORT/composer/upload?version=1.0.0', {method: 'PUT', body: readFileSync('$work/core.zip'), headers: {Authorization: 'Basic $auth_b64'}});
console.log(r.status);
EOF
if [ "$(node "$work/upload.mjs")" = 201 ]; then pass "a private Composer package uploads to replica B"; else fail "private upload"; fi

mkdir -p "$work/php" && chmod 777 "$work/php"
cat > "$work/php/composer.json" <<EOF
{"repositories": [{"type": "composer", "url": "http://pratique-a:8484/composer"}, {"packagist.org": false}],
 "config": {"secure-http": false, "allow-plugins": false}}
EOF
composer() {
  docker run --rm --network "$NET" -v "$work/php:/app" -w /app -e COMPOSER_NO_INTERACTION=1 -e COMPOSER_ALLOW_SUPERUSER=1 \
    -e COMPOSER_AUTH="{\"http-basic\":{\"pratique-a:8484\":{\"username\":\"token\",\"password\":\"$READ\"}}}" \
    composer:2 "$@"
}
composer --version 2>/dev/null | head -1 | sed 's/^/      /'
if out=$(composer require --ignore-platform-reqs monolog/monolog 2>&1) && [ -f "$work/php/vendor/monolog/monolog/composer.json" ]; then pass "composer require installs monolog and its dependencies"; else fail "composer require" "$out"; fi
lockfield() { node -e "const l=JSON.parse(require('fs').readFileSync('$work/php/composer.lock'));console.log(l.packages.$1)"; }
n=$(lockfield "filter(p=>p.source).length")
urls=$(lockfield "filter(p=>!p.dist?.url?.startsWith('http://pratique-a:8484/composer/dists/')).length")
if [ "$n" = 0 ] && [ "$urls" = 0 ]; then pass "composer.lock has no Git sources, and every archive URL is Pratique's"; else fail "composer.lock points around Pratique" "$n sources, $urls other URLs"; fi
if out=$(docker run --rm -v "$work/php:/app" pratique:e2e lockcheck --registry http://pratique-a:8484 /app 2>&1); then pass "lockcheck accepts the real composer.lock"; else fail "lockcheck on a real composer.lock" "$out"; fi
if out=$(composer require --ignore-platform-reqs pratique-e2e/core:1.0.0 2>&1) && [ -f "$work/php/vendor/pratique-e2e/core/src/Core.php" ]; then pass "composer installs the private package uploaded to the other replica"; else fail "composer installs the private package" "$out"; fi
out=$(composer audit --format=json 2>&1); if echo "$out" | grep -q '"advisories"'; then pass "composer audit works through Pratique"; else fail "composer audit" "$out"; fi
rm -rf "$work/php/vendor" 2>/dev/null; docker run --rm -v "$work/php:/app" --entrypoint sh composer:2 -c 'rm -rf /app/vendor'
if out=$(composer install --ignore-platform-reqs 2>&1) && [ -f "$work/php/vendor/monolog/monolog/composer.json" ]; then pass "composer install works from the lockfile"; else fail "composer install from the lockfile" "$out"; fi
# Files are cached now, so metadata offers their pinned hash, and Composer verifies it on download.
docker run --rm -v "$work/php:/app" --entrypoint sh composer:2 -c 'rm -rf /app/vendor /app/composer.lock'
if out=$(composer update --ignore-platform-reqs --no-cache 2>&1) && [ -f "$work/php/vendor/monolog/monolog/composer.json" ]; then
  hashed=$(lockfield "filter(p=>p.dist?.shasum).length")
  if [ "$hashed" -gt 0 ]; then pass "Composer verifies Pratique's pinned hash on $hashed packages"; else fail "pinned hashes reach Composer" "no shasums in the lockfile"; fi
else
  fail "composer update with pinned hashes" "$out"
fi
docker run --rm -v "$work/php:/app" --entrypoint sh composer:2 -c 'chmod -R a+rwX /app' >/dev/null 2>&1
if out=$(composer require --ignore-platform-reqs 'composer/installers:^2.0' 2>&1); then
  pass "composer can install a plugin package while the rule is on warn"
else
  fail "composer installs a plugin package" "$out"
fi
docker run --rm -v "$work/php:/app" --entrypoint sh composer:2 -c 'chmod -R a+rwX /app' >/dev/null 2>&1

echo "--- Real npm client"
docker run --rm --network "$NET" node:24-alpine sh -c "
  mkdir /p && cd /p && npm init -y >/dev/null
  printf 'registry=http://pratique-b:8484/npm/\n//pratique-b:8484/npm/:_authToken=$READ\n' > .npmrc
  npm install --ignore-scripts --no-fund lodash chalk >/dev/null 2>&1 && test -d node_modules/lodash && test -d node_modules/chalk && grep -q pratique-b package-lock.json
" && pass "npm installs through replica B into shared storage" || fail "npm through replica B"

echo "--- Audit log"
cat > "$work/hammer.mjs" <<EOF
const urls = ['http://127.0.0.1:$A_PORT', 'http://127.0.0.1:$B_PORT'];
const hits = [];
for (let i = 0; i < 60; i++) {
  hits.push(fetch(urls[i % 2] + '/npm/lodash/-/lodash-4.17.21.tgz', {headers: {Authorization: 'Bearer $READ'}}).then(async (r) => { await r.arrayBuffer(); return r.status; }));
}
const codes = await Promise.all(hits);
console.log(codes.filter((c) => c === 200).length);
EOF
n=$(node "$work/hammer.mjs")
if [ "$n" = 60 ]; then pass "60 parallel downloads across both replicas succeed from S3"; else fail "parallel downloads" "$n of 60"; fi

verify() { docker run --rm --network "$NET" -e PRATIQUE_DATABASE_URL="$PG_URL" pratique:e2e verify-log --public-key "$AUDIT_PUB" "$@" 2>&1; }
if out=$(verify); then pass "the audit chain from both replicas verifies with the public key"; echo "$out" | head -1 | sed 's/^/      /'; else fail "audit chain verifies" "$out"; fi
HEAD=$(echo "$out" | sed -n 's/^Head: //p')
if out=$(verify --anchor "$HEAD"); then pass "the published head verifies as an anchor"; else fail "anchor verifies" "$out"; fi

sql() { docker exec pratique-e2e-pg psql -q -U postgres -d pratique -c "$1"; }
sql "UPDATE events SET actor='someone-else' WHERE id=(SELECT id FROM events WHERE action='cleared' ORDER BY id LIMIT 1)"
if out=$(verify); then fail "tampering in Postgres is detected" "$out"; elif echo "$out" | grep -q "was changed"; then pass "editing an event directly in Postgres is detected"; else fail "tampering detected for the right reason" "$out"; fi

echo "--- Background jobs"
leases=$(docker exec pratique-e2e-pg psql -At -U postgres -d pratique -c "SELECT count(*), count(DISTINCT holder) FROM leases WHERE name IN ('feed','recheck','daily') AND holder<>''")
holders=$(docker exec pratique-e2e-pg psql -At -U postgres -d pratique -c "SELECT count(*) FROM (SELECT name FROM leases GROUP BY name HAVING count(DISTINCT holder)=1) x")
if [ "$(echo "$leases" | cut -d'|' -f1)" = 3 ] && [ "$holders" -ge 3 ]; then pass "each background job has exactly one replica holding it"; else fail "job leases" "$leases"; fi
feeds=$(docker exec pratique-e2e-pg psql -At -U postgres -d pratique -c "SELECT count(*) FROM feed_cursor")
if [ "$feeds" = 6 ]; then pass "the OSV feed synced from the replica holding the lease"; else fail "feed synced" "$feeds of 6"; fi

echo "--- Failures"
serves() { node -e "fetch('http://127.0.0.1:$1/npm/chalk',{headers:{Authorization:'Bearer $READ'}}).then(r=>console.log(r.status)).catch(()=>console.log('refused'))"; }
docker restart pratique-e2e-pg >/dev/null
for _ in $(seq 60); do docker exec pratique-e2e-pg pg_isready -q -U postgres 2>/dev/null && break; pause 0.5; done
if node "$work/ready.mjs" "$A_PORT" && node "$work/ready.mjs" "$B_PORT"; then pass "both replicas are ready again after Postgres restarts"; else fail "ready after a Postgres restart" "$(docker logs pratique-a 2>&1 | tail -5)"; fi
a=$(serves "$A_PORT"); b=$(serves "$B_PORT")
if [ "$a" = 200 ] && [ "$b" = 200 ]; then pass "both replicas serve after Postgres restarts"; else fail "serving after a Postgres restart" "A $a, B $b"; fi

# A replica that crashed holding a lease: nothing releases it, so another takes the job when it expires.
sql "UPDATE leases SET holder='crashed-replica', expires_at=extract(epoch from now())::bigint+20 WHERE name='feed'"
taken=0
for _ in $(seq 100); do
  taken=$(docker exec pratique-e2e-pg psql -At -U postgres -d pratique -c "SELECT count(*) FROM leases WHERE name='feed' AND holder<>'crashed-replica' AND expires_at>extract(epoch from now())")
  [ "$taken" = 1 ] && break; pause 1
done
if [ "$taken" = 1 ]; then pass "a job whose holder crashed is taken over when its lease expires"; else fail "lease takeover" "$(docker exec pratique-e2e-pg psql -At -U postgres -d pratique -c "SELECT * FROM leases WHERE name='feed'")"; fi

docker kill pratique-a >/dev/null
code=$(serves "$B_PORT")
if [ "$code" = 200 ]; then pass "replica B keeps serving with replica A killed"; else fail "failover" "$code"; fi

echo
if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "All cluster checks passed"
