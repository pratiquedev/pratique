#!/usr/bin/env bash
# End-to-end check with real npm, pip and uv against the live registries and OSV.
# Install scripts stay disabled: this tests resolution and download, not package behaviour.
set -u
cd "$(dirname "$0")/.."
go build -o pratique ./cmd/pratique || exit 1

work=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT

ADMIN=e2e-admin-token-0123456789
fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "$2" | tail -5 | sed 's/^/      /'; fails=$((fails + 1)); }

start() { # port quarantine
  PRATIQUE_LISTEN=127.0.0.1:$1 PRATIQUE_DATA=$work/data-$1 PRATIQUE_QUARANTINE=$2 \
    PRATIQUE_ADMIN_TOKEN=$ADMIN PRATIQUE_RESERVED='@pratique-e2e/*,pratique-e2e-*,pratique-e2e/*' ./pratique >"$work/server-$1.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 50); do
    node -e "fetch('http://127.0.0.1:$1/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" && return
    sleep 0.2
  done
  echo "server on $1 did not start"; cat "$work/server-$1.log"; exit 1
}

# adm <base url> <path> <key=value>...: POST a form as the admin, and print the response body.
adm() {
  node -e "
const [base, path, ...kv] = process.argv.slice(1);
const body = new URLSearchParams(kv.map(p => { const i = p.indexOf('='); return [p.slice(0, i), p.slice(i + 1)]; }));
fetch(base + path, {method: 'POST', body, redirect: 'manual', headers: {Authorization: 'Basic ' + btoa('x:$ADMIN')}})
  .then(async r => { console.log(await r.text()); process.exit(r.status < 400 ? 0 : 1); });" "$@"
}

npmproj() { rm -rf "$work/$1"; mkdir -p "$work/$1"; cd "$work/$1"; npm init -y >/dev/null; }
installed() { node -p "require('$1/package.json').version"; }
back() { cd - >/dev/null; }

P=18484; R=http://127.0.0.1:$P
start $P 168h
NPM="npm --registry=$R/npm/ --ignore-scripts --no-audit --no-fund --cache=$work/npm-cache"

echo "--- npm"
npmproj a
if out=$($NPM install lodash @types/node 2>&1) && [ -d node_modules/@types/node ]; then pass "installs plain and scoped packages"; else fail "installs plain and scoped packages" "$out"; fi
if grep -q "127.0.0.1:$P/npm/lodash/-/" package-lock.json; then pass "lockfile records Pratique's URL"; else fail "lockfile records Pratique's URL"; fi
back

# Registries delete confirmed malware quickly, so a failed install alone proves nothing. These
# checks use packages still published, and require a refusal in the audit log.
refused() { sqlite3 "$work/data-$P/pratique.db" "SELECT count(*) FROM events WHERE action='refused' AND rule='malware' AND name='$1'"; }
# Only the settings on the Connect page: audit stays on, as in a real first install.
npmproj plain
if out=$(npm --registry="$R/npm/" --cache="$work/npm-cache-plain" --ignore-scripts install lodash 2>&1) && [ -d node_modules/lodash ]; then
  pass "default npm install with audit on"
  echo "$out" | sed 's/^/      /'
else
  fail "default npm install with audit on" "$out"
fi
back

npmproj b
if out=$($NPM install getcookies 2>&1); then
  fail "refuses known malware getcookies" "$out"
elif [ "$(refused getcookies)" -gt 0 ] && echo "$out" | grep -q pratique; then
  pass "refuses known malware getcookies, and npm shows the reason"
else
  fail "refuses known malware getcookies for the right reason" "$out"
fi
back

npmproj c
if out=$($NPM install lodash@4.17.21 2>&1); then
  rm -rf node_modules "$work/npm-cache"
  sed -i '' "s#http://127.0.0.1:$P/npm/#https://registry.npmjs.org/#g" package-lock.json
  count="SELECT count(*) FROM events WHERE action='cleared' AND name='lodash' AND version='4.17.21'"
  before=$(sqlite3 "$work/data-$P/pratique.db" "$count")
  out=$($NPM ci 2>&1); status=$?
  after=$(sqlite3 "$work/data-$P/pratique.db" "$count")
  if [ "$status" -eq 0 ] && [ "$after" -gt "$before" ]; then
    pass "a lockfile pointing at npmjs.org still downloads through Pratique"
  else
    fail "a lockfile pointing at npmjs.org still downloads through Pratique" "status=$status before=$before after=$after
$out"
  fi
else fail "setup for npmjs.org lockfile" "$out"; fi
back

# Hold the current latest by setting the window just past its age.
read -r latest hours <<<"$(node -e "
fetch('https://registry.npmjs.org/lodash').then(r=>r.json()).then(d=>{
  const l=d['dist-tags'].latest; console.log(l, Math.ceil((Date.now()-new Date(d.time[l]))/36e5)+1)})")"
H=18485; HR=http://127.0.0.1:$H
start $H "${hours}h"
HNPM="npm --registry=$HR/npm/ --ignore-scripts --no-audit --no-fund --cache=$work/npm-cache-held"
npmproj d
if out=$($HNPM install lodash 2>&1); then
  got=$(installed lodash)
  if [ "$got" != "$latest" ]; then pass "held latest ($latest) resolves to an older version ($got)"; else fail "held latest resolves older" "got $got"; fi
else fail "held latest resolves older" "$out"; fi
back
npmproj e
if out=$($HNPM install "lodash@$latest" 2>&1); then fail "explicit install of held $latest is refused" "$out"; else pass "explicit install of held $latest is refused"; fi
back
code=$(node -e "fetch('$HR/npm/lodash/-/lodash-$latest.tgz').then(r=>console.log(r.status))")
if [ "$code" = 403 ]; then pass "direct tarball URL of held version returns 403"; else fail "direct tarball URL returns 403" "got $code"; fi

# Setting a package's quarantine to 0 in the UI lets the held version straight through.
adm "$HR" /settings/quarantine eco=npm name=lodash value=0 unit=days >/dev/null || fail "admin UI saves a quarantine rule"
npmproj e2
if out=$(npm --registry="$HR/npm/" --cache="$work/npm-cache-rule" --ignore-scripts --no-audit --no-fund install lodash 2>&1) && [ "$(installed lodash)" = "$latest" ]; then
  pass "a per-package quarantine rule releases $latest"
else
  fail "a per-package quarantine rule releases $latest" "$out"
fi
back

echo "--- npm audit and lockfiles"
cd "$work/a"
out=$(npm audit --registry="$R/npm/" --json 2>&1)
if echo "$out" | grep -q '"vulnerabilities"' && ! echo "$out" | grep -qi "endpoint"; then pass "npm audit gets a real report through Pratique"; else fail "npm audit gets a real report" "$out"; fi
back
if out=$(./pratique lockcheck --registry "$R" "$work/a" 2>&1); then pass "lockcheck accepts a lockfile that uses Pratique"; else fail "lockcheck accepts a lockfile that uses Pratique" "$out"; fi
if out=$(./pratique lockcheck --registry "$R" "$work/c" 2>&1); then fail "lockcheck fails a lockfile that points at npmjs.org" "$out"; elif echo "$out" | grep -q registry.npmjs.org; then pass "lockcheck fails a lockfile that points at npmjs.org"; else fail "lockcheck names the bad source" "$out"; fi

echo "--- Private packages"
TOKEN=$(adm "$R" /tokens name=e2e publish=on expires_days=30 | grep -oE 'prq_[0-9a-f]{48}' | head -1)
if [ -n "$TOKEN" ]; then pass "admin UI creates a publish token"; else fail "admin UI creates a publish token"; fi
READ=$(adm "$R" /tokens name=e2e-read expires_days=30 | grep -oE 'prq_[0-9a-f]{48}' | head -1)

npmproj priv
node -e "const p=require('./package.json');p.name='@pratique-e2e/lib';p.version='1.0.0';require('fs').writeFileSync('package.json',JSON.stringify(p))"
echo "exports.ok = true" > index.js
printf '//127.0.0.1:%s/npm/:_authToken=%s\n' "$P" "$TOKEN" > .npmrc
if out=$(npm publish --registry="$R/npm/" --cache="$work/npm-cache-pub" 2>&1); then pass "npm publish works with a publish token"; else fail "npm publish works with a publish token" "$out"; fi
if out=$(npm publish --registry="$R/npm/" --cache="$work/npm-cache-pub" 2>&1); then fail "npm refuses to republish a version" "$out"; elif echo "$out" | grep -q "cannot publish over"; then pass "npm refuses to republish a version, using Pratique's metadata"; else fail "republish refused for the right reason" "$out"; fi
printf '//127.0.0.1:%s/npm/:_authToken=%s\n' "$P" "$READ" > .npmrc
node -e "const p=require('./package.json');p.version='1.0.1';require('fs').writeFileSync('package.json',JSON.stringify(p))"
if out=$(npm publish --registry="$R/npm/" --cache="$work/npm-cache-pub" 2>&1); then fail "a read token can't publish" "$out"; elif echo "$out" | grep -q E403; then pass "a read token can't publish (403)"; else fail "read token refused for the right reason" "$out"; fi
back
npmproj privuse
if out=$($NPM install @pratique-e2e/lib 2>&1) && [ "$(installed @pratique-e2e/lib)" = 1.0.0 ]; then pass "npm installs the private package back"; else fail "npm installs the private package back" "$out"; fi
back
npmproj shadow
node -e "const p=require('./package.json');p.name='lodash';p.version='99.0.0';require('fs').writeFileSync('package.json',JSON.stringify(p))"
printf '//127.0.0.1:%s/npm/:_authToken=%s\n' "$P" "$TOKEN" > .npmrc
if out=$(npm publish --registry="$R/npm/" --cache="$work/npm-cache-pub" 2>&1); then fail "a publish token can't shadow lodash" "$out"; elif echo "$out" | grep -q E403; then pass "a publish token can't shadow lodash (403)"; else fail "shadowing refused for the right reason" "$out"; fi
back

mkwheel() { # version
  python3 -I -c "
import sys, zipfile
v = sys.argv[1]; d = 'pratique_e2e_core-%s.dist-info' % v
with zipfile.ZipFile(sys.argv[2] + '/pratique_e2e_core-%s-py3-none-any.whl' % v, 'w') as z:
    z.writestr('pratique_e2e_core.py', 'ok = True\\n')
    z.writestr(d + '/METADATA', 'Metadata-Version: 2.1\\nName: pratique-e2e-core\\nVersion: %s\\n' % v)
    z.writestr(d + '/WHEEL', 'Wheel-Version: 1.0\\nGenerator: e2e\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n')
    z.writestr(d + '/RECORD', '')
" "$1" "$work"
}
mkwheel 1.0.0; mkwheel 1.0.1

echo "--- Python"
export UV_CACHE_DIR=$work/uv-cache UV_NO_CONFIG=1
uv venv -q --seed "$work/venv" || exit 1
if out=$(uv pip install -q --python "$work/venv/bin/python" --index-url "$R/pypi/simple/" requests 2>&1) && "$work/venv/bin/python" -c "import requests"; then pass "uv installs requests and its dependencies"; else fail "uv installs requests" "$out"; fi
if out=$(env -u UV_CACHE_DIR "$work/venv/bin/python" -m pip install -q --no-cache-dir --index-url "$R/pypi/simple/" --trusted-host 127.0.0.1 "idna" "six" 2>&1) && "$work/venv/bin/python" -c "import six"; then pass "pip installs through the simple index"; else fail "pip installs" "$out"; fi
# PyPI deletes malware outright, so no live malicious file exists to test against; unit tests cover
# Python malware records. This proves a real client is refused on the same path, via the admin UI.
adm "$R" /overrides eco=pypi name=tomli 'version=*' action=block "reason=e2e check" >/dev/null || fail "admin UI saves a block"
if out=$(uv pip install -q --python "$work/venv/bin/python" --index-url "$R/pypi/simple/" --no-deps tomli 2>&1); then
  fail "uv is refused a package blocked in the UI" "$out"
elif [ "$(sqlite3 "$work/data-$P/pratique.db" "SELECT count(*) FROM events WHERE action='refused' AND name='tomli'")" -gt 0 ]; then
  pass "uv is refused a package blocked in the UI"
else
  fail "uv is refused a package blocked in the UI, for the right reason" "$out"
fi

if out=$(uv publish --publish-url "$R/pypi/legacy/" --token "$TOKEN" "$work/pratique_e2e_core-1.0.0-py3-none-any.whl" 2>&1); then pass "uv publish works with a publish token"; else fail "uv publish works with a publish token" "$out"; fi
if out=$(uvx -q twine upload --non-interactive --repository-url "$R/pypi/legacy/" -u __token__ -p "$TOKEN" "$work/pratique_e2e_core-1.0.1-py3-none-any.whl" 2>&1); then pass "twine upload works with a publish token"; else fail "twine upload works with a publish token" "$out"; fi
if out=$(uv pip install -q --python "$work/venv/bin/python" --index-url "$R/pypi/simple/" pratique-e2e-core 2>&1) && "$work/venv/bin/python" -c "import pratique_e2e_core, importlib.metadata as m; assert m.version('pratique-e2e-core') == '1.0.1'"; then pass "uv installs the newest private package back"; else fail "uv installs the private package back" "$out"; fi

echo "--- Composer protocol (no client)"
if ! node scripts/e2e-composer.mjs "$R" "$ADMIN"; then fails=$((fails + 1)); fi

mkzip() { python3 -I -c "
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w') as z:
    z.writestr('pkg/composer.json', '{\"name\": \"pratique-e2e/core\", \"description\": \"e2e\", \"autoload\": {\"psr-4\": {\"E2e\\\\\\\\\": \"src/\"}}}')
    z.writestr('pkg/src/Core.php', '<?php namespace E2e; class Core {}')
" "$1"; }
mkzip "$work/core.zip"
cat > "$work/upload.mjs" <<UPLOAD
import { readFileSync } from 'node:fs';
const up = (tok, v) => fetch('$R/composer/upload?version=' + v, {method: 'PUT', body: readFileSync('$work/core.zip'), headers: {Authorization: 'Basic ' + btoa('token:' + tok)}}).then(r => r.status);
const read = await up('$READ', '1.0.0'), first = await up('$TOKEN', '1.0.0'), second = await up('$TOKEN', '1.0.0');
const meta = await (await fetch('$R/composer/p2/pratique-e2e/core.json')).json();
const v = meta.packages['pratique-e2e/core'][0];
const file = await fetch(v.dist.url);
const same = Buffer.from(await file.arrayBuffer()).equals(readFileSync('$work/core.zip'));
console.log(read, first, second, v.version, same);
UPLOAD
got=$(node "$work/upload.mjs")
if [ "$got" = "403 201 409 1.0.0 true" ]; then pass "private Composer upload: read token refused, published once, then immutable"; else fail "private Composer upload" "$got"; fi

echo "--- Composer client"
if command -v composer >/dev/null 2>&1; then
  mkdir -p "$work/php" && cd "$work/php"
  cat > composer.json <<COMPOSER
{"repositories": [{"type": "composer", "url": "$R/composer"}, {"packagist.org": false}],
 "config": {"secure-http": false, "preferred-install": "dist"}}
COMPOSER
  export COMPOSER_HOME="$work/composer-home" COMPOSER_CACHE_DIR="$work/composer-cache" COMPOSER_NO_INTERACTION=1
  if out=$(composer require monolog/monolog 2>&1) && [ -f vendor/monolog/monolog/composer.json ]; then pass "composer require installs monolog and its dependencies"; else fail "composer require" "$out"; fi
  if ! grep -q '"source"' composer.lock && ! grep -q 'github.com' <(grep '"url"' composer.lock); then pass "composer.lock has no Git source or GitHub URL"; else fail "composer.lock points around Pratique"; fi
  if out=$(composer require pratique-e2e/core:1.0.0 2>&1) && [ -f vendor/pratique-e2e/core/src/Core.php ]; then pass "composer installs the private package"; else fail "composer installs the private package" "$out"; fi
  if out=$(composer audit --format=json 2>&1); echo "$out" | grep -q '"advisories"'; then pass "composer audit works through Pratique"; else fail "composer audit" "$out"; fi
  rm -rf vendor "$COMPOSER_CACHE_DIR"
  if out=$(composer install 2>&1) && [ -f vendor/monolog/monolog/composer.json ]; then pass "composer install works from the lockfile"; else fail "composer install from the lockfile" "$out"; fi
  cd - >/dev/null
  if out=$(./pratique lockcheck --registry "$R" "$work/php" 2>&1); then pass "lockcheck accepts composer.lock"; else fail "lockcheck accepts composer.lock" "$out"; fi
else
  echo "SKIP  composer isn't installed, so the real client wasn't tested. Install it and rerun."
fi

echo "--- Threat feed"
n=$(sqlite3 "$work/data-$P/pratique.db" "SELECT count(*) FROM feed_cursor")
if [ "$n" = 3 ]; then pass "the live OSV change feed synced for all three registries"; else fail "the live OSV change feed synced" "$n of 3. $(tail -3 "$work/server-$P.log")"; fi

echo "--- Audit"
db=$work/data-$P/pratique.db
n=$(sqlite3 "$db" "SELECT count(*) FROM events WHERE action='cleared'")
if [ "$n" -gt 0 ]; then pass "audit log recorded $n cleared downloads"; else fail "audit log has cleared downloads"; fi
sqlite3 "$db" "SELECT action, count(*) FROM events GROUP BY action" | sed 's/^/      /'

echo
if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "All end-to-end checks passed"
