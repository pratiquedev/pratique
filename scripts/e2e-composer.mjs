#!/usr/bin/env node
// Checks Pratique's Composer protocol against live Packagist and GitHub, with no Composer client.
// This speaks the protocol the way Composer does, but doesn't replace running real Composer.
import { createHash } from 'node:crypto';

const [base, admin] = process.argv.slice(2);
let fails = 0;
const check = (ok, label, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`);
  if (!ok) {
    fails++;
    if (detail) console.log(`      ${detail}`);
  }
};
const get = (path) => fetch(base + path);
const adminForm = (path, fields) =>
  fetch(base + path, {
    method: 'POST', redirect: 'manual', body: new URLSearchParams(fields),
    headers: { Authorization: 'Basic ' + btoa('x:' + admin) },
  });

const root = await (await get('/composer/packages.json')).json();
check(root['metadata-url'] === `${base}/composer/p2/%package%.json`, 'packages.json points metadata at Pratique');

const r = await get('/composer/p2/monolog/monolog.json');
const doc = await r.json();
const versions = doc.packages?.['monolog/monolog'] ?? [];
check(r.ok && versions.length > 50, `monolog/monolog metadata has ${versions.length} versions`);
check(versions.every((v) => v.name === 'monolog/monolog' && v.require), 'every version is fully expanded');
check(doc.minified === undefined, 'the response is not marked as minified');
check(versions.every((v) => !('source' in v)), 'no version offers a Git source');
check(versions.every((v) => v.dist?.url?.startsWith(`${base}/composer/dists/`)), 'every archive URL points at Pratique');

const upstream = (await (await fetch('https://repo.packagist.org/p2/monolog/monolog.json')).json()).packages['monolog/monolog'];
const newest = upstream[0];
const ageMs = Date.now() - new Date(newest.time).getTime();
if (ageMs < 7 * 864e5) {
  check(!versions.some((v) => v.version === newest.version), `newest upstream ${newest.version} is held`);
} else {
  check(versions.some((v) => v.version === newest.version), `newest upstream ${newest.version} is past quarantine and offered`);
}

const pick = versions.find((v) => /^3\.\d+\.\d+$/.test(v.version)) ?? versions[0];
const dl = await fetch(pick.dist.url);
const bytes = Buffer.from(await dl.arrayBuffer());
check(dl.ok && bytes.subarray(0, 2).toString() === 'PK', `downloads a real zip for ${pick.version}, through GitHub's archive host`, `status ${dl.status}: ${bytes.subarray(0, 120)}`);

const after = (await (await get('/composer/p2/monolog/monolog.json')).json()).packages['monolog/monolog'].find((v) => v.version === pick.version);
const sha1 = createHash('sha1').update(bytes).digest('hex');
check(after.dist.shasum === sha1, 'metadata now pins the hash of that download', `${after.dist.shasum} vs ${sha1}`);

const again = Buffer.from(await (await fetch(pick.dist.url)).arrayBuffer());
check(again.equals(bytes), 'a second download is served identically from the cache');

const pluginName = 'composer/installers';
const plugin = (await (await get(`/composer/p2/${pluginName}.json`)).json()).packages[pluginName];
const pluginDl = await fetch(plugin.find((v) => /^v?2\.\d+\.\d+$/.test(v.version)).dist.url);
await pluginDl.arrayBuffer();
check(pluginDl.ok, 'a plugin downloads under the default warn rule');
const page = await fetch(`${base}/packages/composer/${pluginName}`, { headers: { Authorization: 'Basic ' + btoa('x:' + admin) } });
check((await page.text()).includes('Composer plugins:'), 'the package page flags it as a plugin');

await adminForm('/settings/rules', { code: 'composer-plugin', mode: 'block', param: '' });
// Every release is a plugin, including the oldest with the legacy composer-installer type.
const refused = await get(`/composer/p2/${pluginName}.json`);
const refusedBody = await refused.text();
check(refused.status === 403 && refusedBody.includes('no version of composer/installers'), 'switching the rule to block refuses every plugin version', `${refused.status} ${refusedBody.slice(0, 120)}`);
const blockedDl = await fetch(plugin.find((v) => /^v?2\.\d+\.\d+$/.test(v.version)).dist.url);
const blockedBody = await blockedDl.text();
check(blockedDl.status === 403 && blockedBody.includes('composer plugins'), 'and refuses a direct download of one, with the reason', `${blockedDl.status} ${blockedBody.slice(0, 120)}`);
await adminForm('/settings/rules', { code: 'composer-plugin', mode: 'warn', param: '' });

const missing = await get('/composer/p2/pratique-e2e/does-not-exist-anywhere.json');
check(missing.status === 404, 'a reserved name with nothing published is a 404, without asking upstream');

const adv = await fetch(`${base}/composer/api/security-advisories/`, {
  method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams([['packages[]', 'symfony/http-kernel'], ['packages[]', 'pratique-e2e/private']]),
});
const advBody = await adv.json();
check(adv.ok && Object.keys(advBody.advisories ?? {}).includes('symfony/http-kernel'), 'security advisories come back from Packagist');

process.exit(fails ? 1 : 0);
