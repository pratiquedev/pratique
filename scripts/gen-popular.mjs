#!/usr/bin/env node
// Regenerates popular.txt, the list typosquat detection compares package names against.
// Run it now and then, and review the diff: a poisoned list could hide a typosquat.
import { writeFileSync } from 'node:fs';

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

const json = async (url) => {
  for (let attempt = 1; ; attempt++) {
    const r = await fetch(url);
    if (r.ok) return r.json();
    if (r.status !== 429 || attempt === 6) throw new Error(`${url} returned ${r.status}`);
    await sleep(attempt * 15000);
  }
};

const lines = new Set();

const pypi = await json('https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json');
for (const row of pypi.rows.slice(0, 1500)) {
  lines.add(`pypi ${row.project.toLowerCase().replace(/[-_.]+/g, '-')}`);
}

// npm has no official ranking, so this merges popularity-weighted searches across broad keywords.
for (const keyword of ['javascript', 'typescript', 'react', 'node', 'cli', 'test', 'webpack', 'eslint', 'util', 'http', 'babel', 'css', 'vue', 'build', 'logger', 'async']) {
  const r = await json(`https://registry.npmjs.org/-/v1/search?text=keywords:${keyword}&popularity=1.0&quality=0&maintenance=0&size=250`);
  for (const o of r.objects) lines.add(`npm ${o.package.name}`);
  await sleep(3000);
}

for (let page = 1; page <= 8; page++) {
  const r = await json(`https://packagist.org/explore/popular.json?per_page=100&page=${page}`);
  for (const p of r.packages) lines.add(`composer ${p.name.toLowerCase()}`);
}

writeFileSync(new URL('../internal/policy/popular.txt', import.meta.url), [...lines].sort().join('\n') + '\n');
console.log(`${lines.size} names written`);
