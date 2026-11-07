// Drives Pratique's sign-in through Keycloak's real pages, without a browser. See e2e-keycloak.sh.
const base = process.argv[2];
let fails = 0;
const check = (ok, what, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${!ok && detail ? `\n      ${String(detail).slice(0, 300)}` : ''}`);
  if (!ok) fails++;
};

const unescape = (s) => s.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#34;/g, '"').replace(/&#39;/g, "'").replace(/&#x3D;/gi, '=').replace(/&#43;/g, '+').replace(/&#x2B;/gi, '+');

// A browser: cookies per host, and forms it knows how to submit.
class Browser {
  jar = {};
  async fetch(url, init = {}) {
    const host = new URL(url).host;
    const cookie = Object.entries(this.jar[host] ?? {}).map(([k, v]) => `${k}=${v}`).join('; ');
    const headers = { ...(init.headers ?? {}), ...(cookie ? { Cookie: cookie } : {}) };
    const res = await fetch(url, { ...init, headers, redirect: 'manual' });
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq).trim();
      const expired = attrs.some((a) => /max-age=0/i.test(a) || /expires=thu, 01 jan 1970/i.test(a));
      this.jar[host] ??= {};
      if (expired || pair.slice(eq + 1) === '') delete this.jar[host][name];
      else this.jar[host][name] = pair.slice(eq + 1);
    }
    return res;
  }
  // Follows redirects and submits the login form and the SAML hand-off form, as a person's browser would.
  // alter lets a test act as an attacker in the middle, changing the SAML response just before it's sent.
  async walk(url, password, init = {}, alter = (fields) => fields) {
    let res = await this.fetch(url, init);
    let at = url;
    let saml = null;
    for (let i = 0; i < 20; i++) {
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        at = new URL(res.headers.get('location'), at).href;
        res = await this.fetch(at);
        continue;
      }
      const body = await res.text();
      const form = forms(body);
      const login = form.find((f) => f.id === 'kc-form-login');
      if (login && password !== undefined) {
        const fields = new URLSearchParams({ ...login.inputs, username: password.user, password: password.pass });
        const target = new URL(login.action, at).href;
        password = undefined; // submit once, so wrong credentials end on the error page
        res = await this.fetch(target, { method: 'POST', body: fields, headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
        at = target;
        continue;
      }
      const post = form.find((f) => 'SAMLResponse' in f.inputs || 'SAMLRequest' in f.inputs);
      if (post) {
        const target = new URL(post.action, at).href;
        const isResponse = 'SAMLResponse' in post.inputs;
        if (isResponse) saml = { target, fields: post.inputs };
        res = await this.fetch(target, { method: 'POST', body: new URLSearchParams(isResponse ? alter(post.inputs) : post.inputs), headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: new URL(at).origin } });
        at = target;
        continue;
      }
      return { status: res.status, at, body, saml };
    }
    throw new Error(`too many steps ending at ${at}`);
  }
  signIn(path, email, pass = `pw-${email}`, alter = undefined) {
    return this.walk(base + path, { user: email, pass }, {}, alter);
  }
  async code(path) {
    return (await this.fetch(base + path)).status;
  }
  async post(path, fields) {
    return this.fetch(base + path, { method: 'POST', body: new URLSearchParams(fields), headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: base } });
  }
}

function forms(html) {
  const out = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attr = (s, name) => unescape(s.match(new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, 'i'))?.[1] ?? '');
    const inputs = {};
    for (const i of m[2].matchAll(/<input\b([^>]*)>/gi)) {
      const name = attr(i[1], 'name');
      if (name) inputs[name] = attr(i[1], 'value');
    }
    out.push({ id: attr(m[1], 'id'), action: attr(m[1], 'action'), inputs });
  }
  return out;
}

const OIDC = '/auth/sso';
const SAML = '/auth/saml/start';

console.log('--- OIDC sign-in');
const dev = new Browser();
await dev.signIn(OIDC, 'dev@example.com');
check((await dev.code('/')) === 200, 'a developer on the allow list signs in');
check((await dev.code('/people')) === 403, 'a developer is a viewer, not an admin');

const boss = new Browser();
await boss.signIn(OIDC, 'boss@example.com');
check((await boss.code('/people')) === 200, 'someone in PRATIQUE_ADMINS is an admin');

const secOidc = new Browser();
await secOidc.signIn(OIDC, 'sec@example.com');
check((await secOidc.code('/')) === 200, 'someone in the admin group signs in over OIDC');
check((await secOidc.code('/people')) === 200, 'the admin group gives admin rights over OIDC');

const unverified = new Browser();
await unverified.signIn(OIDC, 'unverified@example.com');
check((await unverified.code('/')) !== 200, 'an unverified email is refused');

const outsider = new Browser();
await outsider.signIn(OIDC, 'outsider@other.example');
check((await outsider.code('/')) !== 200, 'an email outside the allow list is refused');

const wrong = new Browser();
await wrong.signIn(OIDC, 'dev@example.com', 'not-the-password');
check((await wrong.code('/')) !== 200, 'a wrong password gets no session');

console.log('--- OIDC forgery');
const forged = new Browser();
await forged.walk(`${base}/auth/callback?code=forged&state=forged`);
check((await forged.code('/')) !== 200, 'a callback with a made-up state gets no session');

const swapped = new Browser();
const start = await swapped.fetch(base + OIDC);
const authorize = new URL(start.headers.get('location'));
authorize.searchParams.set('state', 'swapped-by-an-attacker');
await swapped.walk(authorize.href, { user: 'dev@example.com', pass: 'pw-dev@example.com' });
check((await swapped.code('/')) !== 200, 'a sign-in with its state swapped gets no session');

console.log('--- Self-service tokens');
const made = await dev.post('/tokens', { name: 'laptop', expires_days: '90' });
const page = await made.text();
const token = page.match(/prq_[0-9a-f]+/)?.[0];
check(made.status === 200 && !!token, 'a developer creates their own token', `${made.status}`);
const dev2 = new Browser();
await dev2.signIn(OIDC, 'dev2@example.com');
const made2 = await (await dev2.post('/tokens', { name: 'desk', expires_days: '30' })).text();
const token2 = made2.match(/prq_[0-9a-f]+/)?.[0];
const tokensPage = async (b) => (await (await b.fetch(`${base}/tokens`)).text());
const mine = await tokensPage(dev);
check(mine.includes('laptop') && !mine.includes('desk'), "a developer sees their own tokens, not a colleague's");
const all = await tokensPage(boss);
check(all.includes('laptop') && all.includes('desk'), "an admin sees everyone's tokens");
check((await (await dev.post('/tokens', { name: 'p', expires_days: '30', publish: 'on' })).status) === 403, "a developer can't make a publish token");
check((await (await dev.post('/tokens', { name: 'b', expires_days: '30', kind: 'bot' })).status) === 403, "a developer can't make a bot token");

console.log('--- Tokens and ownership');
const report = (tok, project, packages = []) => fetch(`${base}/api/inventory`, { method: 'POST', headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ project, source: 'e2e', packages }) });
check((await report(token, 'dev/app', [{ registry: 'npm', name: 'lodash', version: '4.17.21' }])).status === 200, "a developer's token reports a project");
check((await report(token2, 'dev/app')).status === 403, "a colleague's token can't overwrite it");
check((await report('prq_not-a-real-token', 'dev/app')).status === 401, 'a made-up token is refused');
check((await fetch(`${base}/api/inventory`, { method: 'POST', body: '{}' })).status === 401, 'no token is refused');

console.log('--- Teams from groups');
await boss.post('/teams', { name: 'developers' });
const savedTeam = await boss.post('/teams/developers', { quarantine: 'inherit', groups: 'developers' });
check(savedTeam.status === 303, 'an admin maps the developers group to a team', `${savedTeam.status}`);
check((await tokensPage(dev)).includes('in team developers'), 'a developer sees the team their group put them in');
const secToken = (await (await secOidc.post('/tokens', { name: 'sec', expires_days: '30' })).text()).match(/prq_[0-9a-f]+/)?.[0];
check((await report(token, 'team/app', [{ registry: 'npm', name: 'lodash', version: '4.17.21' }])).status === 200, 'an existing token joins the team, and reports for it');
check((await report(token2, 'team/app')).status === 200, 'a teammate can report the same project, with no admin involved');
check((await report(secToken, 'team/app')).status === 403, 'someone outside the group is refused');
check((await report(token2, 'dev/app')).status === 403, 'a name someone owns personally stays theirs until their token next reports it');
check((await report(token, 'dev/app', [{ registry: 'npm', name: 'lodash', version: '4.17.21' }])).status === 200, "the owner's next report moves the name to the team");
check((await report(token2, 'dev/app')).status === 200, 'then a teammate can report it too');
const notMine = await dev.post('/tokens', { name: 'x', expires_days: '30', team: 'someone-elses' });
check(notMine.status === 403, "a developer can't put a token in a team they aren't in", `${notMine.status}`);

console.log('--- Sign-out');
await dev2.post('/logout', {});
check((await dev2.code('/')) !== 200, 'signing out ends the session');

console.log('--- SAML sign-in');
const samlDev = new Browser();
const samlDevRun = await samlDev.signIn(SAML, 'dev@example.com');
check((await samlDev.code('/')) === 200, 'a developer signs in over SAML', samlDevRun.body.slice(0, 200));
check((await samlDev.code('/people')) === 403, 'a developer is a viewer over SAML');

const samlSec = new Browser();
const samlSecRun = await samlSec.signIn(SAML, 'sec@example.com');
check((await samlSec.code('/')) === 200, 'someone in the admin group signs in over SAML');
check((await samlSec.code('/people')) === 200, 'the admin group gives admin rights over SAML');

const samlOutsider = new Browser();
await samlOutsider.signIn(SAML, 'outsider@other.example');
check((await samlOutsider.code('/')) !== 200, 'an email outside the allow list is refused over SAML');

console.log('--- SAML forgery');
// Pratique first checks that a response belongs to a sign-in in progress. So each attack below starts a real
// sign-in and changes the response in flight, which is what gets it as far as the signature check. Apart from
// the attack, these are the same steps as the successful sign-ins above.
const xmlOf = (fields) => Buffer.from(fields.SAMLResponse, 'base64').toString();
const withXml = (fields, xml) => ({ ...fields, SAMLResponse: Buffer.from(xml).toString('base64') });
const captured = samlSecRun.saml;
check(!!captured && xmlOf(captured.fields).includes('sec@example.com'), 'a real SAML response was captured, naming its user');

let edited = false;
const impostor = new Browser();
await impostor.signIn(SAML, 'dev@example.com', undefined, (fields) => {
  const xml = xmlOf(fields);
  edited = xml.includes('dev@example.com');
  return withXml(fields, xml.replaceAll('dev@example.com', 'boss@example.com'));
});
check(edited, 'the attack changed who the response names');
check((await impostor.code('/')) !== 200, 'a response edited in flight to name an admin gets no session');

let stripped = false;
const unsigned = new Browser();
await unsigned.signIn(SAML, 'dev@example.com', undefined, (fields) => {
  const xml = xmlOf(fields);
  const bare = xml.replace(/<(\w+:)?Signature\b[\s\S]*?<\/(\w+:)?Signature>/g, '');
  stripped = bare !== xml;
  return withXml(fields, bare);
});
check(stripped, 'the attack removed the signature');
check((await unsigned.code('/')) !== 200, 'a response with its signature removed gets no session');

const reused = new Browser();
await reused.signIn(SAML, 'dev@example.com', undefined, (fields) => ({ ...fields, SAMLResponse: captured.fields.SAMLResponse }));
check((await reused.code('/')) !== 200, "another person's old response, used in a new sign-in, gets no session");

const again = new Browser();
await again.fetch(captured.target, { method: 'POST', body: new URLSearchParams(captured.fields), headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: new URL(base).origin } });
check((await again.code('/')) !== 200, 'sending a used response again gets no session');

// Without this, a rate limit tripped by the attacks above would make them all look refused.
const stillWorks = new Browser();
await stillWorks.signIn(SAML, 'dev@example.com');
check((await stillWorks.code('/')) === 200, 'a normal SAML sign-in still works after the attacks');

console.log();
if (fails > 0) {
  console.log(`${fails} check(s) failed`);
  process.exit(1);
}
console.log('All identity provider checks passed');
