// Stubbed checks for the shim: runs fixtures/virtual-endpoint.js in a Node VM with
// Tyk's TykMakeHttpRequest/TykJsResponse faked, so no Gateway or Auth0 is needed.
// Usage: node test/shim.test.js [path/to/virtual-endpoint.js]
const fs = require('fs'), vm = require('vm'), assert = require('assert'), path = require('path');
const src = fs.readFileSync(process.argv[2] || path.join(__dirname, '..', 'fixtures', 'virtual-endpoint.js'), 'utf8');
function run(routes, iat = 'iat-secret') {
  const calls = [];
  const ctx = {
    log: () => {}, encodeURIComponent, JSON,
    TykJsResponse: (r) => r,
    TykMakeHttpRequest: (s) => { const q = JSON.parse(s); calls.push(q);
      for (const [k, fn] of routes) if ((q.Method + ' ' + q.Domain).startsWith(k)) return JSON.stringify(fn(q));
      throw new Error('unrouted ' + q.Method + ' ' + q.Domain); },
  };
  vm.createContext(ctx);
  vm.runInContext(src.replace(/YOUR_AUTH0_API_AUDIENCE/, 'https://api').replace(/"YOUR_INITIAL_ACCESS_TOKEN"/, JSON.stringify(iat)), ctx);
  return { ctx, calls };
}
const tok = ['POST https://YOUR_AUTH0_DOMAIN.auth0.com/oauth/token', () => ({ Code: 200, Body: '{"access_token":"m"}' })];
const mk = ['POST https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/clients', () => ({ Code: 201, Body: '{"client_id":"c1","client_secret":"s","name":"app"}' })];
const sess = { meta_data: {} };
const iatHdr = { Authorization: ['Bearer iat-secret'] };

// 1. register passes scopes, dedups, returns scope
let { ctx, calls } = run([tok, ['POST https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants', () => ({ Code: 201, Body: '{}' })], mk]);
let r = ctx.registerClientHandler({ Headers: iatHdr, Body: JSON.stringify({ client_name: 'app', grant_types: ['client_credentials'], scope: 'prod-a plan-gold prod-a' }) }, sess);
const g = JSON.parse(calls.find(c => c.Domain.endsWith('client-grants')).Body);
assert.deepStrictEqual(g.scope, ['prod-a', 'plan-gold']); assert.strictEqual(r.Code, 201);
assert.strictEqual(JSON.parse(r.Body).scope, 'prod-a plan-gold');

// 2. grant failure deletes client and errors
({ ctx, calls } = run([tok, ['POST https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants', () => ({ Code: 400, Body: 'bad scope' })], mk,
  ['DELETE https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/clients/c1', () => ({ Code: 204, Body: '' })]]));
r = ctx.registerClientHandler({ Headers: iatHdr, Body: JSON.stringify({ client_name: 'app', grant_types: ['client_credentials'], scope: 'x' }) }, sess);
assert.strictEqual(r.Code, 400); assert(calls.some(c => c.Method === 'DELETE'));

// 3. PUT patches existing grant
const rt = ctx.makeRegistrationToken('c1');
const getClientRoute = ['GET https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/clients/c1', () => ({ Code: 200, Body: '{"client_id":"c1","grant_types":["client_credentials"]}' })];
const put = (routes, body) => { const t = run(routes.concat([getClientRoute])); return [t.ctx.updateClientHandler({ URL: '/register/c1', Headers: { Authorization: ['Bearer ' + rt] }, Body: JSON.stringify(body) }, sess), t.calls]; };
const patchClient = ['PATCH https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/clients/c1', () => ({ Code: 200, Body: '{"client_id":"c1","grant_types":["client_credentials"]}' })];
let [r3, c3] = put([tok, patchClient, ['GET https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants?client_id=c1&audience=https%3A%2F%2Fapi', () => ({ Code: 200, Body: '[{"id":"g1"}]' })],
  ['PATCH https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants/g1', () => ({ Code: 200, Body: '{}' })]], { scope: 'prod-a prod-b plan-gold' });
assert.strictEqual(r3.Code, 200); assert.deepStrictEqual(JSON.parse(c3.at(-1).Body).scope, ['prod-a', 'prod-b', 'plan-gold']);

// 4. PUT creates missing grant
let [r4, c4] = put([tok, patchClient, ['GET https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants', () => ({ Code: 200, Body: '[]' })],
  ['POST https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants', () => ({ Code: 201, Body: '{}' })]], { scope: 'p' });
assert.strictEqual(r4.Code, 200); assert.strictEqual(c4.at(-1).Method, 'POST');

// 5. PUT without scope leaves grant alone
let [r5, c5] = put([tok, patchClient], { client_name: 'n' });
assert.strictEqual(r5.Code, 200); assert(!c5.some(c => c.Domain.includes('client-grants')));

// 6. scope-only PUT reads the client instead of an empty PATCH, then patches the grant
const getClient6 = ['GET https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/clients/c1', () => ({ Code: 200, Body: '{"client_id":"c1","grant_types":["client_credentials"]}' })];
let [r6, c6] = put([tok, getClient6, ['GET https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants', () => ({ Code: 200, Body: '[{"id":"g1"}]' })],
  ['PATCH https://YOUR_AUTH0_DOMAIN.auth0.com/api/v2/client-grants/g1', () => ({ Code: 200, Body: '{}' })]], { scope: 'a b' });
assert.strictEqual(r6.Code, 200); assert(!c6.some(c => c.Method === 'PATCH' && c.Domain.endsWith('/clients/c1')));
assert.deepStrictEqual(JSON.parse(c6.at(-1).Body).scope, ['a', 'b']);
// 7. register without or with a wrong initial access token is refused before any Auth0 call
for (const h of [{}, { Authorization: ['Bearer wrong'] }, { Authorization: ['Bearer iat-secre'] }]) {
  ({ ctx, calls } = run([]));
  r = ctx.registerClientHandler({ Headers: h, Body: JSON.stringify({ client_name: 'app' }) }, sess);
  assert.strictEqual(r.Code, 401); assert.strictEqual(calls.length, 0);
}

// 8. register fails closed while the token is unset or the placeholder
for (const v of ['', 'YOUR_INITIAL_ACCESS_TOKEN']) {
  ({ ctx, calls } = run([], v));
  r = ctx.registerClientHandler({ Headers: { Authorization: ['Bearer ' + v] }, Body: '{"client_name":"app"}' }, sess);
  assert.strictEqual(r.Code, 500); assert.strictEqual(calls.length, 0);
}

// 9. a wrong registration_access_token is still refused on PUT
({ ctx } = run([]));
r = ctx.updateClientHandler({ URL: '/register/c1', Headers: { Authorization: ['Bearer ' + rt.slice(0, -1) + 'x'] }, Body: '{}' }, sess);
assert.strictEqual(r.Code, 401);
console.log('all 9 checks passed');
