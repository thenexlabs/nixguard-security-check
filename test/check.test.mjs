import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, test } from 'node:test';
import { isIgnored, main } from '../dist/main.js';
import { annotation, plain } from '../dist/report.js';

const HEAD = 'a'.repeat(40), TIP = 'b'.repeat(40), START = 'c'.repeat(40);
const KEY = 'AKIA' + 'ABCDEFGHIJKLMNOP'; // made up, and put together here so that no scanner reads it as one
const lock = version => JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version } } });
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

/** Runs the action on a made-up pull request. `osv`: the advisories for each package asked about, or null for "down". */
async function run({ files = [], contents = {}, inputs = {}, osv = () => [], event = { pull_request: { number: 7 } }, pull = {}, status = 200 }) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    const address = new URL(url);
    calls.push({ url: String(url), body: init?.body, auth: init?.headers?.Authorization });
    if (address.host === 'api.osv.dev') {
      if (osv === null) return new Response('', { status: 503 });
      if (address.pathname === '/v1/querybatch') return Response.json({ results: JSON.parse(init.body).queries.map(q => ({ vulns: osv(q).map(id => ({ id })) })) });
      return Response.json({ id: address.pathname.split('/').pop(), summary: 'Bad | [thing](https://evil.example)', database_specific: { severity: 'HIGH' }, affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ fixed: '4.17.21' }] }] }] });
    }
    assert.equal(address.host, 'api.github.com');
    if (status !== 200) return new Response('secret detail', { status });
    if (address.pathname.endsWith('/files')) return Response.json(files);
    if (address.pathname.includes('/compare/')) return Response.json({ merge_base_commit: { sha: START } });
    if (address.pathname.includes('/contents/')) {
      const text = contents[`${address.searchParams.get('ref')}:${decodeURIComponent(address.pathname.split('/contents/')[1])}`];
      return text === undefined ? new Response('', { status: 404 }) : new Response(text);
    }
    return Response.json({ head: { sha: HEAD }, base: { sha: TIP }, changed_files: files.length, ...pull });
  };
  const dir = mkdtempSync(join(tmpdir(), 'check-'));
  const paths = Object.fromEntries(['event', 'summary', 'output'].map(name => [name, join(dir, name)]));
  writeFileSync(paths.event, JSON.stringify(event));
  writeFileSync(paths.summary, ''); writeFileSync(paths.output, '');
  const printed = [];
  const code = await main({ GITHUB_REPOSITORY: 'acme/shop', GITHUB_EVENT_PATH: paths.event, GITHUB_STEP_SUMMARY: paths.summary, GITHUB_OUTPUT: paths.output, INPUT_TOKEN: 't0k', ...inputs }, line => printed.push(line));
  return { code, printed: printed.join('\n'), summary: readFileSync(paths.summary, 'utf8'), output: readFileSync(paths.output, 'utf8'), calls };
}
const added = (path, ...lines) => ({ filename: path, status: 'added', additions: lines.length, deletions: 0, patch: `@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}` });
const lockFile = { filename: 'package-lock.json', status: 'modified', additions: 1, deletions: 1, patch: '@@ -1 +1 @@\n+x' };
const upgraded = { files: [lockFile], contents: { [`${HEAD}:package-lock.json`]: lock('4.17.20'), [`${START}:package-lock.json`]: lock('4.17.19') } };

test('a clean pull request passes and says so', async () => {
  const r = await run({ files: [added('a.js', 'const a = 1;')] });
  assert.equal(r.code, 0);
  assert.match(r.summary, /No leaked keys/);
  assert.match(r.output, /findings=0\ncomplete=true/);
});

test('a leaked key stops the check, on its line, and its value is never shown', async () => {
  const r = await run({ files: [added('src/a.js', 'ok', `const k = "${KEY}";`)] });
  assert.equal(r.code, 1);
  assert.match(r.printed, /::error file=src\/a\.js,line=2,/);
  assert.ok(!(r.printed + r.summary + r.output).includes(KEY));
});

test('a vulnerable package the pull request adds stops the check, and OSV hears only its name and version', async () => {
  const r = await run({ ...upgraded, osv: () => ['GHSA-aaaa-bbbb-cccc'] });
  assert.equal(r.code, 1);
  assert.match(r.printed, /lodash 4\.17\.20 has a known vulnerability/);
  assert.match(r.printed, /4\.17\.21 or later/);
  const osv = r.calls.filter(c => c.url.includes('osv.dev'));
  assert.deepEqual(JSON.parse(osv[0].body), { queries: [{ package: { ecosystem: 'npm', name: 'lodash' }, version: '4.17.20' }] });
  assert.ok(osv.every(c => c.auth === undefined), 'the GitHub token goes to GitHub only');
});

test('a package that was there when the branch started is not this pull request', async () => {
  const r = await run({ ...upgraded, contents: { [`${HEAD}:package-lock.json`]: lock('4.17.20'), [`${START}:package-lock.json`]: lock('4.17.20') }, osv: () => ['GHSA-aaaa-bbbb-cccc'] });
  assert.equal(r.code, 0);
});

test('fail-on, ignore-advisories and ignore-paths', async () => {
  const osv = () => ['GHSA-aaaa-bbbb-cccc'];
  assert.equal((await run({ ...upgraded, osv, inputs: { 'INPUT_FAIL-ON': 'critical' } })).code, 0);
  assert.equal((await run({ ...upgraded, osv, inputs: { 'INPUT_FAIL-ON': 'never' } })).code, 0);
  assert.equal((await run({ ...upgraded, osv, inputs: { 'INPUT_IGNORE-ADVISORIES': 'GHSA-aaaa-bbbb-cccc' } })).code, 0);
  const left = await run({ files: [added('demo/a.js', KEY)], inputs: { 'INPUT_IGNORE-PATHS': './demo/' } });
  assert.equal(left.code, 0);
  assert.match(left.summary, /left out by ignore&#45;paths|left out by ignore-paths/);
  assert.equal((await run({ inputs: { 'INPUT_FAIL-ON': 'hihg' } })).code, 1);
  assert.ok(!isIgnored('demos/a.js', ['demo']) && !isIgnored('a.js', ['/']));
});

test('what could not be checked is said, never passed over', async () => {
  const down = await run({ ...upgraded, osv: null });
  assert.equal(down.code, 0);
  assert.match(down.printed, /::warning::The vulnerability database/);
  assert.match(down.output, /complete=false/);
  assert.doesNotMatch(down.summary, /No leaked keys and no packages/);
  assert.match((await run({ files: [added('a.js', 'x')], pull: { changed_files: 5000 } })).summary, /the rest were not checked/);
});

test('a check that could not run fails, without GitHub\'s own text', async () => {
  const r = await run({ status: 403 });
  assert.equal(r.code, 1);
  assert.match(r.printed, /pull-requests: read/);
  assert.doesNotMatch(r.printed, /secret detail/);
});

test('any other event checks nothing and says so', async () => {
  const r = await run({ event: { ref: 'refs/heads/main' } });
  assert.equal(r.code, 0);
  assert.match(r.printed, /Nothing was checked/);
  assert.equal(r.calls.length, 0);
});

test('names and advisory text cannot add a command, a link or a row', async () => {
  const line = annotation({ file: 'a,b:c\n::error::x', line: 1, severity: 'high', category: 'secrets', source: 'scan', title: 't', why: 'w\n::set-output::', suggestedFix: 'f' }, 'high');
  assert.equal(line.split('\n').length, 1);
  assert.match(line, /file=a%2Cb%3Ac%0A%3A%3Aerror/);
  assert.doesNotMatch(plain('| [x](https://evil.example) <img> @someone'), /[|[\]()<>@]/);
  const r = await run({ ...upgraded, osv: () => ['GHSA-aaaa-bbbb-cccc'] });
  assert.doesNotMatch(r.summary, /evil\.example\)|\(https:\/\/evil/);
});
