import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, test } from 'node:test';
import { isIgnored, main } from '../dist/main.js';
import { annotation, plain } from '../dist/report.js';
import { compareVersions, cvss3, dependencyFinding, parseDependencies, readOsvVuln, secretOnLine } from '../dist/scan.js';

const HEAD = 'a'.repeat(40), TIP = 'b'.repeat(40), START = 'c'.repeat(40);
const KEY = 'AKIA' + 'ABCDEFGHIJKLMNOP'; // made up, and put together here so that no scanner reads it as one
const lock = version => JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version } } });
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

/** Runs the action on a made-up pull request. `osv`: the advisories for each package asked about, or null for "down". */
async function run({ files = [], contents = {}, inputs = {}, osv = () => [], records = {}, page, event = { pull_request: { number: 7 } }, pull = {}, status = 200 }) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    const address = new URL(url);
    calls.push({ url: String(url), body: init?.body, auth: init?.headers?.Authorization });
    if (address.host === 'api.osv.dev') {
      if (osv === null) return new Response('', { status: 503 });
      if (address.pathname === '/v1/querybatch') {
        const { queries } = JSON.parse(init.body);
        if (queries.some(q => q.version === 'refuse')) return new Response('', { status: 400 });
        return Response.json({ results: queries.map(q => (page && !q.page_token ? { next_page_token: 'more' } : { vulns: osv(q).map(id => ({ id })) })) });
      }
      const known = records[address.pathname.split('/').pop()];
      if (known) return Response.json(known);
      return Response.json({ id: address.pathname.split('/').pop(), summary: 'Bad | [thing](https://evil.example)', database_specific: { severity: 'HIGH' }, affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ fixed: '4.17.21' }] }] }] });
    }
    assert.equal(address.host, 'api.github.com');
    if (status !== 200) return new Response('secret detail', { status });
    if (address.pathname.endsWith('/files')) return Response.json(files);
    if (address.pathname.includes('/compare/')) return Response.json({ merge_base_commit: { sha: START } });
    if (address.pathname.includes('/contents/')) {
      const text = contents[`${address.searchParams.get('ref')}:${decodeURIComponent(address.pathname.split('/contents/')[1])}`];
      return text === undefined ? new Response('', { status: 404 }) : new Response(text); // text or bytes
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
  assert.match(left.summary, /1 changed file is left out by the ignore-paths setting/);
  assert.match(left.output, /complete=true/);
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

// What a review by someone else found, 2026-12-31: ways to pass that should not.
const readAt = (path, before, after) => ({ [`${START}:${path}`]: before, [`${HEAD}:${path}`]: after });
const noDiff = (path, status = 'modified', more = {}) => ({ filename: path, status, additions: 0, deletions: 0, ...more });

test('many small findings do not hide a serious one', async () => {
  const small = Array.from({ length: 300 }, (_, i) => `const k${i} = "sk_test_${'a1'.repeat(10)}";`);
  const r = await run({ files: [added('a.js', ...small), added('z.js', KEY)] });
  assert.equal(r.code, 1);
  assert.match(r.printed, /::error file=z\.js/);
  assert.match(r.output, /findings=301/);
});

test('a key in a file GitHub shows no diff for is found: a NUL byte, UTF-16, a binary name, a rename', async () => {
  const line = `k="${KEY}"`;
  for (const [file, contents] of [
    [noDiff('c.js'), readAt('c.js', 'a', `/*\0*/ ${line}`)],
    [noDiff('.env'), readAt('.env', 'a', Buffer.from(`\ufeff${line}\r\n`, 'utf16le'))],
    [noDiff('c.pdf', 'added'), readAt('c.pdf', undefined, line)],
    [noDiff('new.js', 'renamed', { previous_filename: 'old.js' }), { [`${START}:old.js`]: 'a', [`${HEAD}:new.js`]: line }],
  ]) {
    const r = await run({ files: [file], contents });
    assert.equal(r.code, 1, file.filename);
    assert.ok(!r.printed.includes(KEY));
  }
  const same = await run({ files: [noDiff('new.js', 'renamed', { previous_filename: 'old.js' })], contents: { [`${START}:old.js`]: line, [`${HEAD}:new.js`]: line } });
  assert.equal(same.code, 0, 'a plain rename adds nothing');
});

test('how serious: malware, CVSS, no rating, a rated twin, and a notice', async () => {
  const code = async records => (await run({ ...upgraded, osv: () => Object.keys(records), records })).code;
  const affected = [{ package: { name: 'lodash' } }];
  assert.equal(await code({ 'MAL-2024-1': { id: 'MAL-2024-1', affected } }), 1);
  assert.equal(await code({ 'X-1': { id: 'X-1', affected, severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] } }), 1);
  assert.equal(await code({ 'X-1': { id: 'X-1', affected, severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N' }] } }), 0);
  assert.equal(await code({ 'X-1': { id: 'X-1', affected } }), 1);
  assert.equal(await code({ 'X-1': { id: 'X-1', affected, aliases: ['Y-1'] }, 'Y-1': { id: 'Y-1', affected, database_specific: { severity: 'LOW' } } }), 0);
  assert.equal(await code({ 'X-1': { id: 'X-1', affected: [{ package: { name: 'lodash' }, database_specific: { informational: 'unmaintained' } }] } }), 0);
  assert.deepEqual(['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'].map(v => cvss3(`CVSS:3.1/${v}`)), [9.8, 6.1, 9.9, 0]);
});

test('a package under another name is looked up as what it is', () => {
  const names = (path, text) => parseDependencies(path, text).map(p => `${p.name}@${p.version}`);
  assert.deepEqual(names('package-lock.json', '{"packages":{"node_modules/safe":{"name":"lodash","version":"4.17.0"}}}'), ['lodash@4.17.0']);
  assert.deepEqual(names('package-lock.json', '{"dependencies":{"safe":{"version":"npm:lodash@4.17.0"}}}'), ['lodash@4.17.0']);
  assert.deepEqual(names('yarn.lock', '"safe@npm:lodash@4.17.0":\n  version "4.17.0"\n\n"@a/b@^1.0.0", "@a/b@^1.1.0":\n  version "1.1.0"\n'), ['lodash@4.17.0', '@a/b@1.1.0']);
  assert.deepEqual(names('yarn.lock', '__metadata:\n  version: 8\n\n"safe@npm:lodash@^4.17.0":\n  version: 4.17.0\n  resolution: "lodash@npm:4.17.0"\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n'), ['lodash@4.17.0']);
  assert.deepEqual(names('go.mod', 'module m\nrequire (\n\ta.com/b v1.0.0\n\ta.com/c v1.0.0 // indirect\n\ta.com/d v2.0.0+incompatible\n)\nreplace a.com/b => github.com/gin-gonic/gin v1.6.0\nreplace a.com/c => ../c\n'), ['github.com/gin-gonic/gin@1.6.0', 'a.com/d@2.0.0']);
});

test('lock files written another way are read, and what names no exact version is said', async () => {
  const names = (path, text) => { const missed = []; return [parseDependencies(path, text, m => missed.push(m)).map(p => `${p.name}@${p.version}`), missed.length]; };
  assert.deepEqual(names('poetry.lock', "[[package]] # x\nname = 'django'\nversion = '2.0'\n"), [['django@2.0'], 0]);
  assert.deepEqual(names('Cargo.lock', '[[package]] # x\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "own"\nversion = "0.1.0"\n'), [['a@1.0.0'], 0]);
  assert.deepEqual(names('pnpm-lock.yaml', "lockfileVersion: '9.0'\n\n\"packages\":\n\n    '@a/b@1.0.0':\n        resolution: {integrity: x}\n\n    lodash@4.17.0: {}\n"), [['@a/b@1.0.0', 'lodash@4.17.0'], 0]);
  assert.deepEqual(names('yarn.lock', '<html>not a lock'), [[], 1]);
  assert.deepEqual(names('requirements.txt', '# c\n-r requirements-base.txt\n-r base.txt\n--index-url https://pypi.org/simple\ndjango \\\n  ==2.0 \\\n  --hash=sha256:aa\njinja2>=2,==2.0\nuvicorn[standard]==0.1 ; python_version > "3"\nflask>=0.1,<0.5\nrequests\nx==1.*\nepoch==1!2.0\n'), [['django@2.0', 'jinja2@2.0', 'uvicorn@0.1', 'epoch@1!2.0'], 4]);
  const r = await run({ files: [{ filename: 'requirements.txt', status: 'modified', additions: 1, deletions: 0, patch: '@@ -1 +1,2 @@\n+x' }], contents: readAt('requirements.txt', 'old>=1\n', 'old>=1\nflask>=0.1\n') });
  assert.match(r.printed, /::warning::requirements\.txt: 1 added entry names no exact version .*the first on line 2\./);
});

test('a renamed file, more than one page, a refused name and more than 40 advisories', async () => {
  const vulnerable = q => (q.package.name === 'django' ? ['GHSA-1'] : []);
  const records = { 'GHSA-1': { id: 'GHSA-1', database_specific: { severity: 'CRITICAL' } } };
  const renamed = await run({ files: [noDiff('requirements.txt', 'renamed', { previous_filename: 'docs/old.txt' })], contents: { [`${START}:docs/old.txt`]: 'Django==2.0', [`${HEAD}:requirements.txt`]: 'Django==2.0' }, osv: vulnerable, records });
  assert.equal(renamed.code, 1);
  const file = { filename: 'requirements.txt', status: 'added', additions: 1, deletions: 0, patch: '@@ -0,0 +1 @@\n+x' };
  assert.equal((await run({ files: [file], contents: readAt('requirements.txt', undefined, 'Django==2.0'), osv: vulnerable, records, page: true })).code, 1);
  const refused = await run({ files: [file], contents: readAt('requirements.txt', undefined, 'a==1\nodd===refuse\nb==1\nDjango==2.0'), osv: vulnerable, records });
  assert.equal(refused.code, 1);
  assert.match(refused.printed, /could not look up 1 added package, such as odd refuse/);
  const many = Object.fromEntries(Array.from({ length: 41 }, (_, i) => [`V-${i}`, { id: `V-${i}`, database_specific: { severity: i === 40 ? 'CRITICAL' : 'LOW' } }]));
  assert.equal((await run({ files: [file], contents: readAt('requirements.txt', undefined, Array.from({ length: 41 }, (_, i) => `p${i}==1`).join('\n')), osv: q => [`V-${q.package.name.slice(1)}`], records: many })).code, 1);
});

test('the advice names one version that is free of all of them', async () => {
  const affected = events => [{ package: { name: 'lodash' }, ranges: [{ type: 'GIT', events: [{ fixed: 'abcdef0123' }] }, { type: 'SEMVER', events }] }];
  const high = { database_specific: { severity: 'HIGH' } };
  const r = await run({ ...upgraded, osv: () => ['A-1', 'B-1'], records: { 'A-1': { id: 'A-1', ...high, affected: affected([{ introduced: '0' }, { fixed: '3.0.1' }, { introduced: '4.0.0' }, { fixed: '4.17.21' }]) }, 'B-1': { id: 'B-1', ...high, affected: affected([{ introduced: '4.0.0' }, { fixed: '4.17.23' }]) } } });
  assert.match(r.printed, /has 2 known vulnerabilities/);
  assert.match(r.printed, /Upgrade lodash to 4\.17\.23 or later\./);
  const twins = await run({ ...upgraded, osv: () => ['A-1', 'P-1'], records: { 'A-1': { id: 'A-1', ...high, aliases: ['CVE-1'] }, 'P-1': { id: 'P-1', aliases: ['CVE-1'], affected: affected([{ fixed: '4.17.21' }]) } } });
  assert.match(twins.printed, /has a known vulnerability.*Upgrade lodash to 4\.17\.21 or later\./, 'one vulnerability in two databases is one');
  assert.equal((await run({ ...upgraded, osv: () => ['A-1'], records: { 'A-1': { id: 'A-1', ...high, aliases: ['CVE-1'] } }, inputs: { 'INPUT_IGNORE-ADVISORIES': 'cve-1' } })).code, 0);
});

test('keys by their right names, and what only looks like one', () => {
  const name = text => secretOnLine('a.js', text)?.name;
  const mixed = 'aB3'.repeat(16);
  assert.equal(name(`x = "sk-ant-api03-${mixed}"`), 'An Anthropic API key');
  assert.equal(name(`x = "sk-${'proj-'}${mixed}"`), 'An OpenAI API key');
  assert.equal(name('-----BEGIN PGP PRIVATE KEY ' + 'BLOCK-----'), 'A private key');
  assert.equal(name('url: postgres://postgres:' + 'postgres@localhost:5432/test'), undefined);
  assert.equal(name('url: postgres://app:' + 'hunter2x@db.example.net/test'), 'A database URL with a password');
  assert.equal(name('SLACK=xoxb-' + 'your-bot-token'), undefined);
  assert.equal(name('SLACK=xoxb-' + '123456789012-' + mixed), 'A Slack token');
  assert.equal(name('class="sk-' + 'some-very-long-kebab-case-class-name-that-goes-on-and-on"'), undefined);
});

test('fail-if-incomplete, and the start file runs through a link', async () => {
  assert.equal((await run({ ...upgraded, osv: null, inputs: { 'INPUT_FAIL-IF-INCOMPLETE': 'true' } })).code, 1);
  const dir = mkdtempSync(join(tmpdir(), 'link-'));
  symlinkSync(process.cwd(), join(dir, 'action'));
  const r = spawnSync(process.execPath, [join(dir, 'action/dist/index.js')], { env: {}, encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stdout, /No GitHub token/);
});

test('an entry that cannot be looked up is named by its line, so a password in its address is never printed', async () => {
  const password = 'pass' + 'Word1234';
  const text = `requests==2.32.0\nprivate @ git+https://user:${password}@git.example.com/private.git\n`;
  const result = await run({ files: [{ filename: 'requirements.txt', status: 'added', patch: '@@ -0,0 +1 @@\n+requests==2.32.0' }], contents: { [`${HEAD}:requirements.txt`]: text } });
  assert.match(result.printed, /requirements\.txt: 1 added entry names no exact version this check can look up, the first on line 2\./);
  assert.ok(!result.printed.includes(password));
  assert.ok(!result.calls.some(call => String(call.body).includes(password)));
});

test('versions are put in the order of their ecosystem', () => {
  for (const [ecosystem, ...order] of [
    ['npm', '1.0.0-1', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-post.1', '1.0.0-rc.1', '1.0.0', '1.0.9', '1.0.21', '2.0.0'],
    ['npm', '1.0.0-alpha0', '1.0.0-alpha10', '1.0.0-alpha9', '1.0.0'],
    ['npm', '1.0.0-A', '1.0.0-B', '1.0.0-a', '1.0.0'],
    ['NuGet', '1.0.0-A', '1.0.0-a.1', '1.0.0-B', '1.0.0'],
    ['RubyGems', '1.0.a.b', '1.0.a.0.b', '1.0.a', '1.0.a.1', '1.0-1', '1.0'],
    ['RubyGems', '1.0.0.alpha9', '1.0.0.alpha10', '1.0.0.rc1', '1.0.0'],
    ['Go', '0.0.0-20210101000000-abcdef', '0.0.0-20220101000000-012345', '0.1.0'],
    ['PyPI', '2.0.dev1', '2.0a1', '2.0b1', '2.0rc1', '2.0', '2.0-1', '2.0.post2', '2.0.1', '1!1.0'],
    ['PyPI', '1.0rc0.dev1', '1.0rc', '1.0rc1', '1.0'],
    ['Maven', '1.0-beta1', '1.0-m2', '1.0-rc1-SNAPSHOT', '1.0-rc1', '1.0-SNAPSHOT', '1.0', '1.0-sp1', '1.0-foo', '1.0-1', '1.0.1', '1.1'],
    ['Maven', '1.0-alpha-0-alpha', '1.0-alpha-0-beta', '1.0-alpha', '1.0-alpha-1'],
    ['Maven', '31.1', '31.1-android', '31.1-jre', '32.0-android'],
    ['Packagist', '1.0.0-beta1', '1.0.0-RC1', '1.0.0', '1.0.0-p1', '1.0.1'],
  ]) {
    for (let i = 0; i + 1 < order.length; i++) assert.ok(compareVersions(ecosystem, order[i], order[i + 1]) < 0 && compareVersions(ecosystem, order[i + 1], order[i]) > 0, `${ecosystem}: ${order[i]} is before ${order[i + 1]}`);
  }
  assert.equal(compareVersions('Go', 'v1.0', '1.0.0+build'), 0);
  assert.equal(compareVersions('PyPI', '1.0-1', '1.0.post1'), 0);
  assert.equal(compareVersions('Maven', '1.0.final', '1.0'), 0);
  for (const [a, b] of [['1.0rc', '1.0rc0'], ['1.0.rc-1', '1.0rc1']]) assert.equal(compareVersions('PyPI', a, b), 0);
  const advice = (ecosystem, version, ...fixed) => dependencyFinding('a', 1, { ecosystem, name: 'x', version }, fixed.map((f, i) => ({ id: `A-${i}`, aliases: [], severity: 'high', fixed: f }))).suggestedFix;
  assert.equal(advice('PyPI', '1.2.3', ['1.2.3.post1']), 'Upgrade x to 1.2.3.post1 or later.');
  assert.equal(advice('npm', '1.0.0-alpha', ['1.0.0'], ['1.0.0-post.1']), 'Upgrade x to 1.0.0 or later.');
  assert.match(advice('PyPI', '3.0', ['2.0.1']), /^Fixed versions listed: 2\.0\.1\./);
  assert.match(advice('PyPI', '3.0', []), /^No fixed version is listed/);
});

test('the advice never names a version that one of them still affects', () => {
  const pkg = { ecosystem: 'npm', name: 'x', version: '1.2.8' };
  const advice = (...lists) => dependencyFinding('a', 1, pkg, lists.map((events, i) => readOsvVuln({ id: `A-${i}`, affected: [{ package: { name: 'x' }, ranges: [{ type: 'SEMVER', events }] }] }, pkg))).suggestedFix;
  const twoLines = [{ introduced: '2.0.0' }, { fixed: '2.0.5' }, { introduced: '0' }, { fixed: '1.2.9' }]; // events can come in any order
  assert.equal(advice(twoLines), 'Upgrade x to 1.2.9.', 'not "or later": 2.0.0 is affected');
  assert.equal(advice(twoLines, [{ introduced: '0' }, { fixed: '2.0.3' }]), 'Upgrade x to 2.0.5 or later.', '2.0.3 still has the first one');
  assert.equal(advice([{ introduced: '0' }, { fixed: '1.3.0' }, { introduced: '1.4.0' }], [{ introduced: '0' }, { fixed: '1.5.0' }]), 'Fixed versions listed: 1.3.0, 1.5.0. Check which one is right for you.');
  assert.equal(advice([{ introduced: '0' }, { fixed: '1.3.0' }], [{ introduced: '0' }, { last_affected: '1.2.8' }]), 'Upgrade x to 1.3.0 or later. 1 of them has no fixed version listed.');
});
