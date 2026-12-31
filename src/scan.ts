// Two checks that need no account: known credential formats in the lines a pull request adds, and the packages it adds
// or upgrades in a lock file. No network here. A secret's value is never put in a finding, and text from the
// vulnerability database is treated as untrusted: cut to length and shown as plain text.

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export interface ScanFinding {
  file: string; line: number; severity: Severity; category: 'secrets' | 'dependency';
  title: string; why: string; suggestedFix: string; source: 'scan';
}

// --- 1. Secrets ---
type SecretRule = { name: string; pattern: RegExp; severity: Severity };
const LOCAL_DB_EXAMPLE = /^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:/@'"]+:password@(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/;
const SECRET_RULES: SecretRule[] = [
  { name: 'A private key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, severity: 'critical' },
  { name: 'An AWS access key', pattern: /\b(?!AKIAIOSFODNN7EXAMPLE\b)(?:AKIA|ASIA)[0-9A-Z]{16}\b/, severity: 'critical' },
  { name: 'A GitHub token', pattern: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/, severity: 'critical' },
  { name: 'A NixGuard key', pattern: /\bng[adkrs]_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/, severity: 'critical' },
  { name: 'A Stripe live key', pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/, severity: 'critical' },
  { name: 'An OpenAI API key', pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b/, severity: 'critical' },
  { name: 'An Anthropic API key', pattern: /\bsk-ant-[A-Za-z0-9_-]{40,}\b/, severity: 'critical' },
  { name: 'A Slack token', pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}/, severity: 'high' },
  { name: 'A Slack webhook URL', pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{20,}/, severity: 'high' },
  { name: 'A Google API key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/, severity: 'high' },
  { name: 'A database URL with a password', pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:/@'"]+:[^\s@'"$<{]{3,}@[^\s'"]+/g, severity: 'high' },
  { name: 'A Stripe test key', pattern: /\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b/, severity: 'low' },
  { name: 'A JSON Web Token', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, severity: 'medium' },
];
// password = "value" style assignments. Placeholders and references to the environment are not secrets.
const ASSIGNED = /\b[A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)[A-Za-z0-9_]*["']?\s*[:=]\s*(["'])([^"'\s]{8,})\1/gi;
const PLACEHOLDER = /^(?:x+|\*+|\.+|changeme|change-me|password|secret|example|placeholder|your[-_a-z]*|your[_-]password\d+|password_confirmation|<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|.*(?:example|placeholder|dummy|redacted|xxxx).*)$/i;
// A whole shell or PHP variable: $NPM_TOKEN, $db_password. Any other value that starts with $ may be a real password.
const VARIABLE = /^\$(?:[A-Z_][A-Z0-9_]*|[a-zA-Z_]*(?:[pP]ass(?:word|wd)|[sS]ecret|[tT]oken|[kK]ey)[a-zA-Z_]*)$/;
/** Files where example values are expected. A real-format key there is still reported; a name = "value" is not. */
const EXAMPLE_FILE = /(^|\/)(?:\.env\.(?:example|sample|template)|[^/]*\.(?:md|mdx|rst|txt))$|(^|\/)(?:__tests__|tests?|fixtures?|__mocks__|testdata)\//i;

/** The added lines of a unified diff, with new-file line numbers. */
export function addedLines(patch: string): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  let line = 0;
  for (const raw of patch.split('\n')) {
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) { line = Number(hunk[1]); continue; }
    if (raw.startsWith('-') || raw.startsWith('\\')) continue;
    if (raw.startsWith('+')) out.push({ line, text: raw.slice(1) });
    line++;
  }
  return out;
}

const secretFinding = (file: string, line: number, name: string, severity: Severity): ScanFinding => ({
  file, line, severity, category: 'secrets', source: 'scan',
  title: `${name} is added to the code`,
  why: `This line adds what looks like ${name.replace(/^An? /, 'a ').toLowerCase()}. Anyone who can read the repository, or its history, can use it. NixGuard does not store the value.`,
  suggestedFix: 'Revoke or rotate it now, then load it from a secret store or an environment variable. Deleting the line does not remove it from git history.',
});

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/**
 * The most severe secret on one line of a file, with the matched text (for a fingerprint; never store or show it), or
 * null.
 */
export function secretOnLine(path: string, text: string): { name: string; severity: Severity; value: string } | null {
  if (text.length > 5_000) return null; // minified or generated
  let best: { name: string; severity: Severity; value: string } | null = null;
  for (const { name, severity, pattern } of SECRET_RULES) {
    if (best && RANK[best.severity] <= RANK[severity]) continue;
    // A line can contain both a loopback example and a second database URL.
    const value = pattern.global ? text.match(pattern)?.find(url => !LOCAL_DB_EXAMPLE.test(url)) : pattern.exec(text)?.[0];
    if (value) best = { name, severity, value };
  }
  if (best) return best;
  if (EXAMPLE_FILE.test(path)) return null;
  for (const [, , value] of text.matchAll(ASSIGNED)) {
    if (!PLACEHOLDER.test(value) && !VARIABLE.test(value) && !LOCAL_DB_EXAMPLE.test(value)) return { name: HARD_CODED, severity: 'medium', value };
  }
  return null;
}

const HARD_CODED = 'A hard-coded password or key';
/**
 * A minified or generated line, read in overlapping pieces so that no key in it is missed. Only the known key formats
 * count: "password = ..." guesses are noise in minified code.
 */
function secretOnLongLine(path: string, text: string) {
  let worst: { name: string; severity: Severity } | null = null;
  for (let start = 0; start < text.length; start += 4_000) {
    const hit = secretOnLine(path, text.slice(start, start + 5_000));
    if (hit && hit.name !== HARD_CODED && (!worst || RANK[hit.severity] < RANK[worst.severity])) worst = hit;
  }
  return worst;
}

/** At most one finding per line (the most severe rule that matches), and at most 50 per pull request. */
export function scanSecrets(files: readonly { path: string; status?: string; patch?: string | null }[]): ScanFinding[] {
  const out: ScanFinding[] = [];
  for (const file of files) {
    if (file.status === 'removed' || typeof file.patch !== 'string') continue;
    for (const { line, text } of addedLines(file.patch)) {
      const hit = text.length > 5_000 ? secretOnLongLine(file.path, text) : secretOnLine(file.path, text);
      if (hit) out.push(secretFinding(file.path, line, hit.name, hit.severity));
      if (out.length >= 50) return out;
    }
  }
  return out;
}

// --- 2. Dependencies ---
export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'RubyGems' | 'Packagist' | 'NuGet' | 'Maven' | 'Hex' | 'Pub' | 'SwiftURL';
export interface Dependency { ecosystem: Ecosystem; name: string; version: string }
type Pin = Pick<Dependency, 'name' | 'version'>;
// null distinguishes a malformed lock from a valid lock with no public pins.
type Parser = { ecosystem: Ecosystem; parse: (text: string) => Pin[] | null };

const json = (text: string): unknown => { try { return JSON.parse(text); } catch { return null; } };
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_~-]{0,63}$/;
const NAME = /^[@_A-Za-z0-9][@A-Za-z0-9._/+:-]{0,213}$/;
const validPin = (ecosystem: Ecosystem, { name, version }: Pin) =>
  NAME.test(name) && (ecosystem === 'Maven' || !name.includes(':')) && VERSION.test(version);

function npmLock(text: string) {
  const data = json(text);
  if (!isObj(data)) return [];
  const out: { name: string; version: string }[] = [];
  if (isObj(data.packages)) { // lockfile v2 and v3
    for (const [key, value] of Object.entries(data.packages)) {
      const at = key.lastIndexOf('node_modules/');
      if (at < 0 || !isObj(value) || value.link === true || typeof value.version !== 'string') continue;
      out.push({ name: key.slice(at + 'node_modules/'.length), version: value.version });
    }
    return out;
  }
  const walk = (deps: unknown, depth: number) => { // lockfile v1
    if (!isObj(deps) || depth > 50) return;
    for (const [name, value] of Object.entries(deps)) {
      if (!isObj(value)) continue;
      if (typeof value.version === 'string') out.push({ name, version: value.version });
      walk(value.dependencies, depth + 1);
    }
  };
  walk(data.dependencies, 0);
  return out;
}

/** yarn.lock v1 ("a@^1:" then '  version "1.2.3"') and Yarn 2+ ('"a@npm:^1":' then "  version: 1.2.3"). */
function yarnLock(text: string) {
  const out: { name: string; version: string }[] = [];
  let name: string | null = null;
  for (const line of text.split('\n')) {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith('#')) {
      const spec = line.replace(/:\s*$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
      const at = spec.indexOf('@', 1);
      name = at > 0 && !/@(?:workspace|patch|link|portal|file):/.test(spec) ? spec.slice(0, at) : null;
      continue;
    }
    const version = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (name && version) { out.push({ name, version: version[1] }); name = null; }
  }
  return out;
}

/** pnpm-lock.yaml v5 ("/a/1.2.3:"), v6 ("/a@1.2.3:") and v9 ("a@1.2.3:"), under packages: or snapshots:. */
function pnpmLock(text: string) {
  const out: { name: string; version: string }[] = [];
  let inPackages = false;
  for (const line of text.split('\n')) {
    if (/^\S/.test(line)) { inPackages = /^(?:packages|snapshots):/.test(line); continue; }
    if (!inPackages || !/^ {2}\S/.test(line)) continue;
    const key = line.trim().replace(/:$/, '').replace(/^['"]|['"]$/g, '').replace(/^\//, '');
    const modern = /^((?:@[^/@\s]+\/)?[^@\s/()]+)@([0-9][^()\s]*)/.exec(key);
    const v5 = /^((?:@[^/\s]+\/)?[^/\s]+)\/([0-9][^_()/\s]*)/.exec(key);
    const hit = modern ?? v5;
    if (hit) out.push({ name: hit[1], version: hit[2] });
  }
  return out;
}

function requirementsTxt(text: string) {
  const out: { name: string; version: string }[] = [];
  for (const raw of text.split('\n')) {
    const hit = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,]*)/.exec(raw);
    if (hit) out.push({ name: hit[1], version: hit[2] });
  }
  return out;
}

/** [[package]] tables with name = "..." and version = "..." (poetry.lock, uv.lock, Cargo.lock). Cargo and uv: only packages whose source line matches `source` (a registry), so the project's own names are left out. */
function tomlPackages(text: string, source: RegExp | null) {
  const out: { name: string; version: string }[] = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const body = block.split(/^\[/m)[0];
    const name = /^name\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    if (source && !source.test(body)) continue;
    if (name && version) out.push({ name, version });
  }
  return out;
}

function pipfileLock(text: string) {
  const data = json(text);
  if (!isObj(data)) return [];
  const out: { name: string; version: string }[] = [];
  for (const section of [data.default, data.develop]) {
    if (!isObj(section)) continue;
    for (const [name, value] of Object.entries(section)) {
      const version = isObj(value) && typeof value.version === 'string' ? /^===?(.+)$/.exec(value.version)?.[1] : null;
      if (version) out.push({ name, version });
    }
  }
  return out;
}

/** require lines of go.mod, one-line and block form. OSV takes Go versions without the leading "v". */
function goMod(text: string) {
  const out: { name: string; version: string }[] = [];
  let block = false;
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (/^require\s*\($/.test(line)) { block = true; continue; }
    if (block && line === ')') { block = false; continue; }
    const hit = /^(?:require\s+)?(\S+)\s+v(\d\S*)$/.exec(line);
    if (hit && (block || line.startsWith('require'))) out.push({ name: hit[1], version: hit[2].replace(/\+incompatible$/, '') });
  }
  return out;
}

function gemfileLock(text: string) {
  const out: { name: string; version: string }[] = [];
  let inGem = false;
  for (const line of text.split('\n')) {
    if (/^\S/.test(line)) { inGem = line.trim() === 'GEM'; continue; }
    const hit = inGem ? /^ {4}([A-Za-z0-9._-]+) \(([0-9][^)\s-]*)(?:-[^)]*)?\)\s*$/.exec(line) : null;
    if (hit) out.push({ name: hit[1], version: hit[2] });
  }
  return out;
}

function composerLock(text: string) {
  const data = json(text);
  if (!isObj(data)) return [];
  return [data.packages, data['packages-dev']].flatMap(list => (Array.isArray(list) ? list : []))
    .filter((p): p is { name: string; version: string } => isObj(p) && typeof p.name === 'string' && typeof p.version === 'string')
    .map(p => ({ name: p.name, version: p.version.replace(/^v/, '') }));
}

const publicNpm = /^https:\/\/registry\.npmjs\.org(?:\/|$)/;
const npmPin = /^((?:@[\w.-]+\/)?[\w.-]+)@(\d[\w.+-]*)$/;

function bunLock(text: string) {
  // Match from the current token only. A malformed string must not start
  // another search at each escaped quote, or change literal ",]" text.
  const tokens = /"(?:[^"\\]|\\.)*"|[^",]+|,/gy;
  let start = 0, previous = '', cleaned = '';
  while (tokens.lastIndex < text.length) {
    const token = tokens.exec(text);
    if (!token) return null;
    const value = token[0].trim();
    if (value === ',' && previous && !'[{,'.includes(previous) && /^\s*[}\]]/.test(text.slice(tokens.lastIndex))) {
      cleaned += text.slice(start, token.index);
      start = tokens.lastIndex;
    }
    if (value) previous = value.slice(-1);
  }
  const data = json(cleaned + text.slice(start));
  if (!isObj(data) || !isObj(data.packages) || (data.lockfileVersion !== undefined && data.lockfileVersion !== 0 && data.lockfileVersion !== 1)) return null;
  const out: Pin[] = [];
  for (const row of Object.values(data.packages)) {
    if (!Array.isArray(row) || typeof row[0] !== 'string') return null;
    const pin = npmPin.exec(row[0]);
    if (!pin) {
      if (/@(?:workspace:|link:|file:|git[+:]|github:|https?:|\.{0,2}\/).+/.test(row[0])) continue;
      return null;
    }
    if (typeof row[1] !== 'string') return null;
    if (!row[1] || publicNpm.test(row[1])) out.push({ name: pin[1], version: pin[2] });
  }
  return out;
}

function denoLock(text: string) {
  const data = json(text);
  if (!isObj(data) || !['3', '4', '5', 3, 4, 5].includes(data.version as string | number)) return null;
  const v3 = Number(data.version) === 3;
  if (v3 && data.packages === undefined && isObj(data.remote) && data.npm === undefined) return [];
  const packages = v3 ? data.packages : data;
  if (!isObj(packages) || (packages.jsr !== undefined && !isObj(packages.jsr))) return null;
  if (packages.npm === undefined) {
    if (isObj(packages.specifiers) && Object.keys(packages.specifiers).some(key => key.startsWith('npm:'))) return null;
    if (isObj(packages.jsr) || isObj(data.remote) || isObj(data.workspace) || isObj(packages.specifiers)) return [];
  }
  if (!isObj(packages.npm)) return null;
  const out: Pin[] = [];
  for (const [key, entry] of Object.entries(packages.npm)) {
    const pin = /^((?:@[\w.-]+\/)?[\w.-]+)@(\d[\da-zA-Z.+-]*)(?:_.+)?$/.exec(key); // peer suffix follows the version
    if (!isObj(entry)) return null;
    if (/@(?:file:|git[+:]|workspace:|link:|https?:)/.test(key)) continue;
    if (!pin) return null;
    const sources = [entry.registry, entry.tarball, entry.resolved, entry.source];
    if (entry.git || entry.path || sources.some(v => v !== undefined && (typeof v !== 'string' || !publicNpm.test(v)))) continue;
    out.push({ name: pin[1], version: pin[2] });
  }
  return out;
}

function nugetLock(text: string) {
  const data = json(text);
  if (!isObj(data) || !isObj(data.dependencies) || (data.version !== undefined && ![1, 2, 3].includes(data.version as number))) return null;
  const out: Pin[] = [];
  for (const framework of Object.values(data.dependencies)) {
    if (!isObj(framework)) return null;
    for (const [name, entry] of Object.entries(framework)) {
      if (!isObj(entry)) return null;
      if (entry.type === 'Project') continue;
      if (typeof entry.type !== 'string' || !['Direct', 'Transitive', 'CentralTransitive'].includes(entry.type) || typeof entry.resolved !== 'string') return null;
      if ([entry.source, entry.registry].some(v => v !== undefined && (typeof v !== 'string' || !/^https:\/\/api\.nuget\.org\//.test(v)))) continue;
      out.push({ name, version: entry.resolved });
    }
  }
  return out;
}

function swiftLock(text: string) {
  const data = json(text);
  if (!isObj(data) || ![1, 2, 3].includes(data.version as number)) return null;
  const root = data.version === 1 ? data.object : data;
  if (!isObj(root) || !Array.isArray(root.pins)) return null;
  const out: Pin[] = [];
  for (const pin of root.pins) {
    if (!isObj(pin) || !isObj(pin.state)) return null;
    if (pin.kind === 'localSourceControl' || pin.kind === 'registry') continue;
    const location = data.version === 1 ? pin.repositoryURL : pin.location;
    if (typeof location !== 'string' || !location || (pin.kind && pin.kind !== 'remoteSourceControl')) return null;
    const repo = /^(?:https:\/\/|ssh:\/\/git@|git@)(github\.com|gitlab\.com|bitbucket\.org)[/:]([\w.-]+\/[\w.-]+)$/.exec(location);
    if (!repo) {
      if (/^(?:https?:\/\/|ssh:\/\/|git@|file:|\/|\.\.?\/)/.test(location)) continue;
      return null;
    }
    if (!pin.state.version && pin.state.revision) continue;
    if (typeof pin.state.version !== 'string') return null;
    out.push({ name: repo[1] + '/' + repo[2].replace(/\.git$/, ''), version: pin.state.version });
  }
  return out;
}

function gradleLock(text: string) {
  const out: Pin[] = [];
  let recognized = false;
  for (const line of text.split('\n').map(s => s.trim())) {
    if (!line || line.startsWith('#')) continue;
    recognized = true;
    if (/^empty=[\w.,-]*$/.test(line)) continue;
    const pin = /^([\w.-]+:[\w.-]+):([^:=\s]+)=[\w.,-]+$/.exec(line);
    if (!pin) return null;
    out.push({ name: pin[1], version: pin[2] });
  }
  return recognized ? out : null;
}

// Split generated tables/tuples only outside strings and nested arrays/maps.
// Reject an unfinished string or container, including after a complete pin.
function fields(text: string, separator: string) {
  const stack: string[] = [], parts: string[] = [];
  let start = 0, quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\n') return null;
      if (c === quote) quote = '';
      else if (c === '\\' && quote === '"') i++;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '[' || c === '{') stack.push(c === '[' ? ']' : '}');
    else if (c === ']' || c === '}') { if (stack.pop() !== c) return null; }
    else if (c === separator && !stack.length) { parts.push(text.slice(start, i).trim()); start = i + 1; }
  }
  if (quote || stack.length) return null;
  if (text.slice(start).trim()) parts.push(text.slice(start).trim());
  return parts;
}

function mixLock(text: string) {
  const map = /^%\{([\s\S]*)\}$/.exec(text.trim());
  const rows = map && fields(map[1], ',');
  if (!rows) return null;
  const out: Pin[] = [];
  for (const row of rows) {
    const tuple = /^(?:"[\w.-]+"|\w+):\s*\{([\s\S]*)\}$/.exec(row);
    const args = tuple && fields(tuple[1], ',');
    if (!args) return null;
    if (args.length >= 2 && (args[0] === ':git' || args[0] === ':path')) continue;
    const name = /^:(\w+|"[\w.-]+")$/.exec(args[1])?.[1].replaceAll('"', '');
    const version = /^"([^"]+)"$/.exec(args[2])?.[1];
    if (args[0] !== ':hex' || !name || !version || args.length < 7 || !/^"[^"]+"$/.test(args[6])) return null;
    if (args[6] === '"hexpm"') out.push({ name, version });
  }
  return out;
}

function pythonLock(text: string, table: 'package' | 'packages') {
  const lines = fields(text.replace(/^[ \t]*#.*$/gm, ''), '\n');
  if (!lines) return null;
  const out: Pin[] = [];
  let pkg: Record<string, string> | undefined;
  let section = '', recognized = false, skip = false;
  for (const line of [...lines, '[end]']) {
    if (!line) continue;
    if (/^\[\[[\w.-]+\]\]$|^\[[\w.-]+\]$/.test(line)) {
      const nested = line.startsWith('[' + table + '.') || line.startsWith('[[' + table + '.');
      if (pkg && !nested) {
        if (!pkg.name || (!skip && !pkg.version)) return null;
        if (!skip) out.push({ name: pkg.name, version: pkg.version });
        pkg = undefined;
      }
      section = line;
      if (line === '[[' + table + ']]') { pkg = Object.create(null); skip = false; recognized = true; }
      else if (nested && !pkg) return null;
      else if (nested && /\.(?:vcs|directory|archive)\]/.test(line)) skip = true;
      else if (!nested && line !== '[end]' && !/^\[\[?(?:metadata|tool)(?:\.|\])/.test(line)) return null;
      continue;
    }
    const pair = /^([\w.-]+)\s*=\s*([\s\S]+)$/.exec(line);
    if (!pair) return null;
    const [, key, raw] = pair;
    const value = /^(?:"([^"]*)"|'([^']*)')$/.exec(raw);
    const scalar = value?.[1] ?? value?.[2];
    if (!pkg) {
      if (table === 'packages' && key === 'packages' && !/^\[\s*\]$/.test(raw)) return null;
      if (table === 'packages' && key === 'lock-version') {
        if (scalar !== '1.0') return null;
        recognized = true;
      }
      if (table === 'package' && section === '[metadata]' && key === 'lock_version' && scalar) recognized = true;
      continue;
    }
    if (section === '[[' + table + ']]' && (key === 'name' || key === 'version')) {
      if (!scalar || pkg[key]) return null;
      pkg[key] = scalar;
    }
    if (section === '[[' + table + ']]' && key === 'url') skip = true; // direct URL
    if (key === 'index' && (!scalar || !/^https:\/\/pypi\.org(?:\/|$)/.test(scalar))) skip = true;
    if (key === 'source' && scalar === 'pypi') continue;
    if (/^(?:path|git|vcs|directory|archive|editable|hg|svn|bzr)$/.test(key) && raw !== 'false') skip = true;
    if (/^(?:source|registry|url)$/.test(key) || /(?:url|path)\s*=/.test(raw)) {
      if (/\bpath\s*=/.test(raw) || !/https:\/\/(?:pypi\.org|files\.pythonhosted\.org)\//.test(raw) ||
          /https?:\/\/(?!(?:pypi\.org|files\.pythonhosted\.org)\/)/.test(raw)) skip = true;
    }
  }
  return recognized ? out : null;
}

function pubLock(text: string) {
  const lines = text.split(/\r?\n/).filter(line => line.trim() && !/^\s*#/.test(line));
  if (!/^packages:\s*(?:\{\})?$/.test(lines[0])) return null;
  if (!lines[0].includes('{}') && !/^  \w+:\s*$/.test(lines[1])) return null;
  const out: Pin[] = [];
  let pkg: Record<string, string> | undefined;
  let sdks = false;
  for (const line of [...lines.slice(1), 'sdks:']) {
    const header = /^  (\w+):\s*$/.exec(line);
    if (header || line === 'sdks:') {
      if (pkg) {
        if (!pkg.version || !['hosted', 'sdk', 'path', 'git'].includes(pkg.source)) return null;
        if (pkg.source === 'hosted') {
          if (!pkg.url) return null;
          if (/^https:\/\/(?:pub\.dev|pub\.dartlang\.org)\/?$/.test(pkg.url)) out.push({ name: pkg.name, version: pkg.version });
        }
      }
      sdks = line === 'sdks:';
      pkg = header ? { name: header[1] } : undefined;
      continue;
    }
    if (sdks && /^  \w+: .+/.test(line)) continue;
    const pair = /^    (  )?([\w-]+): *(?:"([^"]*)"|'([^']*)'|([^ "'\t][^"']*)?)$/.exec(line.trimEnd());
    if (!pkg || !pair) return null;
    const [, nested, key, double, single, bare] = pair;
    if (key !== 'description' && !double && !single && !bare) return null;
    if (nested ? key === 'url' || key === 'name' : key === 'source' || key === 'version') {
      if (key !== 'name' && Object.hasOwn(pkg, key)) return null;
      pkg[key] = double ?? single ?? bare ?? '';
    }
  }
  return out;
}

const LOCK_READERS: Record<string, Parser> = {
  'bun.lock': { ecosystem: 'npm', parse: bunLock },
  'deno.lock': { ecosystem: 'npm', parse: denoLock },
  'pdm.lock': { ecosystem: 'PyPI', parse: text => pythonLock(text, 'package') },
  'pylock.toml': { ecosystem: 'PyPI', parse: text => pythonLock(text, 'packages') },
  'packages.lock.json': { ecosystem: 'NuGet', parse: nugetLock },
  'gradle.lockfile': { ecosystem: 'Maven', parse: gradleLock },
  'mix.lock': { ecosystem: 'Hex', parse: mixLock },
  'pubspec.lock': { ecosystem: 'Pub', parse: pubLock },
  'Package.resolved': { ecosystem: 'SwiftURL', parse: swiftLock },
};
const PARSERS: Record<string, Parser> = {
  ...LOCK_READERS,
  'package-lock.json': { ecosystem: 'npm', parse: npmLock },
  'npm-shrinkwrap.json': { ecosystem: 'npm', parse: npmLock },
  'yarn.lock': { ecosystem: 'npm', parse: yarnLock },
  'pnpm-lock.yaml': { ecosystem: 'npm', parse: pnpmLock },
  'poetry.lock': { ecosystem: 'PyPI', parse: text => tomlPackages(text, null) },
  'uv.lock': { ecosystem: 'PyPI', parse: text => tomlPackages(text, /^source\s*=\s*\{\s*registry\s*=/m) },
  'Pipfile.lock': { ecosystem: 'PyPI', parse: pipfileLock },
  'go.mod': { ecosystem: 'Go', parse: goMod },
  'Cargo.lock': { ecosystem: 'crates.io', parse: text => tomlPackages(text, /^source\s*=\s*"registry\+/m) },
  'Gemfile.lock': { ecosystem: 'RubyGems', parse: gemfileLock },
  'composer.lock': { ecosystem: 'Packagist', parse: composerLock },
};
const parserFor = (path: string): Parser | null => {
  const name = path.split('/').pop() ?? path;
  if (/^pylock\.[\w.-]+\.toml$/.test(name)) return PARSERS['pylock.toml'];
  if (/^requirements[A-Za-z0-9._-]*\.txt$/.test(name)) return { ecosystem: 'PyPI', parse: requirementsTxt };
  return Object.hasOwn(PARSERS, name) ? PARSERS[name] : null;
};
export const isDependencyFile = (path: string) => parserFor(path) !== null;

/** Lock files NixGuard cannot read yet: the check says so instead of passing. */
const UNREAD_LOCKS = new Set(['bun.lockb', 'Podfile.lock']);
export const isUnreadLockFile = (path: string) => UNREAD_LOCKS.has(path.split('/').pop() ?? path);

/**
 * False when a dependency file is broken (merge conflict markers, invalid JSON, not a lock file at all), so finding no
 * packages in it means nothing. A valid file without packages is readable.
 */
export function isReadableDependencyFile(path: string, text: string): boolean {
  if (text.trim() === '') return true;
  if (/^[ \t]*(?:<{7}|>{7}|={7})(?:\s|$)/m.test(text)) return false;
  const parser = parserFor(path);
  if (!parser) return false;
  if (Object.values(LOCK_READERS).includes(parser)) {
    const pins = parser.parse(text);
    return pins !== null && pins.every(p => validPin(parser.ecosystem, p));
  }
  const name = path.split('/').pop() ?? path;
  if (/\.json$/.test(name) || name === 'Pipfile.lock' || name === 'composer.lock') return isObj(json(text));
  return name !== 'pnpm-lock.yaml' || /^lockfileVersion:/m.test(text);
}

function packageName(ecosystem: Ecosystem, name: string) {
  if (ecosystem === 'PyPI') return name.toLowerCase().replace(/[-_.]+/g, '-');
  return ecosystem === 'NuGet' ? name.toLowerCase() : name;
}
const pinKey = (p: Dependency) => packageName(p.ecosystem, p.name) + '@' + p.version;

/** Every valid name@version in a dependency file, without duplicates. */
export function parseDependencies(path: string, text: string): Dependency[] {
  const parser = parserFor(path);
  if (!parser) return [];
  const seen = new Set<string>();
  const out: Dependency[] = [];
  for (const { name, version } of parser.parse(text) ?? []) {
    if (!validPin(parser.ecosystem, { name, version })) continue;
    const key = pinKey({ ecosystem: parser.ecosystem, name, version });
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ecosystem: parser.ecosystem, name, version });
  }
  return out;
}

/** What the pull request adds: in the head version of the file and not in the base version. */
export function introducedDependencies(path: string, base: string | null, head: string): Dependency[] {
  const before = new Set(base === null ? [] : parseDependencies(path, base).map(pinKey));
  return parseDependencies(path, head).filter(d => !before.has(pinKey(d)));
}

/** The first line of the file that names the package, or 1. */
export function lineOf(text: string, name: string): number {
  const lines = text.split('\n');
  const index = lines.findIndex(line => line.includes(name));
  return index >= 0 ? index + 1 : 1;
}

// --- OSV answers (https://google.github.io/osv.dev/api/) ---
export interface OsvVuln { id: string; summary?: string; severity: Severity; fixed: string[] }
export const OSV_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;

const clip = (value: unknown, max: number) => (typeof value === 'string' ? value.replace(/\s+/g, ' ').trim().slice(0, max) : '');

/** A vulnerability record from GET /v1/vulns/{id}, reduced to what a finding shows. Untrusted input. */
export function readOsvVuln(data: unknown, pkg: Dependency): OsvVuln | null {
  if (!isObj(data) || typeof data.id !== 'string' || !OSV_ID.test(data.id)) return null;
  const label = clip(isObj(data.database_specific) ? data.database_specific.severity : '', 20).toUpperCase();
  const severity: Severity = label === 'CRITICAL' ? 'critical' : label === 'HIGH' ? 'high' : label === 'LOW' ? 'low' : 'medium';
  const fixed = new Set<string>();
  for (const affected of Array.isArray(data.affected) ? data.affected : []) {
    if (!isObj(affected) || !isObj(affected.package) || typeof affected.package.name !== 'string' ||
        packageName(pkg.ecosystem, affected.package.name) !== packageName(pkg.ecosystem, pkg.name)) continue;
    for (const range of Array.isArray(affected.ranges) ? affected.ranges : []) {
      for (const event of isObj(range) && Array.isArray(range.events) ? range.events : []) {
        const version = isObj(event) ? clip(event.fixed, 64) : '';
        if (version && VERSION.test(version)) fixed.add(version);
      }
    }
  }
  return { id: data.id, summary: clip(data.summary, 300) || undefined, severity, fixed: [...fixed].slice(0, 5) };
}

/** One finding per vulnerable package, with its most severe vulnerability's severity. */
export function dependencyFinding(file: string, line: number, pkg: Dependency, vulns: readonly OsvVuln[]): ScanFinding {
  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const sorted = [...vulns].sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id));
  const ids = sorted.slice(0, 5).map(v => v.id).join(', ') + (sorted.length > 5 ? ` and ${sorted.length - 5} more` : '');
  const fixed = [...new Set(sorted.flatMap(v => v.fixed))].slice(0, 3);
  const count = sorted.length === 1 ? 'a known vulnerability' : `${sorted.length} known vulnerabilities`;
  return {
    file, line, severity: sorted[0]?.severity ?? 'medium', category: 'dependency', source: 'scan',
    title: `${pkg.name} ${pkg.version} has ${count}`,
    why: `${sorted[0]?.summary ? `${sorted[0].summary}. ` : ''}This pull request adds ${pkg.name} ${pkg.version} (${pkg.ecosystem}). Advisories: ${ids}.`,
    suggestedFix: fixed.length ? `Upgrade ${pkg.name} to a fixed version (${fixed.join(', ')} or later).` : `No fixed version is published yet. Consider removing or replacing ${pkg.name}.`,
  };
}
