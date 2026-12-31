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
const LOCAL_DB_EXAMPLE = /^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:/@'"]+:[^\s:/@'"]+@(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/;
const SECRET_RULES: SecretRule[] = [
  { name: 'A private key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/, severity: 'critical' },
  { name: 'An AWS access key', pattern: /\b(?!AKIAIOSFODNN7EXAMPLE\b)(?:AKIA|ASIA)[0-9A-Z]{16}\b/, severity: 'critical' },
  { name: 'A GitHub token', pattern: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/, severity: 'critical' },
  { name: 'A NixGuard key', pattern: /\bng[adkrs]_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/, severity: 'critical' },
  { name: 'A Stripe live key', pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/, severity: 'critical' },
  { name: 'An OpenAI API key', pattern: /\bsk-(?!ant-)(?=[\w-]*\d)(?=[\w-]*[A-Z])(?=[\w-]*[a-z])(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b/, severity: 'critical' },
  { name: 'An Anthropic API key', pattern: /\bsk-ant-[A-Za-z0-9_-]{40,}\b/, severity: 'critical' },
  { name: 'A Slack token', pattern: /\bxox[abprs]-(?=[A-Za-z0-9-]*\d{6})[A-Za-z0-9-]{10,}/, severity: 'high' },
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
  why: `This line adds what looks like ${name[0].toLowerCase()}${name.slice(1)}. Anyone who can read the repository, or its history, can use it. NixGuard does not store the value.`,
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

/** At most one finding per line: the most severe rule that matches. */
export function scanSecrets(files: readonly { path: string; status?: string; patch?: string | null }[]): ScanFinding[] {
  const out: ScanFinding[] = [];
  for (const file of files) {
    if (file.status === 'removed' || typeof file.patch !== 'string') continue;
    for (const { line, text } of addedLines(file.patch)) {
      const hit = text.length > 5_000 ? secretOnLongLine(file.path, text) : secretOnLine(file.path, text);
      if (hit) out.push(secretFinding(file.path, line, hit.name, hit.severity));
    }
  }
  return out;
}

// --- 2. Dependencies ---
export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'RubyGems' | 'Packagist' | 'NuGet' | 'Maven' | 'Hex' | 'Pub' | 'SwiftURL';
export interface Dependency { ecosystem: Ecosystem; name: string; version: string }
type Pin = Pick<Dependency, 'name' | 'version'>;
// null distinguishes a malformed lock from a valid lock with no public pins.
// `miss` is told each entry that names a package this check cannot look up, so that it is reported and not passed over.
type Miss = (entry: string) => void;
type Parser = { ecosystem: Ecosystem; parse: (text: string, miss: Miss) => Pin[] | null };

const json = (text: string): unknown => { try { return JSON.parse(text); } catch { return null; } };
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_~!-]{0,63}$/;
const NAME = /^[@_A-Za-z0-9][@A-Za-z0-9._/+:-]{0,213}$/;
const validPin = (ecosystem: Ecosystem, { name, version }: Pin) =>
  NAME.test(name) && (ecosystem === 'Maven' || !name.includes(':')) && VERSION.test(version);

function npmLock(text: string, miss: Miss) {
  const data = json(text);
  if (!isObj(data)) return [];
  const out: { name: string; version: string }[] = [];
  if (isObj(data.packages)) { // lockfile v2 and v3
    for (const [key, value] of Object.entries(data.packages)) {
      const at = key.lastIndexOf('node_modules/');
      if (at < 0 || (isObj(value) && value.link === true)) continue;
      if (!isObj(value) || typeof value.version !== 'string') { miss(key); continue; }
      // An alias ("safe": "npm:lodash@4") is installed under one name and is another package.
      out.push({ name: typeof value.name === 'string' ? value.name : key.slice(at + 'node_modules/'.length), version: value.version });
    }
    return out;
  }
  const walk = (deps: unknown, depth: number) => { // lockfile v1
    if (!isObj(deps) || depth > 50) return;
    for (const [name, value] of Object.entries(deps)) {
      if (!isObj(value)) continue;
      const alias = typeof value.version === 'string' ? /^npm:(.+)@([^@]+)$/.exec(value.version) : null;
      if (alias) out.push({ name: alias[1], version: alias[2] });
      else if (typeof value.version === 'string') out.push({ name, version: value.version });
      else miss(name);
      walk(value.dependencies, depth + 1);
    }
  };
  walk(data.dependencies, 0);
  return out;
}

/** yarn.lock v1 ("a@^1:" then '  version "1.2.3"') and Yarn 2+ ('"a@npm:^1":' then "  version: 1.2.3"). */
function yarnLock(text: string, miss: Miss) {
  const out: { name: string; version: string }[] = [];
  let entry = '', name: string | null = null, last: Pin | null = null;
  const close = () => { if (entry && name) miss(entry); entry = ''; name = null; };
  for (const line of text.split('\n')) {
    if (/^\S/.test(line)) {
      close();
      if (line.startsWith('#') || /^__metadata:\s*$/.test(line)) continue;
      const spec = line.replace(/:\s*$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
      const at = spec.indexOf('@', 1);
      if (!/:\s*$/.test(line) || at <= 0) { miss(line.slice(0, 200)); continue; }
      if (/@(?:workspace|link|portal|file):/.test(spec)) continue;
      const target = spec.slice(at + 1).replace(/^patch:/, '');
      // "safe@npm:lodash@^4" installs lodash. Yarn 2+ also says what it installed on its resolution line, read below.
      const alias = /^npm:((?:@[^@/]+\/)?[^@]+)@/.exec(target);
      entry = spec; name = alias ? alias[1] : spec.slice(0, at);
      continue;
    }
    const resolution = /^\s+resolution:\s+"((?:@[^@/]+\/)?[^@"]+)@npm:/.exec(line);
    if (entry && resolution) { if (name) name = resolution[1]; else if (last) last.name = resolution[1]; }
    const version = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (name && version) { last = { name, version: version[1] }; out.push(last); name = null; }
  }
  close();
  return out;
}

/** pnpm-lock.yaml v5 ("/a/1.2.3:"), v6 ("/a@1.2.3:") and v9 ("a@1.2.3:"), under packages: or snapshots:. */
function pnpmLock(text: string, miss: Miss) {
  const out: { name: string; version: string }[] = [];
  let inPackages = false, indent = '';
  for (const line of text.split('\n')) {
    if (/^\S/.test(line)) { inPackages = /^["']?(?:packages|snapshots)["']?:/.test(line); indent = ''; continue; }
    const depth = /^( +)[^\s#]/.exec(line)?.[1];
    if (!inPackages || !depth) continue;
    indent ||= depth;
    if (depth !== indent) continue;
    const key = line.trim().replace(/:(?:\s*\{\})?$/, '').replace(/^['"]|['"]$/g, '').replace(/^\//, '');
    const modern = /^((?:@[^/@\s]+\/)?[^@\s/()]+)@([0-9][^()\s]*)/.exec(key);
    const v5 = /^((?:@[^/\s]+\/)?[^/\s]+)\/([0-9][^_()/\s]*)/.exec(key);
    const hit = modern ?? v5;
    if (hit) out.push({ name: hit[1], version: hit[2] });
    else if (!/^(?:file:|link:|@?[^\s]+@(?:file|link):)/.test(key)) miss(key);
  }
  return out;
}

function requirementsTxt(text: string, miss: Miss) {
  const out: { name: string; version: string }[] = [];
  for (const raw of text.replace(/\\\r?\n/g, ' ').split('\n')) {
    const line = raw.replace(/(?:^|\s)#.*$/, '').trim();
    const included = /^(?:-r|--requirement)[\s=]*(\S+)/.exec(line);
    // An included file with a name this check knows is read when it changes. Any other is not.
    if (included && !isDependencyFile(included[1])) miss(line.slice(0, 200));
    if (!line || line.startsWith('-')) continue;
    const spec = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*\(?([^;@]*?)\)?\s*(?:;.*|\s--.*)?$/.exec(line);
    const pin = spec?.[2].split(',').map(part => /^\s*===?\s*([^\s*]+)\s*$/.exec(part)?.[1]).find(Boolean);
    if (spec && pin) out.push({ name: spec[1], version: pin });
    else miss(line.slice(0, 200));
  }
  return out;
}

/** [[package]] tables with name = "..." and version = "..." (poetry.lock, uv.lock, Cargo.lock). Cargo and uv: only packages whose source line matches `source` (a registry), so the project's own names are left out. */
function tomlPackages(text: string, source: RegExp | null, miss: Miss) {
  const out: { name: string; version: string }[] = [];
  for (const block of text.split(/^[ \t]*\[\[[ \t]*package[ \t]*\]\][ \t]*(?:#.*)?\r?$/m).slice(1)) {
    const body = block.split(/^[ \t]*\[/m)[0];
    const read = (key: string) => new RegExp(`^[ \\t]*${key}[ \\t]*=[ \\t]*(?:"([^"]+)"|'([^']+)')`, 'm').exec(body);
    const name = read('name'), version = read('version');
    if (source && !source.test(body)) continue;
    if (name && version) out.push({ name: name[1] ?? name[2], version: version[1] ?? version[2] });
    else miss((name?.[0] ?? body.trim()).slice(0, 200));
  }
  return out;
}

function pipfileLock(text: string, miss: Miss) {
  const data = json(text);
  if (!isObj(data)) return [];
  const out: { name: string; version: string }[] = [];
  for (const section of [data.default, data.develop]) {
    if (!isObj(section)) continue;
    for (const [name, value] of Object.entries(section)) {
      const version = isObj(value) && typeof value.version === 'string' ? /^===?(.+)$/.exec(value.version)?.[1] : null;
      if (version) out.push({ name, version });
      else miss(name);
    }
  }
  return out;
}

/** require lines of go.mod, one-line and block form, with what replace lines put in their place. OSV takes Go versions without the leading "v". */
function goMod(text: string, miss: Miss) {
  const pins: { name: string; version: string }[] = [];
  const swaps: { from: string; at?: string; to: string; version?: string }[] = [];
  let block = '';
  for (const raw of text.split('\n')) {
    let line = raw.replace(/\/\/.*$/, '').trim();
    const open = /^(\w+)\s*\($/.exec(line);
    if (open) { block = open[1]; continue; }
    if (line === ')') { block = ''; continue; }
    if (!line) continue;
    const verb = block || (/^(require|replace)\s+/.exec(line)?.[1] ?? '');
    if (!block) line = line.replace(/^(?:require|replace)\s+/, '');
    line = line.replace(/"/g, '');
    if (verb === 'require') {
      const hit = /^(\S+)\s+v(\d\S*)$/.exec(line);
      if (hit) pins.push({ name: hit[1], version: hit[2] }); else miss(line.slice(0, 200));
    } else if (verb === 'replace') {
      const hit = /^(\S+)(?:\s+v(\S+))?\s+=>\s+(\S+)(?:\s+v(\S+))?$/.exec(line);
      if (hit) swaps.push({ from: hit[1], at: hit[2], to: hit[3], version: hit[4] }); else miss(line.slice(0, 200));
    }
  }
  const out: { name: string; version: string }[] = [];
  for (const pin of pins) {
    const swap = swaps.find(s => s.from === pin.name && s.at === pin.version) ?? swaps.find(s => s.from === pin.name && !s.at);
    if (swap && !swap.version) continue; // a folder of the repository itself
    out.push(swap?.version ? { name: swap.to, version: swap.version } : pin);
  }
  return out.map(pin => ({ name: pin.name, version: pin.version.replace(/\+incompatible$/, '') }));
}

function gemfileLock(text: string, miss: Miss) {
  const out: { name: string; version: string }[] = [];
  let inGem = false;
  for (const line of text.split('\n')) {
    if (/^\S/.test(line)) { inGem = line.trim() === 'GEM'; continue; }
    const hit = inGem ? /^ {4}([A-Za-z0-9._-]+) \(([0-9][^)\s-]*)(?:-[^)]*)?\)\s*$/.exec(line) : null;
    if (hit) out.push({ name: hit[1], version: hit[2] });
    else if (inGem && /^ {4}\S/.test(line)) miss(line.trim());
  }
  return out;
}

function composerLock(text: string, miss: Miss) {
  const data = json(text);
  if (!isObj(data)) return [];
  const out: { name: string; version: string }[] = [];
  for (const p of [data.packages, data['packages-dev']].flatMap(list => (Array.isArray(list) ? list as unknown[] : []))) {
    if (isObj(p) && typeof p.name === 'string' && typeof p.version === 'string') out.push({ name: p.name, version: p.version.replace(/^v/, '') });
    else miss(isObj(p) && typeof p.name === 'string' ? p.name : 'a package without a name');
  }
  return out;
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
  'poetry.lock': { ecosystem: 'PyPI', parse: (text, miss) => tomlPackages(text, null, miss) },
  'uv.lock': { ecosystem: 'PyPI', parse: (text, miss) => tomlPackages(text, /^[ \t]*source\s*=\s*\{\s*registry\s*=/m, miss) },
  'Pipfile.lock': { ecosystem: 'PyPI', parse: pipfileLock },
  'go.mod': { ecosystem: 'Go', parse: goMod },
  'Cargo.lock': { ecosystem: 'crates.io', parse: (text, miss) => tomlPackages(text, /^[ \t]*source\s*=\s*["'](?:registry|sparse)\+/m, miss) },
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
    const pins = parser.parse(text, () => undefined);
    return pins !== null && pins.every(p => validPin(parser.ecosystem, p));
  }
  const name = path.split('/').pop() ?? path;
  if (/\.json$/.test(name) || name === 'Pipfile.lock' || name === 'composer.lock') return isObj(json(text));
  return name !== 'pnpm-lock.yaml' || /^["']?lockfileVersion["']?:/m.test(text);
}

/** The name as OSV writes it: it matches names exactly. */
export function packageName(ecosystem: Ecosystem, name: string) {
  if (ecosystem === 'PyPI') return name.toLowerCase().replace(/[-_.]+/g, '-');
  return ecosystem === 'NuGet' ? name.toLowerCase() : name;
}
const pinKey = (p: Dependency) => packageName(p.ecosystem, p.name) + '@' + p.version;

/** Every valid name@version in a dependency file, without duplicates. */
export function parseDependencies(path: string, text: string, miss: Miss = () => undefined): Dependency[] {
  const parser = parserFor(path);
  if (!parser) return [];
  const seen = new Set<string>();
  const out: Dependency[] = [];
  for (const { name, version } of parser.parse(text, miss) ?? []) {
    if (!validPin(parser.ecosystem, { name, version })) { miss(`${name} ${version}`.slice(0, 200)); continue; }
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

/** Entries the pull request adds to a dependency file that name a package this check cannot look up. */
export function introducedUnread(path: string, base: string | null, head: string): string[] {
  const read = (text: string) => { const found = new Set<string>(); parseDependencies(path, text, entry => found.add(entry)); return found; };
  const before = base === null ? new Set<string>() : read(base);
  return [...read(head)].filter(entry => !before.has(entry));
}

/** The first line of the file that names the package, or 1. */
export function lineOf(text: string, name: string): number {
  const at = text.indexOf(name);
  let line = 1;
  for (let i = text.indexOf('\n'); i >= 0 && i < at; i = text.indexOf('\n', i + 1)) line++;
  return line;
}

// --- OSV answers (https://google.github.io/osv.dev/api/) ---
/** Versions from `from` up to `fixed` (not in it), or up to `last` (in it), or every later one. */
interface Range { from: string; fixed?: string; last?: string }
/** `severity` is null when the record does not say. `fixed`: the versions this package was fixed in. `ranges`: the affected ones. */
export interface OsvVuln { id: string; aliases: string[]; summary?: string; severity: Severity | null; fixed: string[]; ranges?: Range[] }
export const OSV_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;

const clip = (value: unknown, max: number) => (typeof value === 'string' ? value.replace(/\s+/g, ' ').trim().slice(0, max) : '');

/** The base score of a CVSS 3 vector (https://www.first.org/cvss/v3.1/specification-document, section 7.1), or null. */
export function cvss3(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = Object.fromEntries(vector.split('/').slice(1).map(part => part.split(':')));
  const changed = m.S === 'C';
  const pick = (table: Record<string, number>, key: string) => (Object.hasOwn(table, m[key] ?? '') ? table[m[key]] : NaN);
  const impact = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - pick(impact, 'C')) * (1 - pick(impact, 'I')) * (1 - pick(impact, 'A'));
  const hurt = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const ease = 8.22 * pick({ N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, 'AV') * pick({ L: 0.77, H: 0.44 }, 'AC')
    * pick(changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 }, 'PR') * pick({ N: 0.85, R: 0.62 }, 'UI');
  if (Number.isNaN(hurt + ease) || !/^[UC]$/.test(m.S ?? '')) return null;
  if (hurt <= 0) return 0;
  return Math.ceil(Number((Math.min((changed ? 1.08 : 1) * (hurt + ease), 10) * 10).toFixed(4))) / 10;
}

function severityOf(data: Record<string, unknown>, affected: Record<string, unknown>[]): Severity | null {
  if (/^MAL-/.test(String(data.id))) return 'critical'; // malicious on purpose, not a mistake in it
  const words: Record<string, Severity> = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
  const label = clip(isObj(data.database_specific) ? data.database_specific.severity : '', 20).toUpperCase();
  if (Object.hasOwn(words, label)) return words[label];
  const scores = [data, ...affected].flatMap(part => (Array.isArray(part.severity) ? part.severity as unknown[] : []))
    .map(entry => (isObj(entry) && typeof entry.score === 'string' ? cvss3(entry.score) : null)).filter(score => score !== null);
  if (scores.length) { const top = Math.max(...scores); return top >= 9 ? 'critical' : top >= 7 ? 'high' : top >= 4 ? 'medium' : 'low'; }
  // RustSec notices such as "unmaintained" are not vulnerabilities.
  if (affected.some(part => isObj(part.database_specific) && typeof part.database_specific.informational === 'string')) return 'low';
  return null;
}

/** A vulnerability record from GET /v1/vulns/{id}, reduced to what a finding shows. Untrusted input. */
export function readOsvVuln(data: unknown, pkg: Dependency): OsvVuln | null {
  if (!isObj(data) || typeof data.id !== 'string' || !OSV_ID.test(data.id)) return null;
  const name = packageName(pkg.ecosystem, pkg.name);
  const affected = (Array.isArray(data.affected) ? data.affected as unknown[] : []).filter(isObj)
    .filter(part => isObj(part.package) && typeof part.package.name === 'string' && packageName(pkg.ecosystem, part.package.name) === name);
  const fixed = new Set<string>();
  const ranges: Range[] = [];
  const read = (value: unknown) => { const version = clip(value, 64); return VERSION.test(version) ? version : ''; };
  for (const range of affected.flatMap(part => (Array.isArray(part.ranges) ? part.ranges as unknown[] : []))) {
    if (!isObj(range) || range.type === 'GIT' || !Array.isArray(range.events)) continue; // GIT ranges name commits
    const events = (range.events as unknown[]).filter(isObj)
      .map(event => ({ from: read(event.introduced), fixed: read(event.fixed), last: read(event.last_affected) })).filter(e => e.from || e.fixed || e.last);
    const at = (e: (typeof events)[number]) => e.from || e.fixed || e.last;
    events.sort((a, b) => (a.from === '0' ? -1 : b.from === '0' ? 1 : compareVersions(pkg.ecosystem, at(a), at(b))));
    let open: string | null = null;
    for (const event of events) {
      if (event.from) { open ??= event.from; continue; }
      if (event.fixed) fixed.add(event.fixed);
      ranges.push({ from: open ?? '0', ...(event.fixed ? { fixed: event.fixed } : { last: event.last }) });
      open = null;
    }
    if (open !== null) ranges.push({ from: open });
  }
  const aliases = (Array.isArray(data.aliases) ? data.aliases as unknown[] : []).filter((id): id is string => typeof id === 'string' && OSV_ID.test(id)).slice(0, 50);
  return { id: data.id, aliases, summary: clip(data.summary, 300) || undefined, severity: severityOf(data, affected), fixed: [...fixed], ranges };
}

// PyPI, Maven and Packagist also have versions after a release (1.0.post1, 1.0-1). Everywhere else what follows the
// numbers is a pre-release. Oldest first; a release itself is 0. A word that is not here is a pre-release, but in Maven it is after the release.
const STAGED = new Set<Ecosystem>(['PyPI', 'Maven', 'Packagist']);
const STAGE: Record<string, number> = { dev: -9, a: -8, alpha: -8, b: -7, beta: -7, m: -6, milestone: -6, c: -5, cr: -5, pre: -5, preview: -5, rc: -5, final: 0, ga: 0, release: 0, sp: 1, p: 1, pl: 1, patch: 1, post: 1, r: 1, rev: 1 };
const MAVEN: Record<string, number> = { alpha: -8, beta: -7, milestone: -6, cr: -5, rc: -5, snapshot: -1, final: 0, ga: 0, release: 0, sp: 1 };
/** 4.17.9 is before 4.17.21, 1.0-beta.2 before 1.0-rc.1, and that before 1.0. Close to every ecosystem's own order. */
export function compareVersions(ecosystem: Ecosystem, a: string, b: string): number {
  const staged = STAGED.has(ecosystem), gems = ecosystem === 'RubyGems', semver = !staged && !gems;
  const maven = ecosystem === 'Maven', words = maven ? MAVEN : STAGE;
  // 1.0-1 is another way to write 1.0.post1, except in Maven, where a1, b1 and m1 are short for alpha1, beta1 and milestone1.
  // In PyPI a word with no number has number 0: 1.0rc is 1.0rc0.
  const split = (rest: string) => (maven
    ? rest.replace(/(?<![a-z])[abm](?=\d)/g, letter => ({ a: 'alpha', b: 'beta' })[letter] ?? 'milestone')
    : rest.replace(/^-(?=\d)/, 'post').replace(/[a-z]+(?![a-z]|[-_.]?\d)/g, word => (ecosystem === 'PyPI' ? `${word}0` : word)));
  const read = (text: string) => {
    const [, epoch = '0', numbers = '', rest] = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)?([^+]*)/.exec(semver && ecosystem !== 'NuGet' ? text : text.toLowerCase())!;
    // SemVer compares each part between dots whole and with its case, but NuGet ignores case (alpha10 is before alpha9); the others split words from numbers.
    const parts = semver ? rest.match(/[A-Za-z\d][A-Za-z\d-]*/g) : (staged ? split(rest) : rest.replace(/-/g, '.pre.')).match(/\d+|[a-z]+/g);
    return { numbers: [epoch, ...numbers.split('.')].map(Number), rest: parts ?? [] };
  };
  const x = read(a), y = read(b);
  for (let i = 0; i < Math.max(x.numbers.length, y.numbers.length); i++) { const d = (x.numbers[i] ?? 0) - (y.numbers[i] ?? 0); if (d) return d; }
  for (let i = 0; i < Math.max(x.rest.length, y.rest.length); i++) {
    let [p, q] = [x.rest[i], y.rest[i]] as (string | undefined)[];
    // RubyGems reads a missing part as 0 (and 1.0-1 as 1.0.pre.1). Maven does so next to a number.
    if (gems || (maven && /^\d/.test(p ?? q ?? ''))) { p ??= '0'; q ??= '0'; }
    const isNumber = [p, q].map(part => part !== undefined && /^\d+$/.test(part));
    // Only the first part makes a pre-release: rc.1 is after rc. In SemVer a number is before a word; in RubyGems any word is before a number.
    const stage = (part: string | undefined, number: boolean) => {
      if (part === undefined) return 0;
      if (number) return maven ? 3 : i || gems ? 0.5 : -10;
      if (staged) return Object.hasOwn(words, part) ? words[part] : maven ? 2 : -5;
      return i && semver ? 0.6 : -5;
    };
    const d = isNumber[0] && isNumber[1] ? Number(p) - Number(q) : stage(p, isNumber[0]) - stage(q, isNumber[1]);
    if (d) return d;
    if (p !== undefined && q !== undefined && !isNumber[0] && p !== q && !(staged && Object.hasOwn(words, p) && Object.hasOwn(words, q))) return p < q ? -1 : 1;
  }
  return 0;
}

/** One finding per vulnerable package, with its most severe vulnerability's severity. One that no record rates counts as high. */
export function dependencyFinding(file: string, line: number, pkg: Dependency, vulns: readonly OsvVuln[]): ScanFinding {
  // Two databases often describe one vulnerability: the one that says how serious it is speaks for both.
  const same = (a: OsvVuln, b: OsvVuln) => a.aliases.includes(b.id) || b.aliases.includes(a.id) || a.aliases.some(id => b.aliases.includes(id));
  const rated = vulns.map(v => ({ ...v, severity: v.severity ?? vulns.find(o => o.severity && same(o, v))?.severity ?? 'high' as Severity }));
  const sorted: typeof rated = [];
  for (const v of rated.sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.id.localeCompare(b.id))) {
    const twin = sorted.find(o => same(o, v));
    if (!twin) sorted.push(v);
    else if (twin.fixed.length === 0) { twin.fixed = v.fixed; twin.ranges = v.ranges; }
  }
  const ids = sorted.slice(0, 5).map(v => v.id).join(', ') + (sorted.length > 5 ? ` and ${sorted.length - 5} more` : '');
  const count = sorted.length === 1 ? 'a known vulnerability' : `${sorted.length} known vulnerabilities`;
  // The first version that fixes one of them and that none of them affects. A fix on one release line can be affected on another.
  const order = (a: string, b: string) => compareVersions(pkg.ecosystem, a, b);
  const later = (v: OsvVuln) => v.fixed.filter(f => order(f, pkg.version) > 0).sort(order);
  const fixable = sorted.filter(v => later(v).length > 0);
  const open = sorted.length - fixable.length;
  const affects = (v: OsvVuln, version: string) => (v.ranges?.length
    ? v.ranges.some(r => (r.from === '0' || order(version, r.from) >= 0) && (r.fixed ? order(version, r.fixed) < 0 : !r.last || order(version, r.last) <= 0))
    : order(version, later(v)[0]) < 0);
  const upgrade = fixable.flatMap(later).sort(order).find(version => !fixable.some(v => affects(v, version)));
  const always = upgrade !== undefined && !fixable.some(v => v.ranges?.some(r => r.from !== '0' && order(r.from, upgrade) > 0));
  const listed = [...new Set(sorted.flatMap(v => v.fixed))].slice(0, 5);
  const malware = sorted.some(v => /^MAL-/.test(v.id));
  return {
    file, line, severity: sorted[0]?.severity ?? 'high', category: 'dependency', source: 'scan',
    title: malware ? `${pkg.name} ${pkg.version} is reported as malicious` : `${pkg.name} ${pkg.version} has ${count}`,
    why: `${sorted[0]?.summary ? `${sorted[0].summary.replace(/\.$/, '')}. ` : ''}This pull request adds ${pkg.name} ${pkg.version} (${pkg.ecosystem}). Advisories: ${ids}.`,
    suggestedFix: malware ? `Remove ${pkg.name} now. If it was installed anywhere, replace the keys on that computer.`
      : upgrade ? `Upgrade ${pkg.name} to ${upgrade}${always ? ' or later' : ''}.${open ? ` ${open} of them ${open === 1 ? 'has' : 'have'} no fixed version listed.` : ''}`
        : listed.length ? `Fixed versions listed: ${listed.join(', ')}. Check which one is right for you.`
          : `No fixed version is listed. Consider removing or replacing ${pkg.name}.`,
  };
}
