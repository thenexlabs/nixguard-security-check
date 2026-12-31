// Runs both checks on one pull request. Only api.github.com and api.osv.dev are called. OSV is sent an ecosystem, a
// package name and a version for each package the pull request adds, and nothing else: no code and no repository name.
// Whatever could not be checked goes in `notes`, so that a result never looks more complete than it is.
import { githubRead, githubSegment, isBinaryPath, type SourceFile } from './github.ts';
import {
  dependencyFinding, introducedDependencies, introducedUnread, isDependencyFile, isReadableDependencyFile, isUnreadLockFile, lineOf, OSV_ID, packageName, readOsvVuln, scanSecrets,
  type Dependency, type OsvVuln, type ScanFinding,
} from './scan.ts';

const OSV = 'https://api.osv.dev/v1';
/** Dependency files read per pull request, at their first and last commit. */
const MAX_DEP_FILES = 50;
const MAX_FILE_BYTES = 10_000_000;
const MAX_PACKAGES = 5_000;
const MAX_VULN_DETAILS = 1_000;
const OSV_BATCH = 500;
/** Files without a diff that are read whole. */
const MAX_WHOLE_READS = 150;
const AT_ONCE = 8;

export interface ScanResult {
  findings: ScanFinding[];
  checked: { secretFiles: number; dependencyFiles: number; packages: number };
  notes: string[];
}

type Fetch = typeof fetch;
class OsvError extends Error { readonly status: number; constructor(status: number) { super(`OSV answered ${status}`); this.status = status; } }

async function inTurns<T, R>(items: readonly T[], work: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += AT_ONCE) out.push(...await Promise.all(items.slice(i, i + AT_ONCE).map(work)));
  return out;
}

async function osvJson(fetchImpl: Fetch, url: string, init: RequestInit, signal?: AbortSignal): Promise<unknown> {
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetchImpl(url, {
        ...init, redirect: 'error',
        signal: signal ? AbortSignal.any([AbortSignal.timeout(20_000), signal]) : AbortSignal.timeout(20_000),
        headers: { 'Content-Type': 'application/json', 'User-Agent': 'NixGuard' },
      });
      if (!response.ok) throw new OsvError(response.status);
      return await response.json();
    } catch (error) {
      if (signal?.aborted || attempt >= 3 || (error instanceof OsvError && error.status < 500 && error.status !== 429)) throw error;
      await new Promise(done => setTimeout(done, attempt * 500));
    }
  }
}

/** The OSV ids for each package, in the same order; null for a package OSV refuses to look up. */
async function queryOsv(fetchImpl: Fetch, packages: readonly Dependency[], signal?: AbortSignal): Promise<(string[] | null)[]> {
  if (packages.length > OSV_BATCH) {
    const out: (string[] | null)[] = [];
    for (let i = 0; i < packages.length; i += OSV_BATCH) out.push(...await queryOsv(fetchImpl, packages.slice(i, i + OSV_BATCH), signal));
    return out;
  }
  const found = packages.map(() => [] as string[]);
  let ask = packages.map((p, at) => ({ at, query: { package: { ecosystem: p.ecosystem, name: p.ecosystem === 'PyPI' ? packageName('PyPI', p.name) : p.name }, version: p.version } as Record<string, unknown> }));
  for (let page = 0; ask.length > 0; page++) {
    if (page >= 50) throw new Error('OSV never finished its answer.');
    let data: { results?: unknown };
    try {
      data = await osvJson(fetchImpl, `${OSV}/querybatch`, { method: 'POST', body: JSON.stringify({ queries: ask.map(a => a.query) }) }, signal) as { results?: unknown };
    } catch (error) {
      // One name OSV can't take refuses the whole list: halve it until that name stands alone.
      if (!(error instanceof OsvError) || error.status !== 400) throw error;
      if (packages.length === 1) return [null];
      const half = packages.length >> 1;
      return [...await queryOsv(fetchImpl, packages.slice(0, half), signal), ...await queryOsv(fetchImpl, packages.slice(half), signal)];
    }
    // OSV answers one result per package. Fewer means some were never looked up: that is not "no vulnerabilities".
    const results = Array.isArray(data?.results) ? data.results as ({ vulns?: unknown; next_page_token?: unknown } | null)[] : [];
    if (results.length !== ask.length) throw new Error('OSV answered for fewer packages than asked.');
    const more: typeof ask = [];
    results.forEach((result, i) => {
      for (const v of Array.isArray(result?.vulns) ? result.vulns as { id?: unknown }[] : []) if (typeof v?.id === 'string' && OSV_ID.test(v.id)) found[ask[i].at].push(v.id);
      if (typeof result?.next_page_token === 'string' && result.next_page_token) more.push({ at: ask[i].at, query: { ...ask[i].query, page_token: result.next_page_token } });
    });
    ask = more;
  }
  return found;
}

/** Text from a file's bytes, or null for a file that is not text. UTF-16 is what PowerShell's ">" writes. */
export function decode(bytes: Uint8Array): { text: string; isText: boolean } {
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : null;
  if (utf16) return { text: new TextDecoder(utf16).decode(bytes), isText: true };
  const text = new TextDecoder().decode(bytes);
  // One stray NUL makes git call a file binary. Take them out and look anyway.
  return text.includes('\0') ? { text: text.replaceAll('\0', ''), isText: false } : { text, isText: true };
}

/** Never throws for OSV trouble; GitHub errors do throw. */
export async function scanPullRequest(
  token: string, owner: string, repo: string, pull: { headSha: string; baseSha: string | null; files: SourceFile[] },
  opts: { signal?: AbortSignal; fetchImpl?: Fetch; ignoreAdvisories?: readonly string[] } = {},
): Promise<ScanResult> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const notes: string[] = [];
  const files = pull.files.filter(f => f.status !== 'removed');
  const findings = scanSecrets(files);
  let secretFiles = files.filter(f => f.patch !== null).length;
  const repoPath = `/repos/${githubSegment(owner)}/${githubSegment(repo)}/contents`;
  const read = async (path: string, sha: string) => {
    const bytes = await githubRead(token, opts.signal, `${repoPath}/${path.split('/').map(githubSegment).join('/')}?ref=${sha}`, MAX_FILE_BYTES);
    return bytes && decode(bytes);
  };

  // GitHub sends no diff for a large file, or for one git takes for binary, which one odd byte or a line in
  // .gitattributes is enough for. Those are read at both commits, and the lines that are new are checked.
  const noPatch = files.filter(f => f.patch === null && !f.empty);
  const whole = await inTurns(noPatch.slice(0, MAX_WHOLE_READS), async file => {
    try {
      const head = await read(file.path, pull.headSha);
      const base = file.status === 'added' ? { text: '', isText: true } : pull.baseSha ? await read(file.previousPath ?? file.path, pull.baseSha) : null;
      if (!head || !base) return false;
      const old = new Set(base.text.split('\n'));
      const patch = ['@@ -0,0 +1 @@', ...head.text.split('\n').map(line => `${old.has(line) ? ' ' : '+'}${line}`)].join('\n');
      const isText = head.isText && !isBinaryPath(file.path);
      findings.push(...scanSecrets([{ path: file.path, status: file.status, patch }]).filter(f => isText || f.severity === 'critical' || f.severity === 'high'));
      return true;
    } catch (error) {
      if (opts.signal?.aborted) throw error;
      return false;
    }
  });
  const read1 = whole.filter(Boolean).length;
  secretFiles += read1;
  const missed = noPatch.length - read1;
  if (missed > 0) notes.push(`${missed} ${missed === 1 ? 'file was' : 'files were'} too large to read or could not be read, so ${missed === 1 ? 'it was' : 'they were'} not checked for keys.`);

  const depFiles = files.filter(f => isDependencyFile(f.path));
  if (depFiles.length > MAX_DEP_FILES) notes.push(`Only the first ${MAX_DEP_FILES} of ${depFiles.length} lock files were checked for packages.`);
  const unread = files.filter(f => isUnreadLockFile(f.path)).map(f => f.path);
  if (unread.length > 0) notes.push(`This check cannot read ${unread.slice(0, 5).join(', ')}${unread.length > 5 ? ` and ${unread.length - 5} more` : ''} yet, so the packages in ${unread.length === 1 ? 'it' : 'them'} were not checked.`);
  const introduced: { file: string; head: string; pkg: Dependency }[] = [];
  for (const file of depFiles.slice(0, MAX_DEP_FILES)) {
    const head = (await read(file.path, pull.headSha))?.text;
    if (head === undefined) { notes.push(`${file.path} is too large, so its packages were not checked.`); continue; }
    if (!isReadableDependencyFile(file.path, head)) { notes.push(`${file.path} could not be read as a lock file, so its packages were not checked.`); continue; }
    if (/(^|\/)deno\.lock$/.test(file.path) && /"jsr"\s*:\s*\{\s*"|"jsr:/.test(head)) notes.push(`${file.path} contains JSR packages. OSV does not cover them, so they were not checked.`);
    // A file that was something else before, and is renamed to a lock file, adds every package in it.
    const before = file.previousPath ?? file.path;
    const base = file.status === 'added' || !pull.baseSha || !isDependencyFile(before) ? null : (await read(before, pull.baseSha).catch(() => null))?.text ?? null;
    for (const pkg of introducedDependencies(file.path, base, head)) introduced.push({ file: file.path, head, pkg });
    const odd = introducedUnread(file.path, base, head);
    if (odd.length > 0) {
      // Only the line number: the entry itself can hold a password, for example in the address of a private package.
      const line = head.split('\n').findIndex(text => text.includes(odd[0])) + 1;
      notes.push(`${file.path}: ${odd.length} added ${odd.length === 1 ? 'entry names' : 'entries name'} no exact version this check can look up${line > 0 ? `, the first on line ${line}` : ''}.`);
    }
  }
  // One OSV query per distinct package, even when several lock files add it.
  const unique = new Map<string, (typeof introduced)[number]>();
  for (const item of introduced) { const key = `${item.pkg.ecosystem}:${item.pkg.name}@${item.pkg.version}`; if (!unique.has(key)) unique.set(key, item); }
  const items = [...unique.values()].slice(0, MAX_PACKAGES);
  if (unique.size > MAX_PACKAGES) notes.push(`Only the first ${MAX_PACKAGES} of ${unique.size} added packages were checked.`);

  let packages = 0;
  if (items.length > 0) {
    try {
      const ids = await queryOsv(fetchImpl, items.map(item => item.pkg), opts.signal);
      const refused = items.filter((_, i) => ids[i] === null);
      if (refused.length > 0) notes.push(`OSV could not look up ${refused.length} added ${refused.length === 1 ? 'package' : 'packages'}, such as ${refused[0].pkg.name} ${refused[0].pkg.version}.`);
      const wanted = [...new Set(ids.flatMap(list => list ?? []))];
      const details = new Map<string, unknown>();
      await inTurns(wanted.slice(0, MAX_VULN_DETAILS), async id => {
        const record = await osvJson(fetchImpl, `${OSV}/vulns/${encodeURIComponent(id)}`, { method: 'GET' }, opts.signal).catch(() => null);
        if (record) details.set(id, record);
      });
      if (opts.signal?.aborted) throw new Error('Out of time.');
      const unknown = wanted.length - details.size;
      if (unknown > 0) notes.push(`${unknown} of the known vulnerabilities could not be read in full, so ${unknown === 1 ? 'it is' : 'they are'} counted as high.`);
      const ignored = new Set((opts.ignoreAdvisories ?? []).map(id => id.toUpperCase()));
      items.forEach((item, i) => {
        const vulns = (ids[i] ?? []).map(id => readOsvVuln(details.get(id), item.pkg) ?? ({ id, aliases: [], severity: null, fixed: [] } satisfies OsvVuln))
          .filter(v => ![v.id, ...v.aliases].some(id => ignored.has(id.toUpperCase())));
        if (vulns.length > 0) findings.push(dependencyFinding(item.file, lineOf(item.head, item.pkg.name), item.pkg, vulns));
      });
      packages = items.length - refused.length;
    } catch (error) {
      if (opts.signal?.aborted) throw error;
      notes.push('The vulnerability database (OSV) could not be reached, so packages were not checked. Run this check again later.');
    }
  }
  const rank = { critical: 0, high: 1, medium: 2, low: 3 } as const;
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  return { findings, checked: { secretFiles, dependencyFiles: Math.min(depFiles.length, MAX_DEP_FILES), packages }, notes };
}
