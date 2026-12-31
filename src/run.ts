// Runs both checks on one pull request. Only api.github.com and api.osv.dev are called. OSV is sent an ecosystem, a
// package name and a version for each package the pull request adds, and nothing else: no code and no repository name.
// If OSV cannot be reached the secret check still runs, and the result says the packages were not checked.
import { githubGet, githubSegment, isBinaryPath, type SourceFile } from './github.ts';
import {
  dependencyFinding, introducedDependencies, isDependencyFile, isReadableDependencyFile, isUnreadLockFile, lineOf, OSV_ID, readOsvVuln, scanSecrets,
  type Dependency, type OsvVuln, type ScanFinding,
} from './scan.ts';

const OSV = 'https://api.osv.dev/v1';
/** Dependency files read per pull request; each at most MAX_DEP_FILE_BYTES, at its base and head commit. */
export const MAX_DEP_FILES = 10;
export const MAX_DEP_FILE_BYTES = 5_000_000;
/** Packages sent to OSV per pull request, and vulnerability records read for details. */
export const MAX_PACKAGES = 2_000;
export const MAX_VULN_DETAILS = 40;
const OSV_BATCH = 500;
/** Files without a diff that are read whole; more are reported as not checked. */
const MAX_WHOLE_READS = 20;

export interface ScanResult {
  findings: ScanFinding[];
  checked: { secretFiles: number; dependencyFiles: number; packages: number };
  notes: string[];
}

type Fetch = typeof fetch;

async function osvJson(fetchImpl: Fetch, url: string, init: RequestInit, signal?: AbortSignal): Promise<unknown> {
  const response = await fetchImpl(url, {
    ...init, redirect: 'error',
    signal: signal ? AbortSignal.any([AbortSignal.timeout(15_000), signal]) : AbortSignal.timeout(15_000),
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'NixGuard' },
  });
  if (!response.ok) throw new Error(`OSV answered ${response.status}`);
  return response.json();
}

/** The OSV ids for each package, in the same order. */
async function queryOsv(fetchImpl: Fetch, packages: readonly Dependency[], signal?: AbortSignal): Promise<string[][]> {
  const out: string[][] = [];
  for (let start = 0; start < packages.length; start += OSV_BATCH) {
    const batch = packages.slice(start, start + OSV_BATCH);
    const data = await osvJson(fetchImpl, `${OSV}/querybatch`, {
      method: 'POST',
      body: JSON.stringify({ queries: batch.map(p => ({ package: { ecosystem: p.ecosystem, name: p.name }, version: p.version })) }),
    }, signal) as { results?: unknown };
    // OSV answers one result per package. Fewer means some were never looked up: that is not "no vulnerabilities".
    const results = Array.isArray(data?.results) ? data.results : [];
    if (results.length !== batch.length) throw new Error('OSV answered for fewer packages than asked.');
    for (let i = 0; i < batch.length; i++) {
      const vulns = (results[i] as { vulns?: unknown } | undefined)?.vulns;
      out.push((Array.isArray(vulns) ? vulns : []).map(v => (v as { id?: unknown })?.id)
        .filter((id): id is string => typeof id === 'string' && OSV_ID.test(id)).slice(0, 50));
    }
  }
  return out;
}

/**
 * Runs both free checks on a pull request's files (from readPullRequest). Never throws for OSV trouble; GitHub
 * errors do throw.
 */
export async function scanPullRequest(
  token: string, owner: string, repo: string, pull: { headSha: string; baseSha: string | null; files: SourceFile[] },
  opts: { signal?: AbortSignal; fetchImpl?: Fetch; ignoreAdvisories?: ReadonlySet<string> } = {},
): Promise<ScanResult> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const notes: string[] = [];
  const findings = scanSecrets(pull.files);
  let secretFiles = pull.files.filter(f => f.status !== 'removed' && typeof f.patch === 'string').length;
  const depFiles = pull.files.filter(f => f.status !== 'removed' && isDependencyFile(f.path));
  if (depFiles.length > MAX_DEP_FILES) notes.push(`Only the first ${MAX_DEP_FILES} of ${depFiles.length} dependency files were checked.`);
  const repoPath = `/repos/${githubSegment(owner)}/${githubSegment(repo)}/contents`;
  const read = async (path: string, sha: string, quiet = false) => {
    try {
      return await githubGet(token, opts.signal, `${repoPath}/${path.split('/').map(githubSegment).join('/')}?ref=${sha}`, true, MAX_DEP_FILE_BYTES) as string;
    } catch (error) {
      if (error instanceof Error && /too large/.test(error.message)) { if (!quiet) notes.push(`${path} is too large to check.`); return null; }
      throw error;
    }
  };
  // Images and other binaries, empty files and plain renames never have a diff and add no line: nothing was missed there.
  // The rest is read at both commits instead: the lines that are new are checked, and a binary or a mode change has none.
  const noPatch = pull.files.filter(f => f.status !== 'removed' && typeof f.patch !== 'string' && !f.empty
    && !isBinaryPath(f.path) && !(f.status === 'renamed' && !f.additions && !f.deletions));
  const checkWhole = async (file: SourceFile) => {
    try {
      const head = await read(file.path, pull.headSha, true);
      if (head === null) return false;
      if (head.slice(0, 8_000).includes('\0')) return true;
      const base = file.status === 'added' ? '' : pull.baseSha ? await read(file.previousPath ?? file.path, pull.baseSha, true) : null;
      if (base === null) return false;
      const old = new Set(base.split('\n'));
      const patch = ['@@ -0,0 +1 @@', ...head.split('\n').map(line => `${old.has(line) ? ' ' : '+'}${line}`)].join('\n');
      findings.push(...scanSecrets([{ path: file.path, status: file.status, patch }]));
      secretFiles++;
      return true;
    } catch (error) {
      if (opts.signal?.aborted) throw error;
      return false; // could not be read: say it was not checked
    }
  };
  let wholeChecked = 0;
  for (let i = 0; i < Math.min(noPatch.length, MAX_WHOLE_READS); i += 4) {
    wholeChecked += (await Promise.all(noPatch.slice(i, Math.min(i + 4, MAX_WHOLE_READS)).map(checkWhole))).filter(Boolean).length;
  }
  const noDiff = noPatch.length - wholeChecked;
  if (noDiff > 0) notes.push(`${noDiff} file${noDiff === 1 ? ' was' : 's were'} too large to read or could not be read, so ${noDiff === 1 ? 'it was' : 'they were'} not checked for secrets.`);
  const unread = pull.files.filter(f => f.status !== 'removed' && isUnreadLockFile(f.path)).map(f => f.path);
  if (unread.length > 0) notes.push(`NixGuard cannot read ${unread.slice(0, 5).join(', ')}${unread.length > 5 ? ` and ${unread.length - 5} more` : ''} yet, so the packages in ${unread.length === 1 ? 'it' : 'them'} were not checked.`);
  const introduced: { file: string; head: string; pkg: Dependency }[] = [];
  for (const file of depFiles.slice(0, MAX_DEP_FILES)) {
    const head = await read(file.path, pull.headSha);
    if (head === null) continue;
    if (!isReadableDependencyFile(file.path, head)) { notes.push(`${file.path} could not be read as a dependency file, so its packages were not checked.`); continue; }
    if (/(^|\/)deno\.lock$/.test(file.path) && /"jsr"\s*:\s*\{\s*"|"jsr:/.test(head)) notes.push(`${file.path} contains JSR packages. OSV does not cover them, so they were not checked.`);
    const basePath = file.previousPath ?? file.path;
    const base = file.status === 'added' || !pull.baseSha ? null : await read(basePath, pull.baseSha).catch(() => null);
    for (const pkg of introducedDependencies(file.path, base, head)) introduced.push({ file: file.path, head, pkg });
  }
  // One OSV query per distinct package, even when several lock files add it.
  const unique = new Map<string, Dependency>();
  for (const item of introduced) unique.set(`${item.pkg.ecosystem}:${item.pkg.name}@${item.pkg.version}`, item.pkg);
  const packages = [...unique.values()].slice(0, MAX_PACKAGES);
  if (unique.size > MAX_PACKAGES) notes.push(`Only the first ${MAX_PACKAGES} of ${unique.size} added packages were checked.`);

  if (packages.length > 0) {
    try {
      const ids = (await queryOsv(fetchImpl, packages, opts.signal)).map(list => list.filter(id => !opts.ignoreAdvisories?.has(id)));
      const details = new Map<string, unknown>();
      const wanted = [...new Set(ids.flat())];
      for (const id of wanted.slice(0, MAX_VULN_DETAILS)) {
        details.set(id, await osvJson(fetchImpl, `${OSV}/vulns/${encodeURIComponent(id)}`, { method: 'GET' }, opts.signal).catch(() => null));
      }
      const unknown = wanted.filter(id => !details.get(id)).length;
      if (unknown > 0) notes.push(`${unknown} of the known vulnerabilities could not be read in full, so ${unknown === 1 ? 'it is' : 'they are'} counted as medium.`);
      packages.forEach((pkg, i) => {
        if (ids[i].length === 0) return;
        const vulns = ids[i].map(id => readOsvVuln(details.get(id), pkg) ?? ({ id, severity: 'medium', fixed: [] } satisfies OsvVuln));
        const where = introduced.find(item => item.pkg === pkg) ?? introduced.find(item => item.pkg.name === pkg.name)!;
        findings.push(dependencyFinding(where.file, lineOf(where.head, pkg.name), pkg, vulns));
      });
    } catch (error) {
      if (opts.signal?.aborted) throw error;
      notes.push('The vulnerability database (OSV) could not be reached, so dependencies were not checked. Try again later.');
    }
  }
  const rank = { critical: 0, high: 1, medium: 2, low: 3 } as const;
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  return { findings, checked: { secretFiles, dependencyFiles: Math.min(depFiles.length, MAX_DEP_FILES), packages: packages.length }, notes };
}
