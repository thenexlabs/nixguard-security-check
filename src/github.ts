// Reads one pull request from api.github.com. Every call is a GET with the workflow's own token.

const API = 'https://api.github.com';
const PAGE = 100;
/** GitHub lists at most this many files of a pull request. */
export const MAX_FILES = 3_000;
/** The git id of an empty file: GitHub sends no diff for one, and there is nothing in it to check. */
const EMPTY_BLOB = 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391';
const BINARY = /\.(png|jpe?g|gif|webp|ico|bmp|pdf|zip|gz|tgz|tar|7z|rar|woff2?|ttf|otf|eot|mp[34]|mov|avi|exe|dll|so|dylib|jar|class|wasm|bin|o|a|pyc)$/i;

export interface SourceFile { path: string; previousPath?: string; status: string; additions: number; deletions: number; patch: string | null; empty?: boolean }
export interface PullRequest { headSha: string; baseSha: string | null; files: SourceFile[]; changedFiles: number }

export const isBinaryPath = (path: string) => BINARY.test(path);
export const githubSegment = (value: string) => encodeURIComponent(value);

/** Our own words, safe to print. GitHub's error text is never shown. */
export class GithubError extends Error {}

async function isRateLimit(response: Response): Promise<boolean> {
  if (response.status === 429) return true;
  if (response.status !== 403) return false;
  if (response.headers.get('x-ratelimit-remaining') === '0') return true;
  const body = await response.clone().text().catch(() => '');
  return /secondary rate limit|rate limit exceeded/i.test(body.slice(0, 2_000));
}

async function request(token: string, signal: AbortSignal | undefined, path: string, accept: string): Promise<Response> {
  const response = await fetch(`${API}${path}`, {
    method: 'GET', redirect: 'error', signal: signal ? AbortSignal.any([AbortSignal.timeout(30_000), signal]) : AbortSignal.timeout(30_000),
    headers: { Authorization: `Bearer ${token}`, Accept: accept, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'NixGuard' },
  });
  if (response.status === 401) throw new GithubError('GitHub refused the token.');
  if (await isRateLimit(response)) throw new GithubError('GitHub is busy. Run this check again in a few minutes.');
  if (response.status === 403 || response.status === 404) {
    throw new GithubError('GitHub did not let this check read the pull request. Give the job these permissions: contents: read and pull-requests: read.');
  }
  if (!response.ok) throw new GithubError('GitHub could not be read. Run this check again later.');
  return response;
}

const githubGet = async (token: string, signal: AbortSignal | undefined, path: string) => (await request(token, signal, path, 'application/vnd.github+json')).json();

/** A file's bytes, or null when there are more than `maxBytes`. Counted as they arrive: a header can be missing or wrong. */
export async function githubRead(token: string, signal: AbortSignal | undefined, path: string, maxBytes: number): Promise<Uint8Array | null> {
  const response = await request(token, signal, path, 'application/vnd.github.raw');
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const part of response.body ?? []) {
    size += part.length;
    if (size > maxBytes) return null; // leaving the loop closes the connection
    parts.push(part);
  }
  return Buffer.concat(parts);
}

const sha = (value: unknown) => (typeof value === 'string' && /^[0-9a-f]{40}$/.test(value) ? value : null);

/** The changed files with their diffs, and the commit the branch started from: what main gained since is not this change. */
export async function readPullRequest(token: string, owner: string, repo: string, number: number, signal?: AbortSignal): Promise<PullRequest> {
  const root = `/repos/${githubSegment(owner)}/${githubSegment(repo)}`;
  const pull = await githubGet(token, signal, `${root}/pulls/${number}`);
  const headSha = sha(pull?.head?.sha);
  if (!headSha) throw new GithubError('GitHub returned an unexpected pull request.');
  const tip = sha(pull?.base?.sha);
  const start = tip ? await githubGet(token, signal, `${root}/compare/${tip}...${headSha}?per_page=1`).then(c => sha(c?.merge_base_commit?.sha), () => null) : null;
  const files: SourceFile[] = [];
  for (let page = 1; page <= MAX_FILES / PAGE; page++) {
    const items = await githubGet(token, signal, `${root}/pulls/${number}/files?per_page=${PAGE}&page=${page}`);
    if (!Array.isArray(items)) throw new GithubError('GitHub returned an unexpected list of files.');
    for (const item of items) {
      if (typeof item?.filename !== 'string') continue;
      files.push({
        path: item.filename, status: String(item.status ?? ''), additions: Number(item.additions) || 0, deletions: Number(item.deletions) || 0,
        patch: typeof item.patch === 'string' ? item.patch : null,
        ...(item.sha === EMPTY_BLOB ? { empty: true } : {}),
        ...(typeof item.previous_filename === 'string' ? { previousPath: item.previous_filename } : {}),
      });
    }
    if (items.length < PAGE) break;
  }
  return { headSha, baseSha: start ?? tip, files, changedFiles: Number(pull.changed_files) || files.length };
}
