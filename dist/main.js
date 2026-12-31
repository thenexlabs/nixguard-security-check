// Reads the inputs and the event, runs the checks and reports.
import { appendFileSync, readFileSync } from 'node:fs';
import { GithubError, readPullRequest } from './github.js';
import { annotation, error, fails, LEVELS, summary, warning,             } from './report.js';
import { scanPullRequest } from './run.js';

const list = (value                    ) => (value ?? '').split(/[\n,]/).map(v => v.trim()).filter(Boolean);
const isFailOn = (value        )                  => value === 'never' || (LEVELS                     ).includes(value);

/** A file, or a folder with everything under it. */
export const isIgnored = (path        , ignored                   ) =>
  ignored.some(item => { const clean = item.replace(/^\.?\//, '').replace(/\/+$/, ''); return clean !== '' && (path === clean || path.startsWith(`${clean}/`)); });

/** Returns the exit code. */
export async function main(env                   , print                        )                  {
  const failOn = (env['INPUT_FAIL-ON'] || 'high').trim().toLowerCase();
  if (!isFailOn(failOn)) { print(error('fail-on must be critical, high, medium, low or never.')); return 1; }
  if ((env.GITHUB_SERVER_URL ?? 'https://github.com') !== 'https://github.com') { print(error('This check runs on github.com only.')); return 1; }
  const token = env.INPUT_TOKEN?.trim();
  if (!token) { print(error('No GitHub token. Leave the token input out to use the one GitHub makes for the job.')); return 1; }
  let number         ;
  try { number = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH ?? '', 'utf8'))?.pull_request?.number; } catch { /* no event file */ }
  if (typeof number !== 'number' || !Number.isInteger(number) || number < 1) {
    print(warning('Nothing was checked: this check reads pull requests. Start the workflow with "on: pull_request".'));
    return 0;
  }
  const [owner = '', repo = ''] = (env.GITHUB_REPOSITORY ?? '').split('/');
  const signal = AbortSignal.timeout(10 * 60_000);
  try {
    const pull = await readPullRequest(token, owner, repo, number, signal);
    const ignored = list(env['INPUT_IGNORE-PATHS']);
    const files = pull.files.filter(file => !isIgnored(file.path, ignored));
    const result = await scanPullRequest(token, owner, repo, { ...pull, files }, { signal, ignoreAdvisories: list(env['INPUT_IGNORE-ADVISORIES']) });
    const stopIfIncomplete = env['INPUT_FAIL-IF-INCOMPLETE']?.trim().toLowerCase() === 'true';
    const skipped = pull.files.length - files.length;
    if (pull.changedFiles > pull.files.length) result.notes.push(`GitHub lists only ${pull.files.length} of the ${pull.changedFiles} changed files, so the rest were not checked.`);
    const complete = result.notes.length === 0;
    // GitHub shows the first ten errors and ten warnings of a step on the pull request, so what was not checked goes first.
    for (const note of result.notes.slice(0, 5)) print(warning(note));
    for (const finding of result.findings.slice(0, 100)) print(annotation(finding, failOn));
    if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, summary(result, failOn, skipped));
    if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `findings=${result.findings.length}\ncomplete=${complete}\n`);
    const stopped = result.findings.filter(f => fails(f.severity, failOn)).length;
    print(`${result.findings.length} found, ${stopped} at or above "${failOn}".`);
    if (complete || !stopIfIncomplete) return stopped > 0 ? 1 : 0;
    print(error('Some things could not be checked, and fail-if-incomplete is on. The summary lists them.'));
    return 1;
  } catch (cause) {
    // A check that could not run must not look like one that passed.
    print(error(cause instanceof GithubError ? cause.message : 'The check could not finish. Run it again.'));
    return 1;
  }
}
