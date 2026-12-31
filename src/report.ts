// What the person sees: annotations on the lines, and the summary of the run. File names, package names and advisory
// text come from other people, so every value is escaped for the place it is written to.
import type { ScanFinding, Severity } from './scan.ts';
import type { ScanResult } from './run.ts';

export const LEVELS = ['critical', 'high', 'medium', 'low'] as const;
export type FailOn = Severity | 'never';
export const fails = (severity: Severity, failOn: FailOn) => failOn !== 'never' && LEVELS.indexOf(severity) <= LEVELS.indexOf(failOn);

const data = (text: string) => text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const property = (text: string) => data(text).replace(/:/g, '%3A').replace(/,/g, '%2C');

export function annotation(finding: ScanFinding, failOn: FailOn): string {
  const kind = fails(finding.severity, failOn) ? 'error' : 'warning';
  return `::${kind} file=${property(finding.file)},line=${finding.line},title=${property(finding.title)}::${data(`${finding.why} ${finding.suggestedFix}`)}`;
}
export const warning = (text: string) => `::warning::${data(text)}`;
export const error = (text: string) => `::error::${data(text)}`;

/** Plain text inside a Markdown table: every character Markdown or HTML gives a meaning is written as its number. */
export const plain = (text: string, max = 1_000) => (text.length > max ? `${text.slice(0, max)}…` : text).replace(/\s+/g, ' ').replace(/[&<>|`*_~[\]()\\!#@:/.$]/g, c => `&#${c.charCodeAt(0)};`);

const LINK = 'https://nixguard.com/?utm_source=github&utm_medium=action&utm_campaign=security-check';

/** GitHub drops a summary over 1 MiB. */
const MAX_ROWS_LENGTH = 700_000;

export function summary(result: ScanResult, failOn: FailOn, leftOut = 0): string {
  const { findings, checked, notes } = result;
  const stopped = findings.filter(f => fails(f.severity, failOn)).length;
  const lines = ['## NixGuard security check', ''];
  if (findings.length === 0) lines.push(notes.length ? 'Nothing found in what could be checked. Some things were not checked: see below.' : 'No leaked keys in the lines this pull request adds, and no known vulnerabilities in the packages it adds to lock files.');
  else {
    lines.push(`**${findings.length} ${findings.length === 1 ? 'thing' : 'things'} to look at.** ${stopped ? `${stopped} of them ${stopped === 1 ? 'stops' : 'stop'} this check.` : 'None of them stops this check.'}`, '');
    lines.push('| How serious | Where | What | What to do |', '|---|---|---|---|');
    let shown = 0, length = 0;
    for (const f of findings.slice(0, 200)) {
      const row = `| ${f.severity} | ${plain(f.file, 200)}, line ${f.line} | ${plain(f.title, 300)}. ${plain(f.why)} | ${plain(f.suggestedFix)} |`;
      if ((length += Buffer.byteLength(row)) > MAX_ROWS_LENGTH) break;
      lines.push(row); shown++;
    }
    if (findings.length > shown) lines.push('', `And ${findings.length - shown} more, less serious than these or as serious.`);
  }
  if (notes.length) lines.push('', '**Not checked**', '', ...notes.slice(0, 100).map(note => `- ${plain(note)}`));
  if (leftOut > 0) lines.push('', `${leftOut} changed ${leftOut === 1 ? 'file is' : 'files are'} left out by the ignore-paths setting.`);
  lines.push('', `Checked ${checked.secretFiles} changed ${checked.secretFiles === 1 ? 'file' : 'files'} for keys and ${checked.packages} added ${checked.packages === 1 ? 'package' : 'packages'} against OSV.`);
  lines.push('', `By [NixGuard](${LINK}), which also watches computers and cloud accounts and gets companies ready for SOC 2.`, '');
  return lines.join('\n');
}
