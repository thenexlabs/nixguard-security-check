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
export const plain = (text: string) => text.replace(/\s+/g, ' ').replace(/[&<>|`*_~[\]()\\!#@:/]/g, c => `&#${c.charCodeAt(0)};`);

const LINK = 'https://nixguard.com/?utm_source=github&utm_medium=action&utm_campaign=security-check';

export function summary(result: ScanResult, failOn: FailOn): string {
  const { findings, checked, notes } = result;
  const stopped = findings.filter(f => fails(f.severity, failOn)).length;
  const lines = ['## NixGuard security check', ''];
  if (findings.length === 0) lines.push(notes.length ? 'Nothing found in what could be checked. Some things were not checked: see below.' : 'No leaked keys and no packages with known vulnerabilities in this pull request.');
  else {
    lines.push(`**${findings.length} ${findings.length === 1 ? 'thing' : 'things'} to look at.** ${stopped ? `${stopped} of them ${stopped === 1 ? 'stops' : 'stop'} this check.` : 'None of them stops this check.'}`, '');
    lines.push('| How serious | Where | What | What to do |', '|---|---|---|---|');
    for (const f of findings.slice(0, 200)) lines.push(`| ${f.severity} | ${plain(f.file)}, line ${f.line} | ${plain(f.title)}. ${plain(f.why)} | ${plain(f.suggestedFix)} |`);
    if (findings.length > 200) lines.push('', `And ${findings.length - 200} more.`);
  }
  if (notes.length) lines.push('', '**Not checked**', '', ...notes.map(note => `- ${plain(note)}`));
  lines.push('', `Checked ${checked.secretFiles} changed ${checked.secretFiles === 1 ? 'file' : 'files'} for keys and ${checked.packages} added ${checked.packages === 1 ? 'package' : 'packages'} against OSV.`);
  lines.push('', `By [NixGuard](${LINK}), which also watches computers and cloud accounts and gets companies ready for SOC 2.`, '');
  return lines.join('\n');
}
