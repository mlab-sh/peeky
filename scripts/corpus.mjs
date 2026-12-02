// False-positive check on a real mailbox, 100 % local: node scripts/corpus.mjs <file.mbox | folder of .eml> [--all] [--verified] [--self=you@domain]
// --verified: pretend the receiving server's DMARC check passed (old corpora have no Authentication-Results), to
// measure what content, links and attachments alone trigger.
// Gmail export: takeout.google.com → Mail → .mbox. Prints the verdicts and every email that wasn't judged "ok".
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { analyze } from '../extension/eml.js';

const [path, ...flags] = process.argv.slice(2);
const flag = flags.includes('--all') ? '--all' : null, verified = flags.includes('--verified');
const self = flags.find(f => f.startsWith('--self='))?.slice(7) || '';
if (!path) { console.error('usage: node scripts/corpus.mjs <file.mbox | folder> [--all]'); process.exit(1); }

const mails = statSync(path).isDirectory()
  // every file is one email (.eml, or the bare numbered files of the SpamAssassin corpus), minus an mbox "From " first line
  ? readdirSync(path).filter(f => !f.startsWith('.') && f !== 'cmds').map(f => readFileSync(join(path, f), 'utf8').replace(/^From [^\n]*\n/, ''))
  // mbox: each message starts with a "From " line; quoted ">From " lines in bodies are left as they are.
  : readFileSync(path, 'utf8').split(/\r?\n(?=From \S+ )/).map(m => m.replace(/^From [^\n]*\n/, '')).filter(Boolean);

const count = { ok: 0, suspect: 0, danger: 0 }, codes = {}, kinds = {};
const flagged = [];
for (let raw of mails) {
  let r;
  if (verified) raw = `Authentication-Results: mx.google.com; dmarc=pass header.from=${/^From:.*?@([\w.-]+)/im.exec(raw)?.[1]}\r\n` + raw;
  try { r = analyze(raw, { self }); } catch (e) { console.error('parse error:', e.message); continue; }
  count[r.verdict]++;
  kinds[r.kind || 'other'] = (kinds[r.kind || 'other'] || 0) + 1;
  const bad = r.findings.filter(f => f.level === 'warn' || f.level === 'high');
  for (const f of bad) codes[f.code] = (codes[f.code] || 0) + 1;
  if (r.verdict !== 'ok' || flag === '--all') flagged.push(`${r.verdict.padEnd(7)} ${r.from} | ${r.subject.slice(0, 60)}\n         ${bad.map(f => `${f.code}:${f.level}`).join(' ')}`);
}
console.log(flagged.join('\n'));
console.log(`\n${mails.length} emails:`, count, kinds);
console.log('alerts by check:', Object.fromEntries(Object.entries(codes).sort((a, b) => b[1] - a[1])));
