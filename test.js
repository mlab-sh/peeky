import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze } from './extension/eml.js';
import { LANGS, localize } from './extension/i18n.js';

const r = analyze(readFileSync('samples/phish.eml', 'utf8'));
const has = code => assert.ok(r.findings.some(f => f.code === code), `missing finding: ${code}\n${JSON.stringify(r.findings, null, 2)}`);
assert.equal(r.verdict, 'danger');
assert.equal(r.subject, 'Compte suspendu');
['spf_fail', 'dkim_fail', 'dmarc_fail', 'display_spoof', 'return_path', 'reply_to', 'link_mismatch', 'link_ip', 'attachment'].forEach(has);
assert.deepEqual(r.findings.find(f => f.code === 'link_mismatch').args, ['www.paypal.com', 'login.paypa1-secure.ru']);

// Every language has exactly the English keys, every finding code is translated, and localize() fills $1/$2.
const en = JSON.parse(readFileSync('extension/_locales/en/messages.json', 'utf8'));
for (const lang of Object.keys(LANGS)) {
  const msgs = JSON.parse(readFileSync(`extension/_locales/${lang}/messages.json`, 'utf8'));
  assert.deepEqual(Object.keys(msgs).sort(), Object.keys(en).sort(), `${lang}: keys differ from en`);
}
for (const f of r.findings) assert.ok(en['f_' + f.code], `missing f_${f.code}`);
const t = (k, a = []) => (en[k]?.message ?? k).replace(/\$(\d)/g, (_, i) => a[i - 1] ?? '');
const view = localize(r, t, { showSafe: false });
assert.ok(view.findings.some(f => f.text === 'A link shows www.paypal.com but actually takes you to login.paypa1-secure.ru'));
assert.equal(localize(null, t, {}).verdict, 'error');

const clean = analyze([
  'Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass',
  'From: Alice <alice@example.com>', 'Return-Path: <bounce@mail.example.com>', 'Subject: Salut',
  'Content-Type: text/html', '', '<a href="https://www.example.com/a">example.com</a>',
].join('\r\n'));
assert.equal(clean.verdict, 'ok', JSON.stringify(clean.findings));
const wrapped = (href, text) => analyze(['From: a@ostral.ai', 'Content-Type: text/html', '', `<a href="${href}">${text}</a>`].join('\r\n'))
  .findings.find(f => f.code === 'link_mismatch');
assert.equal(wrapped('https://www.google.com/url?q=https://ostral.ai/x&amp;sa=D', 'ostral.ai'), undefined);
assert.deepEqual(wrapped('https://www.google.com/url?q=https://evil.ru/x', 'ostral.ai').args, ['ostral.ai', 'evil.ru']);
assert.equal(localize(clean, t, { showSafe: false }).hidden, true);

// Gmail layout: folded Authentication-Results from mx.google.com.
const gmail = (auth, from = 'Quentin <q@ostral.ai>', self) => analyze([
  'ARC-Authentication-Results: i=1; mx.google.com; dkim=fail; spf=fail',
  `Return-Path: <${/<(.+)>/.exec(from)[1]}>`, ...auth, `From: ${from}`, 'Content-Type: text/plain', '', 'Bonjour'].join('\r\n'), { self });
const codes = r => r.findings.map(f => f.code).sort().join(',');
const passAll = ['Authentication-Results: mx.google.com;', '       dkim=pass header.i=@ostral.ai header.s=google;',
  '       spf=pass (google.com: domain of q@ostral.ai) smtp.mailfrom=q@ostral.ai;', '       dmarc=pass (p=NONE) header.from=ostral.ai'];
assert.equal(codes(gmail(passAll)), 'auth_ok');
// No DMARC record but SPF/DKIM pass for the sender's own domain: identity holds, minor note only.
const noDmarc = gmail(passAll.slice(0, 3).map(l => l.replace(/;$/, '')).map((l, i) => i === 1 ? l + ';' : l));
assert.equal(noDmarc.verdict, 'ok'); assert.equal(codes(noDmarc), 'auth_ok,dmarc_missing');
// ...but passing for some other domain does not vouch for the visible sender.
assert.equal(gmail(['Authentication-Results: mx.google.com; dkim=pass header.i=@mailer.com; spf=pass smtp.mailfrom=b@mailer.com']).verdict, 'suspect');
// Your own sent mail has no Authentication-Results; a forged "from you" arrives with one and fails.
assert.equal(codes(gmail([], 'Me <me@gmail.com>', 'me@gmail.com')), 'own_message');
assert.equal(gmail([], 'Me <me@gmail.com>', 'me@gmail.com').verdict, 'ok');
assert.equal(gmail(['Authentication-Results: mx.google.com; spf=fail; dkim=none; dmarc=fail'], 'Me <me@gmail.com>', 'me@gmail.com').verdict, 'danger');
assert.equal(gmail([], 'Quentin <q@ostral.ai>', 'me@gmail.com').verdict, 'suspect');

// Expert mode adds the raw facts; off by default.
assert.equal(localize(r, t, {}).details, undefined);
const rows = Object.fromEntries(localize(gmail(passAll), t, { expert: true }).details);
assert.equal(rows.SPF, 'pass'); assert.equal(rows['DKIM domain'], 'ostral.ai'); assert.equal(rows['Auth server'], 'mx.google.com');
for (const lang of Object.keys(LANGS)) {
  const msgs = JSON.parse(readFileSync(`extension/_locales/${lang}/messages.json`, 'utf8'));
  for (const c of ['own_message', 'dmarc_missing']) assert.ok(msgs['f_' + c], `${lang}: f_${c}`);
}
console.log('ok');
