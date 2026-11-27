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
  'Date: Thu, 27 Nov 2026 07:56:00 -0800', 'Message-ID: <abc123@mail.example.com>',
  'Content-Type: text/html', '', '<a href="https://www.example.com/a">example.com</a>',
].join('\r\n'));
assert.equal(clean.verdict, 'ok', JSON.stringify(clean.findings));
const wrapped = (href, text) => analyze(['From: a@ostral.ai', 'Content-Type: text/html', '', `<a href="${href}">${text}</a>`].join('\r\n'))
  .findings.find(f => f.code === 'link_mismatch');
assert.equal(wrapped('https://www.google.com/url?q=https://ostral.ai/x&amp;sa=D', 'ostral.ai'), undefined);
assert.deepEqual(wrapped('https://www.google.com/url?q=https://evil.ru/x', 'ostral.ai').args, ['ostral.ai', 'evil.ru']);
assert.equal(localize(clean, t, { showSafe: false }).hidden, true);

// Gmail layout: folded Authentication-Results from mx.google.com.
const gmail = (auth, from = 'Quentin <q@ostral.ai>', self, extra = []) => analyze([
  ...extra.filter(l => /^Received:/.test(l)),
  'ARC-Authentication-Results: i=1; mx.google.com; dkim=fail; spf=fail',
  `Return-Path: <${/<(.+)>/.exec(from)[1]}>`, ...auth, `From: ${from}`,
  ...(extra.some(l => /^Date:/.test(l)) ? [] : ['Date: Thu, 27 Nov 2026 07:56:00 -0800']),
  ...(extra.some(l => /^Message-ID:/.test(l)) ? [] : ['Message-ID: <CAx1@mail.gmail.com>']),
  ...extra.filter(l => !/^Received:/.test(l)),
  'Content-Type: text/plain', '', 'Bonjour'].join('\r\n'), { self });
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

// ARC: forwarded through a list that broke DKIM. Trusted only because the receiver says arc=pass.
const forwardedMail = arcVerdict => analyze([
  `Authentication-Results: mx.google.com; dkim=fail header.i=@ostral.ai; spf=fail smtp.mailfrom=list@groups.io; dmarc=fail header.from=ostral.ai; arc=${arcVerdict}`,
  'ARC-Seal: i=1; a=rsa-sha256; d=groups.io; s=x; cv=none; b=abc',
  'ARC-Authentication-Results: i=1; groups.io; dkim=pass header.i=@ostral.ai; spf=pass smtp.mailfrom=q@ostral.ai; dmarc=pass header.from=ostral.ai',
  'From: Quentin <q@ostral.ai>', 'Date: Thu, 27 Nov 2026 07:56:00 -0800', 'Message-ID: <x@ostral.ai>', '', 'Hi'].join('\r\n'));
assert.equal(codes(forwardedMail('pass')), 'auth_ok,forwarded');
assert.deepEqual(forwardedMail('pass').findings.find(f => f.code === 'forwarded').args, ['groups.io']);
assert.equal(forwardedMail('fail').verdict, 'danger'); // broken seals: the forwarder's record means nothing

// BIMI from the receiver's own header.
assert.ok(codes(gmail([passAll.join(' ') + '; bimi=pass header.d=ostral.ai'])).includes('bimi_ok'));

// Delivery route: an older hop stamped after a newer one, and a very slow delivery.
const rcv = (from, when) => `Received: from ${from} (${from} [203.0.113.7]) by mx.google.com; ${when}`;
const backwards = gmail(passAll, undefined, undefined, [rcv('mx2.ostral.ai', 'Thu, 27 Nov 2026 08:00:00 +0000'), rcv('origin.ostral.ai', 'Thu, 27 Nov 2026 12:00:00 +0000')]);
assert.ok(codes(backwards).includes('received_time'));
assert.equal(Object.fromEntries(localize(backwards, t, { expert: true }).details).Origin, 'origin.ostral.ai 203.0.113.7');
const slow = gmail(passAll, undefined, undefined, [rcv('mx2.ostral.ai', 'Sat, 29 Nov 2026 08:00:00 +0000'), rcv('origin.ostral.ai', 'Thu, 27 Nov 2026 08:00:00 +0000')]);
assert.deepEqual(slow.findings.find(f => f.code === 'slow_transit').args, ['48']);
assert.ok(!codes(slow).includes('received_time'));

// Date and Message-ID.
assert.ok(codes(gmail(passAll, undefined, undefined, [rcv('a.ostral.ai', 'Thu, 27 Nov 2026 08:00:00 +0000'), 'Date: Fri, 28 Nov 2026 08:00:00 +0000'])).includes('date_future'));
assert.equal(codes(gmail(passAll, undefined, undefined, ['Message-ID: <20261127.abc@mx.google.com>'])), 'auth_ok,msgid_missing');

// Sending software.
assert.deepEqual(gmail(passAll, undefined, undefined, ['X-Mailer: Leaf PHPMailer 2.7']).findings.find(f => f.code === 'bulk_tool').args, ['Leaf PHPMailer 2.7']);
assert.equal(codes(gmail(passAll, undefined, undefined, ['X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)'])), 'auth_ok,web_script');
console.log('ok');
