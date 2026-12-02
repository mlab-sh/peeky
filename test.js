import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze, validIban } from './extension/eml.js';
import { LANGS, localize } from './extension/i18n.js';

const r = analyze(readFileSync('samples/phish.eml', 'utf8'));
const has = code => assert.ok(r.findings.some(f => f.code === code), `missing finding: ${code}\n${JSON.stringify(r.findings, null, 2)}`);
assert.equal(r.verdict, 'danger');
assert.equal(r.subject, 'Compte suspendu');
['spf_fail', 'dkim_fail', 'dmarc_fail', 'display_spoof', 'return_path', 'reply_to', 'link_mismatch', 'link_ip', 'attachment_double'].forEach(has);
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

// Brand impersonation.
const brandOf = from => {
  const f = analyze([`From: ${from}`, 'Date: Thu, 27 Nov 2026 07:56:00 -0800', 'Message-ID: <a@b.c>', '', 'x'].join('\r\n'))
    .findings.find(f => f.code.startsWith('brand_'));
  return f ? `${f.code}:${f.level}:${f.args.join('|')}` : 'none';
};
const cases = {
  'PayPal <service@paypal-secure.ru>': 'brand_spoof:high:PayPal|paypal-secure.ru',
  'PayPal <service@paypal.com>': 'brand_ok:ok:PayPal',
  'PayPal Service Client <x@mail.paypal.fr>': 'brand_ok:ok:PayPal',
  'PаyPaI Security <x@secure-pp.com>': 'brand_spoof:high:PayPal|secure-pp.com', // Cyrillic а + capital I
  'P.a.y.P.a.l <x@pp-alert.com>': 'brand_spoof:high:PayPal|pp-alert.com',
  'Service Client Ameli <remboursement@gmail.com>': 'brand_spoof:high:Ameli|gmail.com',
  'Impots.gouv <x@dgfip-remboursement.com>': 'brand_spoof:high:Impots.gouv|dgfip-remboursement.com',
  'impots.gouv.fr <ne-pas-repondre@dgfip.finances.gouv.fr>': 'brand_ok:ok:Impots.gouv',
  'Orange <facture@orange-facture.com>': 'brand_spoof:high:Orange|orange-facture.com',
  'Orange Service Client <x@orange.fr>': 'brand_ok:ok:Orange',
  'Microsoft 365 <x@microsoft-online-secure.com>': 'brand_spoof:high:Microsoft|microsoft-online-secure.com',
  'Apple Support <noreply@apple.com>': 'brand_ok:ok:Apple',
  'Canal+ <abonnement@canal-offre.net>': 'brand_spoof:high:Canal+|canal-offre.net',
  'paypal-alert@evil.ru': 'brand_spoof:high:PayPal|evil.ru', // brand in the address itself
  'Les offres Amazon du jour <deals@dealabs.com>': 'brand_spoof:warn:Amazon|dealabs.com', // only mentioned: softer
  // must NOT trigger
  'Marie Orange <marie@gmail.com>': 'none',
  'orange@gmail.com': 'none',
  "Applebee's <hello@applebees.com>": 'none',
  'Free Willy <fw@example.com>': 'none',
  'Jean Dupont <jean@example.com>': 'none',
};
for (const [from, want] of Object.entries(cases)) assert.equal(brandOf(from), want, from);

// Look-alike domains. Deliberate tricks always count; typos and "brand + trap word" only when the email is about that brand.
const look = ({ from = 'Service <noreply@example.org>', replyTo, subject = 'Bonjour', html = '<p>Bonjour</p>' }) => analyze([
  `From: ${from}`, ...(replyTo ? [`Reply-To: ${replyTo}`] : []), `Subject: ${subject}`, 'Date: Thu, 27 Nov 2026 07:56:00 -0800',
  'Message-ID: <a@b.c>', 'Content-Type: text/html', '', html].join('\r\n'))
  .findings.filter(f => /lookalike|brand_spoof/.test(f.code)).map(f => `${f.code}:${f.args.join('|')}`).join(',') || 'none';
const lookCases = [
  [{ from: 'Service <noreply@paypa1.com>' }, 'sender_lookalike:paypa1.com|paypal.com'],
  [{ from: 'Service <noreply@rnicrosoft.com>' }, 'sender_lookalike:rnicrosoft.com|microsoft.com'],
  [{ from: 'Support <s@paypall.com>', subject: 'Votre compte PayPal' }, 'sender_lookalike:paypall.com|paypal.com'],
  [{ from: 'Support <s@paypall.com>' }, 'none'], // typo but the email never mentions PayPal
  [{ from: 'PayPal <x@paypa1.com>' }, 'brand_spoof:PayPal|paypa1.com'], // one finding, not two
  [{ html: '<a href="https://paypal.com.evil.ru/login">Connexion</a>' }, 'link_brand_lookalike:paypal.com.evil.ru|paypal.com'],
  [{ html: '<a href="https://www.xn--pypal-4ve.com/">ici</a>' }, 'link_brand_lookalike:www.pаypal.com|paypal.com'],
  [{ html: '<a href="https://amazon-login.net/">Amazon</a>' }, 'link_brand_lookalike:amazon-login.net|amazon.com'],
  [{ replyTo: 'help@amazon-support.net', html: '<p>Votre commande Amazon est bloquée</p>' }, 'sender_lookalike:amazon-support.net|amazon.com'],
  // must NOT trigger
  [{ html: '<a href="https://www.paypal.com.br/">PayPal Brasil</a>' }, 'none'], // regional site
  [{ html: '<p>Amazon</p><a href="https://ssl-images-amazon.com/x.png">img</a><a href="https://amazon-adsystem.com/">ad</a>' }, 'none'],
  [{ html: '<p>PayPal</p><a href="https://paypal-community.com/">forum</a>' }, 'none'], // brand + harmless word
  [{ from: 'Recrutement <hr@apply.com>', subject: 'Apple' }, 'none'], // short/common brand names never typo-match
  [{ from: 'Stream <hi@stream.com>', subject: 'Steam' }, 'none'],
  [{ from: 'Marie <marie@bücher.de>'.replace('bücher.de', 'xn--bcher-kva.de') }, 'none'], // punycode, but imitates no brand
  [{ html: '<a href="https://xn--r8jz45g.jp/">例え</a>' }, 'none'], // Japanese domain
  [{ html: `<a href="https://${new URL('http://bаnk-of-nowhere.com').hostname}/">x</a>` }, 'link_lookalike:bаnk-of-nowhere.com'], // mixed Latin + Cyrillic, no brand
];
for (const [input, want] of lookCases) assert.equal(look(input), want, JSON.stringify(input));

// Links: redirect wrappers are unwrapped, so corporate mailboxes don't see every link as "going elsewhere".
const linkFindings = (body, html = true) => analyze(['From: a@example.org', 'Date: Thu, 27 Nov 2026 07:56:00 -0800',
  'Message-ID: <a@example.org>', `Content-Type: text/${html ? 'html' : 'plain'}`, '', body].join('\r\n'))
  .findings.filter(f => /^link_/.test(f.code)).map(f => `${f.code}:${f.level}`).sort().join(',') || 'none';
const safe = u => `https://eur01.safelinks.protection.outlook.com/?url=${encodeURIComponent(u)}&amp;data=05%7C02&amp;reserved=0`;
assert.equal(linkFindings(`<a href="${safe('https://www.paypal.com/signin')}">www.paypal.com</a>`), 'none');
assert.equal(linkFindings(`<a href="${safe('https://paypa1.com/signin')}">www.paypal.com</a>`), 'link_brand_lookalike:high,link_mismatch:high');
assert.equal(linkFindings('<a href="https://urldefense.proofpoint.com/v2/url?u=https-3A__www.example.com_path&amp;d=DwMF">www.example.com</a>'), 'none');
assert.equal(linkFindings('<a href="https://urldefense.com/v3/__https://www.example.com/path__;!!abc$">www.example.com</a>'), 'none');
assert.equal(linkFindings('<a href="https://bit.ly/3xYz">Lire l\'article</a>'), 'link_shortener:info');
// Free hosting: a note on its own, an alert when the email talks about logging in / accounts / a brand.
assert.equal(linkFindings('<p>Merci de répondre à notre sondage</p><a href="https://docs.google.com/forms/d/abc/viewform">Sondage</a>'), 'link_free_host:info');
assert.equal(linkFindings('<p>Votre compte sera suspendu.</p><a href="https://secure-update.web.app/">Vérifier</a>'), 'link_free_host:warn');
assert.equal(linkFindings('<a href="https://abc123.ngrok-free.app/">ouvrir</a>'), 'link_free_host:warn'); // tunnels: always
assert.equal(linkFindings('Connectez-vous ici : https://login-portal.pages.dev/auth', false), 'link_free_host:warn'); // plain-text URL

// Attachments: double extension, hidden bidi character, real type vs extension.
const att = (name, bytes) => analyze(['From: a@example.org', 'Date: Thu, 27 Nov 2026 07:56:00 -0800', 'Message-ID: <a@example.org>',
  'Content-Type: multipart/mixed; boundary="B"', '', '--B', 'Content-Type: text/plain', '', 'Ci-joint.', '--B',
  `Content-Type: application/octet-stream; name="${name}"`, `Content-Disposition: attachment; filename="${name}"`,
  'Content-Transfer-Encoding: base64', '', btoa(bytes), '--B--'].join('\r\n'))
  .findings.filter(f => /^attachment/.test(f.code)).map(f => `${f.code}:${f.level}:${f.args.join('|')}`).join(',') || 'none';
assert.equal(att('facture\u202Efdp.exe', 'MZ\x90\x00'), 'attachment_rtlo:high:facturefdp.exe'); // shows as "factureexe.pdf"
assert.equal(att('devis.pdf', 'MZ\x90\x00\x03\x00\x00\x00'), 'attachment_fake_program:high:devis.pdf');
assert.equal(att('scan.pdf', '<!DOCTYPE html><html><form action="https://x">'), 'attachment_fake_html:high:scan.pdf');
assert.equal(att('photo.jpg', 'PK\x03\x04\x14\x00'), 'attachment_fake_archive:warn:photo.jpg');
// must NOT trigger
assert.equal(att('rapport.pdf', '%PDF-1.7\n%\xe2\xe3'), 'none');
assert.equal(att('budget.xlsx', 'PK\x03\x04\x14\x00'), 'none'); // Office files are zips
assert.equal(att('notes.txt', '<html> exemple de code </html>'), 'none');
assert.equal(att('rapport 2024.v2.pdf', '%PDF-1.4'), 'none');
assert.equal(att('photos.jpg.zip', 'PK\x03\x04'), 'none');

// ---- Personal context, per-check settings, message content ----
const AUTH_OK = 'Authentication-Results: mx.google.com; dkim=pass header.i=@company.com; spf=pass smtp.mailfrom=x@company.com; dmarc=pass header.from=company.com';
const mail = ({ from = 'Jean <jean@company.com>', subject = 'Bonjour', body = 'Bonjour', html = false, headers = [AUTH_OK] }, opts = {}) => analyze([
  ...headers, `From: ${from}`, `Subject: ${subject}`, 'Date: Thu, 27 Nov 2026 07:56:00 -0800', 'Message-ID: <m1@company.com>',
  `Content-Type: text/${html ? 'html' : 'plain'}; charset=utf-8`, '', body].join('\r\n'), opts);
const lvl = (r, code) => r.findings.find(f => f.code === code)?.level ?? 'none';

// Lists
assert.equal(lvl(mail({ from: 'X <x@mail.evil.com>' }, { context: { blocked: ['evil.com'] } }), 'blocked_sender'), 'high');
const trustedUrgent = mail({ body: 'Merci de répondre sous 24 heures.' }, { context: { trusted: ['company.com'], seen: {} } });
assert.equal(lvl(trustedUrgent, 'trusted_sender'), 'ok'); assert.equal(lvl(trustedUrgent, 'urgency'), 'info'); assert.equal(trustedUrgent.verdict, 'ok');
// a trusted address is not trusted when the email is forged
assert.equal(lvl(mail({ headers: [], body: 'Merci de répondre sous 24 heures.' }, { context: { trusted: ['company.com'] } }), 'trusted_sender'), 'none');
// VIPs and colleagues
const vips = [{ value: 'ceo@company.com', label: 'Jean Dupont' }];
assert.equal(lvl(mail({ from: 'Jean Dupont <jean.dupont.ceo@gmail.com>', headers: [] }, { context: { vips } }), 'vip_spoof'), 'high');
assert.equal(lvl(mail({ from: 'Jean Dupont <ceo@company.com>' }, { context: { vips } }), 'vip_spoof'), 'none');
const colleagues = { sameName: [{ email: 'jean.dupont@company.com', domain: 'company.com' }] };
assert.equal(lvl(mail({ from: 'Jean Dupont <jdupont@gmail.com>', headers: [] }, { self: 'me@company.com', context: colleagues }), 'colleague_spoof'), 'high');
assert.equal(lvl(mail({ from: 'Jean <jdupont@gmail.com>', headers: [] }, { self: 'me@company.com', context: { sameName: [{ email: 'jean@company.com', domain: 'company.com' }] } }), 'colleague_spoof'), 'none'); // a first name alone
assert.equal(lvl(mail({ from: 'Jean Dupont <jdupont@gmail.com>', headers: [] }, { self: 'me@gmail.com', context: colleagues }), 'colleague_spoof'), 'none'); // no organization known
// First contact turns content signals into alerts even for a verified sender
const firstUrgent = mail({ body: 'Merci de répondre sous 24 heures.' }, { context: { seen: null } });
assert.equal(lvl(firstUrgent, 'first_contact'), 'info'); assert.equal(lvl(firstUrgent, 'urgency'), 'warn');
assert.equal(lvl(mail({ body: 'Merci de répondre sous 24 heures.' }, { context: { seen: {} } }), 'urgency'), 'info');
// Per-check settings
assert.equal(lvl(mail({ body: 'sous 24 heures' }, { rules: { levels: { urgency: 'off' } } }), 'urgency'), 'none');
assert.equal(lvl(mail({ body: 'Lire : https://bit.ly/3xYz' }, { rules: { levels: { link_shortener: 'high' } } }), 'link_shortener'), 'high');
assert.equal(lvl(mail({ body: 'virement urgent à faire' }, { context: { keywords: ['Virement urgent'] } }), 'custom_keyword'), 'warn');

// Bank details change (invoice / CEO fraud)
assert.ok(validIban('FR76 3000 6000 0112 3456 7890 189')); assert.ok(!validIban('FR76 3000 6000 0112 3456 7890 188'));
assert.equal(lvl(mail({ body: 'Nos coordonnées bancaires ont changé, merci de régler sur notre nouveau RIB : FR76 3000 6000 0112 3456 7890 189 BIC AGRIFRPP' }, { context: { seen: {} } }), 'payment_change'), 'high');
assert.equal(lvl(mail({ body: 'Nouvelles coordonnées bancaires à venir, je vous les envoie demain.' }), 'payment_change'), 'warn');
assert.equal(lvl(mail({ body: 'Facture 2026-114, à régler sur FR76 3000 6000 0112 3456 7890 189. Merci !' }), 'payment_change'), 'none');
// Gift cards: the scam asks for codes; an ad doesn't
assert.equal(lvl(mail({ from: 'Jean Dupont <jd@gmail.com>', headers: [], body: "Es-tu disponible ? J'ai besoin de 5 cartes cadeaux Google Play pour un client. Envoie-moi les codes, et reste discret." }), 'gift_card_scam'), 'high');
assert.equal(lvl(mail({ body: 'Pour Noël, offrez une carte cadeau Fnac ! Livraison offerte.' }), 'gift_card_scam'), 'none');
// Crypto: sextortion script + verified bech32 address; an address alone is only a note
const btc = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
assert.equal(lvl(mail({ headers: [], body: `I hacked your device and recorded you through your webcam while you watched adult videos. Send $1000 in bitcoin to ${btc} or the video goes to your contacts.` }), 'sextortion'), 'high');
assert.equal(lvl(mail({ body: `Our donation address: ${btc}` }), 'crypto_address'), 'info');
assert.equal(lvl(mail({ body: 'Address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5 here' }), 'crypto_address'), 'none'); // bad checksum
// Invisible text
assert.deepEqual(mail({ html: true, body: '<p>Votre compte Pay\u200bPal est limité.</p>' }).findings.find(f => f.code === 'zero_width')?.args, ['PayPal']);
assert.equal(lvl(mail({ html: true, body: '<div style="display:none;max-height:0">Découvrez nos offres de la semaine</div><p>Bonjour, voici notre newsletter.</p>' }), 'hidden_text'), 'none'); // preheader
assert.equal(lvl(mail({ html: true, body: `<div style="font-size:0px">${'lorem ipsum dolor sit amet '.repeat(12)}</div><p>Payez maintenant.</p>` }), 'hidden_text'), 'warn');
// Fake reply, image-only, callback phishing
assert.equal(lvl(mail({ subject: 'RE: Facture impayée' }), 'fake_reply'), 'warn');
assert.equal(lvl(mail({ subject: 'RE: Facture impayée', headers: [AUTH_OK, 'In-Reply-To: <abc@company.com>'] }), 'fake_reply'), 'none');
assert.equal(lvl(mail({ html: true, body: '<a href="https://x.example/p"><img src="https://x.example/a.png"></a>' }), 'image_only'), 'warn');
assert.equal(lvl(mail({ html: true, body: '<img src="https://x.example/logo.png"><p>Bonjour, voici les nouveautés de notre boutique ce mois-ci.</p>' }), 'image_only'), 'none');
assert.equal(lvl(mail({ headers: [], body: 'Your subscription has been renewed and $399.99 has been charged. If you did not authorize this, call our support at +1 (888) 555-0199 to cancel.' }), 'callback_scam'), 'high');
assert.equal(lvl(mail({ body: 'Votre commande est confirmée. Une question ? Appelez-nous au 01 23 45 67 89.' }), 'callback_scam'), 'none');
// Everything above is translated in every language
for (const lang of Object.keys(LANGS)) {
  const msgs = JSON.parse(readFileSync(`extension/_locales/${lang}/messages.json`, 'utf8'));
  for (const c of ['first_contact', 'vip_spoof', 'colleague_spoof', 'payment_change', 'gift_card_scam', 'sextortion', 'zero_width', 'hidden_text', 'fake_reply', 'image_only', 'callback_scam', 'ai_intent']) assert.ok(msgs['f_' + c], `${lang}: f_${c}`);
}

// Link guard: risky links (alert level) come with their reasons; notes don't; the setting filters them.
const guardMail = mail({ html: true, body: '<a href="https://paypa1.com/login">www.paypal.com</a> <a href="https://bit.ly/x">lire</a> <a href="https://www.company.com/">site</a>' });
assert.deepEqual(guardMail.riskyLinks.map(r => r.host), ['paypa1.com']);
const gv = localize(guardMail, t, { linkGuard: 'all' });
assert.equal(gv.risky[0].level, 'high'); assert.equal(gv.risky[0].href, 'https://paypa1.com/login');
assert.ok(gv.risky[0].reasons.some(r => r.includes('paypa1.com'))); assert.ok(gv.guard.title);
assert.equal(localize(guardMail, t, { linkGuard: 'off' }).risky.length, 0);
const warnOnly = mail({ html: true, body: '<p>Votre compte sera suspendu.</p><a href="https://secure-update.web.app/">Vérifier</a>' });
assert.equal(localize(warnOnly, t, { linkGuard: 'all' }).risky.length, 1);
assert.equal(localize(warnOnly, t, { linkGuard: 'high' }).risky.length, 0);
// From a trusted, verified sender: a mere text/destination mismatch becomes a note (not guarded), a look-alike stays guarded.
assert.equal(mail({ html: true, body: '<a href="https://www.example.org/">www.example.net</a>' }, { context: { trusted: ['company.com'] } }).riskyLinks.length, 0);
assert.equal(mail({ html: true, body: '<a href="https://www.paypal.com.example.org/">www.paypal.com</a>' }, { context: { trusted: ['company.com'] } }).riskyLinks.length, 1);

// Non-Latin brand names: whole-name match for short ones, so ordinary words don't trigger.
assert.equal(brandOf('リトルマーメイド <info@little-mermaid.jp>'), 'none'); // "little", not Lidl
assert.equal(brandOf('アクサンス <a@example.jp>'), 'none');
assert.equal(brandOf('マイクロソフト サポート <support@ms-help.jp>'), 'brand_spoof:high:Microsoft|ms-help.jp');
assert.equal(brandOf('アクサ <info@axa-hoken.jp>'), 'brand_spoof:high:AXA|axa-hoken.jp');
// ---- Legit mail must stay quiet: newsletters, emailing platforms, odd but honest server setups ----
const legit = ({ auth, from = 'Ma Boutique <news@boutique.fr>', headers = [], subject = 'Nos offres', html = '<p>Bonjour</p>' }, opts = {}) => analyze([
  `Authentication-Results: mx.google.com; ${auth}`, `From: ${from}`, `Subject: ${subject}`, 'Date: Thu, 27 Nov 2026 07:56:00 -0800',
  'Message-ID: <n1@boutique.fr>', ...headers, 'Content-Type: text/html; charset=utf-8', '', html].join('\r\n'), opts);
const MC_AUTH = 'dkim=pass header.i=@boutique.fr; dkim=pass header.i=@mcsv.net; spf=pass smtp.mailfrom=bounce-mc@mail181.mcsv.net; dmarc=pass header.from=boutique.fr';
const NEWS = ['Return-Path: <bounce-mc.us5_1.2-x=y@mail181.mcsv.net>', 'List-Unsubscribe: <https://boutique.us5.list-manage.com/unsubscribe?u=1>, <mailto:u@mcsv.net>',
  'Reply-To: Service client <aide@boutique-support.zendesk.com>'];
const newsletter = legit({ auth: MC_AUTH, headers: NEWS, html: [
  '<div style="display:none;font-size:0px">' + 'Version mobile de nos offres de la semaine, livraison offerte. '.repeat(6) + '</div>',
  '<a href="https://boutique.us5.list-manage.com/track/click?u=1&amp;id=2">www.boutique.fr</a>',
  '<p>Dernière chance : -50 % sur tout, valable sous 24 heures seulement !</p>', '<a href="https://www.amazon.com/dp/123">amazon.fr</a>',
  '<a href="https://boutique.fr/files/catalogue.pdf">catalogue-2026.pdf</a>',
  '<a href="https://forms.gle/abc">Répondez à notre sondage sur votre compte</a>',
  '<a href="https://boutique.us5.list-manage.com/unsubscribe?u=1">Se désabonner</a>'].join('') }, { context: { seen: null } });
assert.equal(newsletter.verdict, 'ok', codes(newsletter)); assert.equal(newsletter.kind, 'commercial');
assert.equal(localize(newsletter, t, {}).title, en.verdict_commercial.message);
assert.ok(!newsletter.findings.some(f => ['link_mismatch', 'return_path', 'spf_fail', 'dkim_fail'].includes(f.code)), codes(newsletter));
// Brand only mentioned by a verified newsletter
assert.equal(lvl(legit({ auth: MC_AUTH.replace(/boutique\.fr/g, 'dealabs.com'), from: 'Les offres Amazon du jour <deals@dealabs.com>', headers: NEWS }), 'brand_spoof'), 'info');
// One broken signature or a soft SPF don't matter once DMARC passes; DKIM alone + DMARC is enough
assert.equal(codes(legit({ auth: 'dkim=fail header.i=@sendgrid.info; dkim=pass header.i=@boutique.fr; spf=softfail smtp.mailfrom=x@sendgrid.net; dmarc=pass header.from=boutique.fr' })), 'auth_ok');
assert.equal(codes(legit({ auth: 'dkim=pass header.i=@boutique.fr; dmarc=pass header.from=boutique.fr' })), 'auth_ok');
assert.equal(codes(legit({ auth: 'spf=pass smtp.mailfrom=x@boutique.fr; dkim=none' })), 'auth_ok,dmarc_missing');
// Verified sender with a skewed clock and no Message-ID: notes only
const skewed = legit({ auth: MC_AUTH, headers: [rcv('mx.boutique.fr', 'Thu, 27 Nov 2026 08:00:00 +0000'), rcv('srv.boutique.fr', 'Thu, 27 Nov 2026 12:00:00 +0000')] });
assert.equal(skewed.verdict, 'ok', codes(skewed)); assert.equal(lvl(skewed, 'received_time'), 'info');
// Reply-To: a help desk is fine for a verified sender, a free mailbox is not
assert.equal(lvl(legit({ auth: MC_AUTH, headers: ['Reply-To: aide@boutique.zendesk.com'] }), 'reply_to'), 'info');
assert.equal(lvl(legit({ auth: MC_AUTH, headers: ['Reply-To: compta.boutique@gmail.com'] }), 'reply_to'), 'warn');
// Discussion lists are not "commercial"
assert.equal(legit({ auth: MC_AUTH, headers: ['List-Unsubscribe: <mailto:u@googlegroups.com>', 'List-Post: <mailto:g@googlegroups.com>'] }).kind, null);
// Newsletter signed only by the platform (domain never set up): unverifiable mass mail = spam, not danger
const unaligned = legit({ auth: 'dkim=pass header.i=@mcsv.net; spf=pass smtp.mailfrom=b@mcsv.net; dmarc=fail (p=NONE) header.from=boutique.fr', headers: NEWS,
  html: '<a href="https://boutique.us5.list-manage.com/track/click?u=1">www.boutique.fr</a><p>Dernière chance sous 24 heures</p>' });
assert.equal(unaligned.verdict, 'suspect', codes(unaligned)); assert.equal(unaligned.kind, 'spam');
assert.equal(localize(unaligned, t, {}).title, en.verdict_spam.message);
assert.equal(lvl(unaligned, 'link_mismatch'), 'info');
assert.equal(lvl(legit({ auth: 'spf=none; dkim=none', html: '<a href="https://u1.ct.sendgrid.net/ls/click?upn=x">www.boutique.fr</a>' }), 'link_mismatch'), 'warn');
assert.equal(lvl(legit({ auth: 'dkim=pass header.i=@mcsv.net; spf=pass smtp.mailfrom=b@mcsv.net' }, { context: { seen: {} } }), 'auth_unaligned'), 'info');
// ...but scams sent through the same platforms still get caught
const viaPlatform = legit({ auth: MC_AUTH.replace(/boutique\.fr/g, 'pp-alerts.com'), from: 'PayPal <service@pp-alerts.com>', headers: NEWS,
  html: '<p>Vérifiez votre compte</p><a href="https://u1.ct.sendgrid.net/ls/click?upn=x">www.paypal.com</a>' });
assert.equal(viaPlatform.verdict, 'danger', codes(viaPlatform));
assert.equal(legit({ auth: 'spf=pass smtp.mailfrom=x@evil.ru; dkim=pass header.i=@evil.ru; dmarc=fail header.from=paypal.com', from: 'PayPal <service@paypal.com>' }).verdict, 'danger');
// Found on the SpamAssassin ham corpus: sloppy but honest mail
assert.equal(lvl(legit({ auth: MC_AUTH, from: '"David&Tom@boutique.fr" <subscriber@boutique.fr>' }), 'display_spoof'), 'none'); // same organization
assert.equal(brandOf('Klaus-Heinz Weber <k.heinz@onlinehome.de>'), 'none'); // "shein" glued inside a name
assert.equal(brandOf('Yahoo!News <refertofriend@reply.yahoo.com>'), 'brand_ok:ok:Yahoo'); // the brand's own subdomain
assert.equal(brandOf('Yahoo Security <alert@yahoo.com>'), 'brand_spoof:high:Yahoo|yahoo.com'); // anyone can get a yahoo.com address
assert.equal(lvl(mail({ subject: 'Fwd: le devis' }), 'fake_reply'), 'none'); // forwards never carry reply headers
assert.equal(lvl(mail({ subject: 'Re: [ILUG] Debian', headers: [AUTH_OK, 'List-Id: <ilug.linux.ie>'] }), 'fake_reply'), 'none');
assert.equal(lvl(mail({ body: 'This e-mail is strictly confidential and intended for the addressee only.' }), 'secrecy'), 'none'); // disclaimer
assert.equal(lvl(legit({ auth: MC_AUTH, headers: NEWS, html: '<p>Broadband: legal action looming</p>' }), 'threat'), 'info'); // news headline
// Found on the 2024 phishing corpus
assert.equal(lvl(legit({ auth: MC_AUTH, subject: 'Your me@monkey.org storage is close to exceeding' }, { self: 'me@monkey.org' }), 'recipient_in_subject'), 'warn');
assert.equal(lvl(legit({ auth: MC_AUTH, subject: 'Votre commande' }, { self: 'me@monkey.org' }), 'recipient_in_subject'), 'none');
assert.equal(lvl(legit({ auth: MC_AUTH, subject: 'ACTION REQUIRED: Your webmail password is set to expire today' }), 'credentials'), 'warn');
const drive = legit({ auth: 'dkim=pass header.i=@google.com; spf=pass smtp.mailfrom=x@doclist.bounces.google.com; dmarc=pass header.from=google.com',
  from: 'Google Drive <drive-shares-dm-noreply@google.com>', subject: 'Item shared with you: "Fraudulent Access Detected - Confirm Immediately.pdf"',
  headers: ['Reply-To: =?UTF-8?B?V9C1bGxzZtCwcmdvIELQsG5rIE9ubGluZS4uLg==?= <x@accesstask.helppsask.eu>'] });
assert.equal(lvl(drive, 'brand_spoof'), 'high'); assert.equal(lvl(drive, 'credentials'), 'warn'); assert.notEqual(drive.verdict, 'ok');
// A fake "unsubscribe" link doesn't make a verified phishing a newsletter
assert.equal(legit({ auth: MC_AUTH, html: '<a href="https://x.example/u">Unsubscribe</a>' }).kind, null);
assert.equal(legit({ auth: 'spf=none; dkim=none', html: '<a href="https://x.example/u">Unsubscribe</a>' }).kind, 'spam');
assert.equal(linkFindings('<a href="https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fpaypa1.com%2flogin&amp;c=E">www.paypal.com</a>'), 'link_brand_lookalike:high,link_mismatch:high');
// Free personal mailbox posing as a department or a brand
const fm = (from, subject = 'Bonjour', opts) => lvl(mail({ from, subject, headers: ['Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; spf=pass smtp.mailfrom=x@gmail.com; dmarc=pass header.from=gmail.com'] }, opts), 'freemail_impersonation');
assert.equal(fm('Mailbox Notice <awet2001awet@hotmail.com>'), 'warn');
assert.equal(fm('Webmail Care Team <x22@yahoo.com>'), 'warn');
assert.equal(fm('IT Monkey Notice <p.kumar8@icloud.com>', 'x', { self: 'jose@monkey.org' }), 'warn');
assert.equal(fm('Francis M. Brown <fb453@gmail.com>', 'PayPal Billing Service 6428'), 'warn');
assert.equal(fm('Admin Shared <w1332@hotmail.com>', 'Remittance Receipt - DocuSign®'), 'warn');
// must NOT trigger
assert.equal(fm('Marie Dupont <marie@gmail.com>', 'Ma commande Amazon est arrivée ?'), 'none'); // a friend talking about an order
assert.equal(fm('Marie Dupont <marie@gmail.com>', 'Photos du week-end'), 'none');
assert.equal(fm('Marie Dupont <marie@gmail.com>', 'Tu as vu le nouveau film sur Netflix ?'), 'none'); // brand, no business word
assert.equal(fm('Support <help@boutique.fr>'), 'none'); // not a free mailbox
assert.equal(fm('Mailbox Notice <awet@hotmail.com>', 'x', { context: { seen: {} } }), 'info'); // known sender

// Link traps
assert.equal(linkFindings('<a href="https://www.paypal.com@evil.ru/login">Connexion</a>'), 'link_userinfo:high');
assert.equal(linkFindings('<a href="https://alice@bitbucket.org/team/repo.git">repo</a>'), 'none'); // plain user name: a clone URL
assert.equal(linkFindings('<a href="javascript:fetch(\'//evil.ru\')">Ouvrir</a>'), 'link_script:warn');
assert.equal(linkFindings('<a href="javascript:void(0)">Menu</a>'), 'none');
assert.equal(linkFindings('<a href="data:text/html;base64,PGh0bWw+">Facture</a>'), 'link_script:high');
assert.equal(linkFindings('<a href="data:image/png;base64,iVBOR">logo</a>'), 'none');
assert.equal(look({ subject: 'Votre compte PayPal', html: '<a href="https://paypal.secure-verify.ru/">Vérifier</a>' }), 'link_brand_lookalike:paypal.secure-verify.ru|paypal.com');
assert.equal(look({ html: '<a href="https://paypal.secure-verify.ru/">Vérifier</a>' }), 'none'); // email never mentions PayPal
assert.equal(linkFindings('<p>Votre compte PayPal est limité.</p><a href="https://evil.ru/paypal/login.php">Se connecter</a>'), 'link_brand_path:warn');
assert.equal(linkFindings('<p>PayPal lance une nouvelle offre.</p><a href="https://news.example.org/2026/paypal-new-offer">Lire</a>'), 'none'); // no login words
// Cold outreach and Gmail's own Spam verdict (real case: "Hi mlab-sh, came across postmortem… Want them? Just reply yes.")
const GMAIL_OK = 'Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; spf=pass smtp.mailfrom=r@gmail.com; dmarc=pass header.from=gmail.com';
const pitch = 'Hi mlab-sh,\n\nCame across postmortem this week and read through it. Getting projects like this in front of people is what I do. I noticed a few more things like that. Want them? Just reply yes.\n\nRober M';
const cold = mail({ from: 'Robert Miles <robertmiles19941@gmail.com>', subject: 'I read postmortem like a stranger would', body: pitch, headers: [GMAIL_OK] }, { context: { seen: null } });
assert.equal(lvl(mail({ from: 'X <x@pm.me>', headers: ['Authentication-Results: mx.google.com; dkim=pass header.i=@pm.me; dmarc=pass header.from=pm.me'] }), 'auth_freemail'), 'info'); // Proton short domain
assert.equal(lvl(cold, 'auth_ok'), 'none'); assert.deepEqual(cold.findings.find(f => f.code === 'auth_freemail')?.args, ['gmail.com']); // not "identity confirmed"
assert.equal(lvl(cold, 'cold_outreach'), 'warn'); assert.equal(cold.kind, 'spam'); assert.equal(localize(cold, t, {}).title, en.verdict_spam.message);
assert.equal(lvl(mail({ from: 'Robert <r@gmail.com>', body: pitch, headers: [GMAIL_OK] }, { context: { seen: {} } }), 'cold_outreach'), 'none'); // someone you already talk to
assert.equal(lvl(mail({ body: 'I came across your message from yesterday, thanks!' }, { context: { seen: null } }), 'cold_outreach'), 'none'); // one weak phrase
const filed = mail({ body: 'Bonjour' }, { context: { gmailSpam: true } });
assert.equal(lvl(filed, 'gmail_spam'), 'warn'); assert.equal(filed.kind, 'spam'); assert.equal(filed.verdict, 'suspect');
assert.equal(localize(filed, t, {}).tag, null); // the title already says spam
const filedPhish = analyze(readFileSync('samples/phish.eml', 'utf8'), { context: { gmailSpam: true } });
assert.equal(filedPhish.verdict, 'danger'); assert.equal(localize(filedPhish, t, {}).tag, en.tag_spam.message); // dangerous + Spam tag
assert.equal(localize(newsletter, t, {}).tag, null);
for (const lang of Object.keys(LANGS)) {
  const msgs = JSON.parse(readFileSync(`extension/_locales/${lang}/messages.json`, 'utf8'));
  for (const k of ['f_commercial', 'f_spam', 'f_auth_unaligned', 'f_recipient_in_subject', 'f_freemail_impersonation', 'f_cold_outreach', 'f_gmail_spam', 'tag_spam', 'tag_commercial', 'f_auth_freemail', 'f_link_script', 'f_link_userinfo', 'f_link_brand_path', 'verdict_commercial', 'verdict_spam']) assert.ok(msgs[k], `${lang}: ${k}`);
}
// In-email highlighting: the exact words behind alerts, risky links, and the setting
const hl = mail({ headers: [], body: 'Nos coordonnées bancaires ont changé, merci de régler sous 24 heures sur FR76 3000 6000 0112 3456 7890 189.' });
const hv = localize(hl, t, {});
assert.ok(hv.highlight);
assert.deepEqual(hv.marks.map(m => m.text), ['sous 24 heures', 'nos coordonnées bancaires ont changé', 'FR7630006000011234567890189']);
assert.ok(hv.marks.every(m => m.reason && ['warn', 'high'].includes(m.level))); assert.equal(hv.marks[2].loose, true);
assert.deepEqual(localize(hl, t, { highlight: false }).marks, []);
assert.deepEqual(localize(mail({ body: 'Merci de répondre sous 24 heures.' }, { context: { seen: {} } }), t, {}).marks, []); // notes aren't highlighted
assert.deepEqual(localize(guardMail, t, { linkGuard: 'off' }).flagged.map(r => r.host), ['paypa1.com']); // framed even without the click warning
console.log('ok');
