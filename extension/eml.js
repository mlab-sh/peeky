// Parse a raw .eml and flag phishing signals. Pure function: runs in the browser and in Node.
import BRANDS from './brands.js';
import { skeleton, SERVICE_WORDS } from './names.js';
import PHRASE_LISTS from './phrases.js';

const DANGEROUS_EXT = /\.(exe|scr|com|pif|bat|cmd|msi|js|jse|vbs|vbe|wsf|hta|jar|ps1|lnk|iso|img|vhdx?|html?|svg|docm|xlsm|pptm)$/i;
const IP_HOST = /^\d{1,3}(\.\d{1,3}){3}$|^\[/;
// File names ("rapport.pdf") and libraries ("Node.js") look like domains: their extension is never taken for a TLD.
const DOMAIN_IN_TEXT = /\b((?:[a-z0-9-]+\.)+(?!(?:pdf|jpe?g|png|gif|svg|webp|html?|php|aspx?|jsp|js|ts|css|docx?|xlsx?|pptx?|txt|csv|zip|rar|mp[34]|mov|exe)\b)[a-z]{2,})\b/i;

function split(text) {
  const m = /\r?\n\r?\n/.exec(text);
  return m ? { head: text.slice(0, m.index), body: text.slice(m.index + m[0].length) } : { head: text, body: '' };
}

export function parseHeaders(head) {
  const h = {};
  let last = null;
  for (const line of head.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && last) { h[last].push(h[last].pop() + ' ' + line.trim()); continue; }
    const m = /^([!-9;-~]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    last = m[1].toLowerCase();
    (h[last] ??= []).push(m[2]);
  }
  return h;
}

const toBytes = bin => Uint8Array.from(bin, c => c.charCodeAt(0) & 0xff);
const qpDecode = s => s.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16)));

function decodeText(bytes, charset) {
  try { return new TextDecoder(charset || 'utf-8').decode(bytes); } catch { return new TextDecoder().decode(bytes); }
}

// RFC 2047 encoded words: =?utf-8?B?...?= / =?utf-8?Q?...?=
export function decodeWords(s = '') {
  return s.replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=\s*(?==\?)?/gi, (_, cs, enc, data) => {
    try {
      const bin = enc.toUpperCase() === 'B' ? atob(data) : qpDecode(data.replace(/_/g, ' '));
      return decodeText(toBytes(bin), cs);
    } catch { return data; }
  });
}

function decodeBody(body, enc = '', charset) {
  enc = enc.trim().toLowerCase();
  try {
    if (enc === 'base64') return decodeText(toBytes(atob(body.replace(/\s/g, ''))), charset);
    if (enc === 'quoted-printable') return decodeText(toBytes(qpDecode(body)), charset);
  } catch { /* malformed encoding: fall through to raw */ }
  return body;
}

const param = (s, name) => decodeWords(new RegExp(`${name}\\*?=\\s*"?([^";]+)"?`, 'i').exec(s || '')?.[1]?.trim());

// First bytes of an attachment, as a binary string, to identify what it really is.
function fileHead(body, enc = '') {
  if (enc.trim().toLowerCase() !== 'base64') return body.slice(0, 300);
  const b64 = body.replace(/\s/g, '').slice(0, 400);
  try { return atob(b64.slice(0, b64.length - (b64.length % 4))); } catch { return ''; }
}
function magicKind(head) {
  if (/^(MZ|\x7fELF|\xca\xfe\xba\xbe|\xcf\xfa\xed\xfe|\xce\xfa\xed\xfe|#!)/.test(head)) return 'program';
  if (/^(PK\x03\x04|Rar!|7z\xbc\xaf|\x1f\x8b)/.test(head)) return 'archive';
  if (/^(\xef\xbb\xbf)?\s*<(!doctype\s+html|html|head|body|script|form|svg)\b/i.test(head)) return 'html';
  return null;
}
const BIDI_ALL = /[\u202a-\u202e\u2066-\u2069\u200e\u200f]/g;
const BIDI = /[\u202a-\u202e\u2066-\u2069\u200e\u200f]/; // no g flag: .test() on a global regex keeps state between calls
const DOC_EXT = /\.(pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|txt|csv|jpe?g|png|gif|bmp|heic|webp|mp3|mp4|wav)$/i;
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rar)\s*\.[a-z0-9]+$/i;

function walk(text, out, depth = 0) {
  const { head, body } = split(text);
  const h = parseHeaders(head);
  const ct = h['content-type']?.[0] || 'text/plain';
  const boundary = param(ct, 'boundary');
  if (/^multipart\//i.test(ct) && boundary && depth < 20) {
    for (const part of body.split('--' + boundary).slice(1)) {
      if (part.startsWith('--')) break;
      walk(part.replace(/^\r?\n/, ''), out, depth + 1);
    }
    return;
  }
  const filename = param(h['content-disposition']?.[0], 'filename') || param(ct, 'name');
  if (filename) {
    out.attachments.push(filename);
    out.files.push({ name: filename, head: fileHead(body, h['content-transfer-encoding']?.[0]) });
  }
  else if (/^text\//i.test(ct)) out.parts.push({ html: /html/i.test(ct), text: decodeBody(body, h['content-transfer-encoding']?.[0], param(ct, 'charset')) });
}

export function addr(s = '') {
  s = decodeWords(s);
  const m = /<([^>]*)>/.exec(s);
  const email = (m ? m[1] : s).trim().toLowerCase();
  const name = m ? s.slice(0, m.index).trim().replace(/^"|"$/g, '') : '';
  return { name, email, domain: email.split('@')[1] || '' };
}

// The registrable domain: "last two labels", or three under a known second-level suffix (co.uk, gouv.fr…).
// ponytail: short suffix list, not the Public Suffix List; add suffixes here as they show up.
const base = d => {
  const l = (d || '').toLowerCase().replace(/\.$/, '').split('.');
  return l.slice(SECOND_LEVEL.has(l.slice(-2).join('.')) ? -3 : -2).join('.');
};

// Which brand a display name claims to be, if any, and whether the name is only that brand (plus words like
// "service", "security", "support"). Ambiguous brand names (Orange, Free, Apple…) only count in that strict form,
// so "Marie Orange" isn't taken for the phone company.
// A brand's own display name ("Impots.gouv", "Canal+") always counts as one of its names.
const BRAND_NAMES = new Map(BRANDS.map(b => [b, [...new Set([...b.names, skeleton(b.brand)])]]));

export function claimedBrand(text, { allowAmbiguous = true } = {}) {
  const sk = skeleton(text);
  if (!sk) return null;
  const padded = ` ${sk} `, squashed = sk.replace(/ /g, '');
  // A brand glued inside a word must start where a word starts: "PayPalService", "P.a.y.P.a.l", not "Klaus-Heinz" (shein).
  const starts = new Set();
  sk.split(' ').reduce((i, w) => (starts.add(i), i + w.length), 0);
  const gluedAt = bare => { for (let i = squashed.indexOf(bare); i >= 0; i = squashed.indexOf(bare, i + 1)) if (starts.has(i)) return true; return false; };
  let best = null;
  for (const b of BRANDS) {
    if (b.ambiguous && !allowAmbiguous) continue;
    for (const n of BRAND_NAMES.get(b)) {
      const latin = /^[\p{Script=Latin}\p{N} ]+$/u.test(n);
      const asWords = padded.includes(` ${n} `);
      // Non-Latin names (ペイパル, 三井住友) have no spaces to cut words on. Short ones (リトル, アクサ) are also ordinary
      // words once accents are folded, so they must be the whole name; ambiguous brands never match partially.
      const bare = n.replace(/ /g, '');
      const hit = !latin
        ? squashed === bare || (bare.length >= 5 && !b.ambiguous && squashed.includes(bare))
        : asWords || (!b.ambiguous && n.length >= 5 && gluedAt(bare));
      if (!hit) continue;
      const rest = asWords ? padded.replace(` ${n} `, ' ').trim().split(' ').filter(Boolean) : [];
      const pure = latin ? (asWords ? rest.every(w => SERVICE_WORDS.has(w)) : squashed.length <= n.replace(/ /g, '').length + 12) : true;
      if (b.ambiguous && !pure) continue;
      if (!best || n.length > best.len) best = { brand: b, pure, len: n.length };
    }
  }
  return best;
}
// Subdomains of a brand's free mailbox domain (reply.yahoo.com, mail.yahoo.com) are the brand's own: nobody can get an
// address there, unlike yahoo.com itself, which is never listed as official.
const ownFreemailSub = (brand, domain) => [...FREEMAIL].some(f => domain.endsWith('.' + f) && BRAND_NAMES.get(brand).includes(coreLabel(f)));
export const isOfficial = (brand, domain) => brand.domains.some(d => domain === d || domain.endsWith('.' + d)) || ownFreemailSub(brand, domain);

// ---- Look-alike domains -------------------------------------------------------------------------------------------

// RFC 3492 punycode decoding, so "xn--pypal-4ve.com" is judged as the "pаypal.com" (Cyrillic а) the user actually sees.
function punyDecode(input) {
  const BASE = 36, TMIN = 1, TMAX = 26;
  let n = 128, i = 0, bias = 72;
  const dash = input.lastIndexOf('-');
  const out = dash > 0 ? [...input.slice(0, dash)].map(c => c.codePointAt(0)) : [];
  for (let p = dash > 0 ? dash + 1 : 0; p < input.length;) {
    const old = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      const c = input.charCodeAt(p++);
      const digit = c >= 48 && c <= 57 ? c - 22 : c >= 65 && c <= 90 ? c - 65 : c >= 97 && c <= 122 ? c - 97 : BASE;
      if (digit >= BASE || p > input.length) throw new Error('bad punycode');
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
    }
    const len = out.length + 1;
    let delta = old === 0 ? Math.floor((i - old) / 700) : Math.floor((i - old) / 2);
    delta += Math.floor(delta / len);
    let k = 0;
    for (; delta > 455; k += BASE) delta = Math.floor(delta / 35);
    bias = k + Math.floor(36 * delta / (delta + 38));
    n += Math.floor(i / len);
    i %= len;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}
export const unicodeHost = host => host.split('.').map(l => {
  if (!l.startsWith('xn--')) return l;
  try { return punyDecode(l.slice(4)); } catch { return l; }
}).join('.');

// A label mixing alphabets (Latin "p" + Cyrillic "а") is the homoglyph trick; bücher.de or 例え.jp are just normal names.
const SCRIPTS = [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u];
export const mixedScripts = host => unicodeHost(host).split('.').some(l => SCRIPTS.filter(r => r.test(l)).length > 1);

// The label people read as "the name": paypal in paypal.com, barclays in barclays.co.uk.
const SECOND_LEVEL = new Set(['co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.br', 'com.au', 'co.jp', 'ne.jp', 'or.jp', 'com.mx',
  'co.in', 'com.cn', 'com.tr', 'co.za', 'com.ar', 'gouv.fr', 'co.nz', 'com.sg', 'com.hk', 'nu.com', 'co.kr', 'com.tw', 'co.il',
  'gov.br', 'org.br', 'net.br', 'co.at', 'or.at', 'asso.fr', 'com.es', 'com.pl', 'co.id', 'com.my', 'co.th', 'com.vn', 'ac.jp',
  'go.jp', 'gov.au', 'org.au', 'net.au', 'edu.au']);
function coreLabel(d) {
  const l = d.split('.');
  if (l.length >= 3 && SECOND_LEVEL.has(l.slice(-2).join('.'))) return l.at(-3);
  return l.length >= 2 ? l.at(-2) : l[0];
}

// Damerau-Levenshtein (optimal string alignment): typos, missing/extra/swapped letters.
function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

const OFFICIAL = BRANDS.flatMap(brand => brand.domains.map(domain => {
  const core = coreLabel(domain);
  return { brand, domain, core, sk: skeleton(core).replace(/ /g, '') };
})).sort((a, b) => (b.domain.endsWith('.com') - a.domain.endsWith('.com')) || a.domain.length - b.domain.length); // show paypal.com, not paypal.co.uk
// Words scammers glue to a brand: paypal-secure, amazon-login, secure-microsoft. Kept tight on purpose:
// cdn, images, mail, news… are common in real brand-owned domains.
const RISKY = new Set(['login', 'signin', 'logon', 'verify', 'verification', 'secure', 'security', 'account', 'accounts',
  'update', 'confirm', 'billing', 'payment', 'unlock', 'support', 'helpdesk', 'recovery', 'auth', 'alert', 'suspended',
  'refund', 'remboursement', 'connexion', 'compte', 'client', 'clients', 'validation', 'identity', 'wallet', 'claim']);

// Does this domain imitate a known brand's official domain? Returns { brand, real, deliberate } or null.
// deliberate = look-alike letters or the real domain used as a subdomain: never accidental, always reported.
// Otherwise (typo, brand + trap word) the caller only reports it if the email talks about that brand.
export function lookalikeOf(domain) {
  if (!domain || OFFICIAL.some(o => domain === o.domain || domain.endsWith('.' + o.domain))) return null;
  // paypal.com.evil.ru — but not paypal.com.br, a regional site that just isn't in our list.
  for (const o of OFFICIAL) {
    const at = domain.indexOf(o.domain + '.');
    if (at < 0 || (at > 0 && domain[at - 1] !== '.')) continue;
    const rest = domain.slice(at + o.domain.length + 1);
    if (!(/^[a-z]{2,3}$/.test(rest))) return { brand: o.brand, real: o.domain, deliberate: true };
  }
  const shown = coreLabel(unicodeHost(domain));
  const sk = skeleton(shown).replace(/ /g, '');
  for (const o of OFFICIAL) {
    if (o.core.length >= 4 && sk === o.sk && shown !== o.core) return { brand: o.brand, real: o.domain, deliberate: true };
  }
  for (const o of OFFICIAL) {
    if (o.brand.ambiguous || o.core.length < 5 || !/^[a-z0-9-]+$/.test(shown)) continue;
    const dist = editDistance(shown, o.core);
    const parts = shown.split('-');
    const combo = (parts.length > 1 && parts.includes(o.core) && parts.some(p => RISKY.has(p)))
      || [...RISKY].some(w => shown === o.core + w || shown === w + o.core);
    if (dist === 1 || (o.core.length >= 9 && dist === 2) || combo) return { brand: o.brand, real: o.domain, deliberate: false };
  }
  // The brand as a subdomain of someone else's domain: paypal.secure-verify.ru, amazon-billing.update.xyz.
  const sub = domain.split('.').slice(0, -base(domain).split('.').length);
  for (const o of OFFICIAL) {
    if (o.brand.ambiguous || o.core.length < 5) continue;
    if (sub.some(l => l === o.core || l.split('-').includes(o.core))) return { brand: o.brand, real: o.domain, deliberate: false };
  }
  return null;
}

// ---- Links: unwrap redirect wrappers, shorteners, free hosting -----------------------------------------------------

// Corporate filters and trackers rewrite links; judge where the click really ends up.
function unwrapOnce(url) {
  const h = url.hostname.toLowerCase(), p = url.searchParams;
  if (h.endsWith('.safelinks.protection.outlook.com')) return p.get('url'); // Microsoft Defender Safe Links
  if (h === 'urldefense.proofpoint.com' && url.pathname.startsWith('/v2/url')) {   // Proofpoint v2: "-3A" escapes, "_" for "/"
    return p.get('u')?.replace(/_/g, '/').replace(/-([0-9A-Fa-f]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16)));
  }
  if (h === 'linkprotect.cudasvc.com') return p.get('a'); // Barracuda Link Protection
  if (h === 'urldefense.com') return /\/v3\/__(.+?)__;/.exec(url.pathname + url.search)?.[1]; // Proofpoint v3
  // Google (url?q=), Facebook (l.php?u=), LinkedIn and the many trackers that carry the target in a parameter.
  for (const k of ['url', 'u', 'q', 'target', 'dest', 'destination', 'redirect', 'redirect_url', 'redirect_uri', 'link', 'to', 'goto', 'r', 'l']) {
    const v = p.get(k);
    if (v && /^https?:\/\//i.test(v)) return v;
  }
  return null;
}
// ponytail: Mimecast and emailing tools (Mailchimp, Sendgrid…) use opaque IDs; unwrapping those needs a network request.
export function resolveLink(href) {
  let url;
  try { url = new URL(href); } catch { return null; }
  const via = [];
  for (let i = 0; i < 5; i++) {
    const next = unwrapOnce(url);
    if (!next) break;
    try { const u = new URL(next); via.push(url.hostname); url = u; } catch { break; }
  }
  return { url, via };
}

const isListed = (set, host) => [...set].some(d => host === d || host.endsWith('.' + d));
// Click trackers of emailing platforms: the real destination is hidden behind an ID, so "shows X, goes to the tracker"
// is how every newsletter looks. Only a problem when the sender itself can't be verified.
const TRACKERS = new Set(['sendgrid.net', 'list-manage.com', 'mailchi.mp', 'mcsv.net', 'rs6.net', 'hubspotlinks.com',
  'hubspotemail.net', 'hs-sites.com', 'klclick.com', 'klclick1.com', 'klclick2.com', 'klclick3.com', 'klaviyomail.com', 'mjt.lu',
  'awstrack.me', 'pstmrk.it', 'customeriomail.com', 'mlsend.com', 'mlsend2.com', 'mailerlite.com', 'createsend.com',
  'createsend1.com', 'cmail19.com', 'cmail20.com', 'mandrillapp.com', 'sparkpostmail.com', 'spgo.io', 'sendibt2.com',
  'sendibt3.com', 'sendibm1.com', 'sendibm2.com', 'sendibm3.com', 'sp1-brevo.net', 'brevo.com', 'sendinblue.com', 'mailjet.com',
  'beehiiv.com', 'substack.com', 'convertkit-mail.com', 'convertkit-mail2.com', 'ck.page', 'maillist-manage.com',
  'maillist-manage.eu', 'zc.vg', 'emarsys.net', 'slgnt.eu', 'actito.be', 'mailgun.org', 'exacttarget.com', 'e2ma.net',
  'icptrack.com', 'iterable.com', 'linksynergy.com', 'awin1.com', 'doubleclick.net', 'eloqua.com', 'en25.com', 'mktoweb.com',
  'mkt.com', 'pardot.com', 'salesforce.com', 'acemlna.com', 'acemlnb.com', 'activehosted.com', 'getresponse.com', 'gr8.com',
  'omnisend.com', 'omnisnippet1.com', 'sailthru.com', 'stackla.com', 'responsys.net', 'rsys2.net', 'rsys5.net', 'bmetrack.com',
  'splio.com', 'sarbacane.com', 'mailpro.com', 'dmtrk.net', 'lnk.mailmunch.co', 'flodesk.com', 'kit.com']);
const SHORTENERS = new Set(['bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly',
  'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc', 's.id', 'bit.do', 'lnkd.in', 'qrco.de', 'short.io', 'shorte.st',
  'v.gd', 'tr.im', 'x.co', 'soo.gd', 'clck.ru', 'u.to', 'urlz.fr', 'bl.ink', 'tiny.one']);
// Free hosting where anyone can publish a page in minutes: where most fake login pages live.
const FREE_HOSTS = new Set(['firebaseapp.com', 'web.app', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app',
  'herokuapp.com', 'glitch.me', 'github.io', 'gitlab.io', 'repl.co', 'replit.dev', 'replit.app', 'onrender.com',
  'azurewebsites.net', 'blob.core.windows.net', 'web.core.windows.net', 'storage.googleapis.com', 'firebasestorage.googleapis.com',
  'appspot.com', 's3.amazonaws.com', 'r2.dev', 'wixsite.com', 'weebly.com', '000webhostapp.com', 'square.site',
  'godaddysites.com', 'webflow.io', 'framer.app', 'framer.website', 'carrd.co', 'notion.site', 'ngrok.io', 'ngrok-free.app',
  'ngrok.app', 'trycloudflare.com', 'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'w3s.link', 'nftstorage.link',
  'forms.gle', 'jotform.com', 'typeform.com', 'surge.sh', 'fly.dev', 'translate.goog']);
const FREE_PATHS = [['docs.google.com', '/forms'], ['sites.google.com', '/'], ['forms.office.com', '/'], ['forms.microsoft.com', '/']];
// Tunnels and IPFS have next to no legitimate use in an email.
const ALWAYS_RISKY = /(^|\.)(ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|ipfs\.io|dweb\.link|cloudflare-ipfs\.com|w3s\.link|nftstorage\.link)$/;
function freeHost(url) {
  const h = url.hostname.toLowerCase();
  const d = [...FREE_HOSTS].find(d => h === d || h.endsWith('.' + d));
  if (d) return d;
  const fp = FREE_PATHS.find(([host, path]) => h === host && url.pathname.startsWith(path));
  return fp ? fp[0] + (fp[1] === '/' ? '' : fp[1]) : null;
}
const CRED_WORDS = ['login', 'log in', 'sign in', 'signin', 'connexion', 'connectez vous', 'identifiant', 'identifiants',
  'password', 'mot de passe', 'verify', 'verifier', 'verification', 'confirm', 'confirmer', 'account', 'compte', 'update',
  'mettre a jour', 'suspended', 'suspendu', 'unlock', 'debloquer', 'contrasena', 'passwort', 'konto', 'conta', 'senha'].map(skeleton);

// self: the mailbox owner's address, if known. Lets us recognize the user's own sent mail.
// ---- Content helpers ------------------------------------------------------------------------------------------------
const PHRASES = Object.fromEntries(Object.entries(PHRASE_LISTS).map(([k, v]) => [k, [...new Set(v.map(skeleton))]]));
// Back from the compared form to the phrase as written, so the Gmail page can find it in the email and highlight it.
const ORIGINAL = new Map(Object.values(PHRASE_LISTS).flat().map(p => [skeleton(p), p]));
const CJK = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u;
const ZERO_WIDTH_ALL = /[​-‍⁠﻿­]/g;
const ZERO_WIDTH_IN_WORD = /\p{L}[​-‍⁠﻿­]+\p{L}/gu;
// ponytail: regex over inline styles; misses hiding done through <style> classes.
const HIDDEN_BLOCK = /<(div|span|p|td|font|a)\b[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?=\s*[;"'])|opacity\s*:\s*0(?:\.0+)?(?=\s*[;"'])|max-height\s*:\s*0(?:px)?(?=\s*[;"']))[^"']*["'][^>]*>([\s\S]*?)<\/\1>/gi;
const FREEMAIL = new Set(['gmail.com', 'googlemail.com', 'outlook.com', 'outlook.fr', 'hotmail.com', 'hotmail.fr', 'live.com',
  'live.fr', 'msn.com', 'yahoo.com', 'yahoo.fr', 'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me', 'protonmail.com',
  'gmx.com', 'gmx.de', 'gmx.fr', 'web.de', 'mail.com', 'laposte.net', 'orange.fr', 'wanadoo.fr', 'free.fr', 'sfr.fr',
  'yandex.ru', 'mail.ru', 'qq.com', '163.com', '126.com', 'naver.com', 'pm.me', 'protonmail.ch', 'tutanota.com', 'tutanota.de',
  'tuta.io', 'tuta.com', 'zoho.com', 'zohomail.eu', 'yandex.com', 'ya.ru', 'gmx.net', 'gmx.at', 'gmx.ch', 'hotmail.co.uk', 'hotmail.de',
  'hotmail.es', 'hotmail.it', 'outlook.de', 'outlook.es', 'outlook.it', 'live.co.uk', 'yahoo.co.uk', 'yahoo.de', 'yahoo.es',
  'yahoo.it', 'yahoo.co.jp', 'ymail.com', 'rocketmail.com', 'libero.it', 'seznam.cz', 'rambler.ru', 'fastmail.com', 'hey.com',
  'mailfence.com', 'posteo.de', 'web.de', 'freenet.de', 'wp.pl', 'o2.pl', 'onet.pl', 'interia.pl', 'uol.com.br', 'bol.com.br']);
// A free personal mailbox whose display name is nothing but a department or a service: "Mailbox Notice",
// "Webmail Care Team", "IT Support". A person's name never consists only of these words.
const ROLE_WORDS = new Set(['notice', 'notices', 'notification', 'notifications', 'alert', 'alerts', 'mailbox', 'mail', 'email', 'e',
  'webmail', 'admin', 'administrator', 'administration', 'it', 'helpdesk', 'help', 'desk', 'support', 'team', 'care', 'security',
  'service', 'services', 'billing', 'account', 'accounts', 'accounting', 'payroll', 'hr', 'human', 'resources', 'postmaster', 'system',
  'systems', 'department', 'dept', 'center', 'centre', 'verification', 'update', 'office', 'finance', 'legal', 'compliance', 'customer',
  'client', 'noreply', 'no', 'reply', 'server', 'quota', 'delivery', 'technical', 'tech', 'staff', 'portal', 'online', 'ticket', 'the',
  'avis', 'equipe', 'assistance', 'informatique', 'securite', 'administrateur', 'messagerie', 'compte', 'comptabilite', 'facturation',
  'ressources', 'humaines', 'direction', 'paie', 'servicio', 'soporte', 'cuenta', 'equipo', 'kundenservice', 'konto', 'abteilung',
  'servizio', 'assistenza', 'atendimento', 'suporte', 'klantenservice', 'obsluga'].map(skeleton));
// Words that make a subject about a brand a business message ("PayPal Billing Service", "DocuSign Remittance Receipt").
const BUSINESS_WORDS = ['invoice', 'billing', 'bill', 'receipt', 'payment', 'refund', 'order', 'statement', 'document', 'documents',
  'signature', 'sign', 'account', 'subscription', 'renewal', 'membership', 'delivery', 'package', 'parcel', 'shared', 'remittance',
  'transfer', 'alert', 'security', 'verify', 'verification', 'suspended', 'locked', 'facture', 'paiement', 'remboursement', 'commande',
  'recu', 'abonnement', 'compte', 'colis', 'livraison', 'virement', 'rechnung', 'zahlung', 'konto', 'paket', 'factura', 'pago', 'cuenta',
  'pedido', 'paquete', 'fattura', 'pagamento', 'ordine', 'conta', 'fatura', 'encomenda', 'factuur', 'betaling', 'rekening', 'pakket',
  'faktura', 'platnosc', 'zamowienie', 'paczka'].map(skeleton);

// Still dangerous from a sender the user trusts: that account may have been hacked.
const KEEP_FOR_TRUSTED = new Set(['attachment', 'attachment_double', 'attachment_rtlo', 'attachment_fake_program',
  'attachment_fake_html', 'link_ip', 'link_brand_lookalike', 'payment_change', 'blocked_sender', 'custom_keyword']);

const inList = (entries, email, domain) => (entries || []).some(v => {
  v = String(v).trim().toLowerCase().replace(/^@/, '');
  return v && (v === email || (!v.includes('@') && !!domain && (domain === v || domain.endsWith('.' + v))));
});

// IBANs with a valid checksum (ISO 13616 mod 97), so random reference numbers don't count.
export function validIban(s) {
  s = s.replace(/\s/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  let m = 0;
  for (const c of s.slice(4) + s.slice(0, 4)) m = Number(String(m) + (c >= 'A' ? c.charCodeAt(0) - 55 : c)) % 97;
  return m === 1;
}
function findIbans(text) {
  const out = [];
  for (const [cand] of text.matchAll(/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,34}/g)) {
    // the pattern can run into the next word ("… 189 BIC"): trim from the end until the checksum holds
    let c = cand.replace(/ /g, '');
    while (c.length >= 15 && !validIban(c)) c = c.slice(0, -1);
    if (c.length >= 15) out.push(c);
  }
  return out;
}
// Crypto wallets: Bitcoin bech32 (checksum verified), legacy Bitcoin, Ethereum.
function bech32ok(a) {
  const C = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l', G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  a = a.toLowerCase();
  const sep = a.lastIndexOf('1'), hrp = a.slice(0, sep), data = [...a.slice(sep + 1)].map(c => C.indexOf(c));
  if (data.includes(-1)) return false;
  let chk = 1;
  for (const v of [...[...hrp].map(c => c.charCodeAt(0) >> 5), 0, ...[...hrp].map(c => c.charCodeAt(0) & 31), ...data]) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= G[i];
  }
  return chk === 1 || chk === 0x2bc830a3;
}
function findWallets(text) {
  return [
    ...[...text.matchAll(/\bbc1[ac-hj-np-z02-9]{11,71}\b/gi)].map(m => m[0]).filter(bech32ok),
    ...[...text.matchAll(/\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g)].map(m => m[0]).filter(a => /\d/.test(a) && /[a-z]/.test(a) && /[A-Z]/.test(a)),
    ...[...text.matchAll(/\b0x[a-fA-F0-9]{40}\b/g)].map(m => m[0]),
  ];
}

// Shared by analyze() and the background (which may add the local AI's opinion afterwards).
export function scoreOf(findings) {
  const score = findings.reduce((s, f) => s + ({ high: 3, warn: 1 }[f.level] || 0), 0);
  return { score, verdict: score >= 3 ? 'danger' : score >= 1 ? 'suspect' : 'ok' };
}
// Who sent it, without running the whole analysis: the background needs it to look up the local database first.
export function senderOf(raw) {
  const h = parseHeaders(split(raw).head);
  return { ...addr(h.from?.[0]), messageId: h['message-id']?.[0]?.trim() || '' };
}

// context: what the local database knows (seen sender, lists). rules: the user's settings for each check.
//   rules.levels = { code: 'off' | 'info' | 'warn' | 'high' } overrides the built-in level of any check.
export function analyze(raw, { self = '', context = {}, rules = {} } = {}) {
  const findings = [];
  const seen = new Map();
  // Findings carry a code + args; the UI turns them into plain-language text in the user's language.
  const flag = (level, code, ...args) => {
    const forced = rules.levels?.[code];
    if (forced === 'off') return;
    if (forced && level !== 'ok') level = forced;
    const key = code + args.join('|');
    if (!seen.has(key)) seen.set(key, findings[findings.push({ level, code, args }) - 1]);
    return seen.get(key); // the finding, so links can point at the reasons they were flagged for
  };
  const outerFlag = flag;
  let confirmed = false; // sender identity verified (SPF/DKIM/DMARC or own sent mail)

  const h = parseHeaders(split(raw).head);
  const out = { parts: [], attachments: [], files: [] };
  walk(raw, out);

  const from = addr(h.from?.[0]);
  const subject = decodeWords(h.subject?.[0] || '');
  if (!from.domain) flag('high', 'from_missing');


  // Authentication-Results: the topmost one is added by the receiving server; lower ones can be forged by the sender.
  const authRaw = h['authentication-results']?.[0] || '';
  const auth = authRaw.toLowerCase();
  // Several DKIM signatures are common (the sender's + the emailing platform's): one valid signature is enough.
  const results = k => [...auth.matchAll(new RegExp(`\\b${k}=(\\w+)([^;]*)`, 'g'))];
  const dkims = results('dkim');
  const res = {
    spf: results('spf')[0]?.[1] || null,
    dkim: (dkims.find(m => m[1] === 'pass') || dkims[0])?.[1] || null,
    dmarc: results('dmarc')[0]?.[1] || null,
  };
  // Domains that SPF / DKIM actually vouched for, to check they match the visible sender.
  const sameOrg = d => !!d && !!from.domain && base(d) === base(from.domain);
  const dkimDomains = dkims.filter(m => m[1] === 'pass').map(m => /header\.[id]=@?([\w.-]+)/.exec(m[2])?.[1]).filter(Boolean);
  const dkimDomain = dkimDomains.find(sameOrg) || dkimDomains[0] || null;
  const spfDomain = /spf=pass[^;]*?smtp\.mailfrom=(?:[^@;\s]*@)?([\w.-]+)/.exec(auth)?.[1] || null;
  const aligned = [...dkimDomains, spfDomain].some(sameOrg);

  // A message the user sent never went through an incoming mail server, so it carries no Authentication-Results.
  // A forged "from yourself" email does arrive from outside, gets that header, and is judged normally below.
  // ARC: forwarders and mailing lists break SPF/DKIM but seal a record of the original checks. We only trust that
  // record when the receiving server itself verified the seals (Gmail writes arc=pass in its Authentication-Results).
  const arc = /\barc=(\w+)/.exec(auth)?.[1] || null;
  const byI = name => (h[name] || []).map(v => ({ i: +(/\bi=(\d+)/.exec(v)?.[1] || 0), v: v.toLowerCase() })).sort((x, y) => x.i - y.i);
  const arcOrig = byI('arc-authentication-results')[0]?.v || '';
  const forwarder = /\bd=([\w.-]+)/.exec(byI('arc-seal')[0]?.v || '')?.[1] || null;
  const forwarded = arc === 'pass' && (/\bdmarc=pass/.test(arcOrig) || (/\bspf=pass/.test(arcOrig) && /\bdkim=pass/.test(arcOrig)));

  const ownSent = !authRaw && self && from.email === self.toLowerCase();
  const passedAny = res.spf === 'pass' || res.dkim === 'pass';
  const officialDomain = !!from.domain && BRANDS.some(b => isOfficial(b, from.domain));
  // fail = the domain says "not us"; none / softfail / neutral / temperror… = nobody vouches, weaker.
  const failFlags = level => { for (const k of ['spf', 'dkim']) if (res[k] && res[k] !== 'pass') flag(level ?? (res[k] === 'fail' ? 'high' : 'warn'), `${k}_fail`); };
  // A verified free mailbox only proves the account exists: anyone can create robert1994@gmail.com. Say that instead of a
  // reassuring "identity confirmed" that users read as "trustworthy person".
  const authOk = () => FREEMAIL.has(from.domain) ? flag('info', 'auth_freemail', from.domain) : flag('ok', 'auth_ok');
  if (ownSent) { confirmed = true; flag('info', 'own_message'); }
  else if (forwarded && [res.spf, res.dkim, res.dmarc].some(r => r !== 'pass')) {
    (confirmed = true, authOk()); flag('info', 'forwarded', forwarder || '?');
  } else if (res.dmarc === 'pass') {
    // DMARC needs only one of SPF / DKIM, aligned with the visible domain: a soft SPF or a broken extra signature doesn't matter.
    (confirmed = true, authOk());
  } else if (res.dmarc === 'fail') {
    // Nothing vouches at all, or a big brand's domain (their policy is strict, so this is forgery): strong.
    // Otherwise it's usually a sender whose emailing platform was never set up to sign for their domain.
    const strong = !passedAny || officialDomain;
    flag(strong ? 'high' : 'warn', 'dmarc_fail');
    failFlags(strong ? undefined : 'info');
  } else if (aligned) {
    // No DMARC record (Gmail just omits it): SPF or DKIM passed for the sender's own domain, so identity still holds.
    (confirmed = true, authOk()); flag('info', 'dmarc_missing');
  } else if (passedAny) {
    // Signed, but by someone else (typically the emailing platform): can't vouch for the visible sender.
    flag(context.seen ? 'info' : 'warn', 'auth_unaligned', dkimDomains[0] || spfDomain || '?', from.domain || '?');
  } else {
    failFlags();
    if (![res.spf, res.dkim].some(r => r && r !== 'pass')) flag('warn', 'auth_unknown');
  }
  // BIMI: the receiver checked the brand's registered logo. Only trusted from the receiver's own header.
  const bimi = /\bbimi=(\w+)/.exec(auth)?.[1] || null;
  if (bimi === 'pass') flag('ok', 'bimi_ok');

  // Clock and header oddities are misconfigured servers far more often than forgeries: notes once the sender is verified.
  const tech = confirmed ? 'info' : 'warn';
  const sameBrand = (a, b) => BRANDS.some(br => isOfficial(br, a) && isOfficial(br, b));

  // Mass mailings (newsletters, ads) announce themselves with List-Unsubscribe / Precedence: bulk, or an "unsubscribe" link.
  // Discussion lists (Google Groups…) also have List-Unsubscribe but carry List-Post: they're conversations, not mass mail.
  const unsubIn = s => { const k = ` ${skeleton(s.replace(/<[^>]+>/g, ' '))} `; return PHRASES.unsubscribe.some(p => k.includes(CJK.test(p) ? p : ` ${p} `)); };
  // Only the headers count for softening: emailing platforms add them, while phishers paste a fake "unsubscribe" link
  // in the body to look like a newsletter. That link alone only makes unverified mail "spam".
  const marketing = !h['list-post'] && !!(h['list-unsubscribe'] || /\bbulk\b/i.test(h.precedence?.[0] || '') || h['x-campaign'] || h['x-campaignid'] || h['x-campaign-id']);
  const unsubLink = !h['list-post'] && out.parts.some(p => p.html && [...p.text.matchAll(/<a\b[^>]*>([\s\S]*?)<\/a>/gi)].some(m => unsubIn(m[1])));

  // Delivery route. Received headers are newest first; each server stamps the time after the last ";".
  // The lowest hops can be written by the sender, so contradictions there are themselves a sign of forgery.
  const HOUR = 3600e3;
  const stamp = v => Date.parse(v.replace(/\([^)]*\)/g, ' ').trim());
  const hops = (h.received || []).map(v => ({ raw: v, t: stamp(v.slice(v.lastIndexOf(';') + 1)) }));
  const times = hops.map(x => x.t).filter(t => !Number.isNaN(t));
  if (times.some((t, i) => i > 0 && t - times[i - 1] > HOUR)) flag(tech, 'received_time');
  const transit = times.length > 1 ? (times[0] - times.at(-1)) / HOUR : 0;
  if (transit > 24) flag('info', 'slow_transit', String(Math.round(transit)));
  const originRaw = hops.at(-1)?.raw || '';
  const origin = [/^from\s+(\S+)/i.exec(originRaw)?.[1], /\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]*:[0-9a-f:]+)\]?/i.exec(/\(([^)]*)\)/.exec(originRaw)?.[1] || '')?.[1]]
    .filter(Boolean).join(' ') || null;

  // Date and Message-ID: real mail software always sets both.
  const date = h.date?.[0] || null;
  if (!date) flag(tech, 'date_missing');
  else if (times.length && stamp(date) - times[0] > HOUR / 4) flag(tech, 'date_future');
  const msgId = h['message-id']?.[0] || '';
  const msgIdDomain = /@([\w.-]+)>?\s*$/.exec(msgId)?.[1]?.toLowerCase() || null;
  // Gmail invents a "...@mx.google.com" ID when the sender didn't provide one.
  if (!ownSent && (!msgIdDomain || msgIdDomain.endsWith('mx.google.com'))) flag(tech, 'msgid_missing');

  // Sending software.
  const mailer = (h['x-mailer']?.[0] || h['user-agent']?.[0] || '').slice(0, 80);
  const BULK = /leaf\s*php\s*mailer|atomic\s*mail|sendblaster|mass\s*mail|gammadyne|bulk\s*mail|ultimate\s*mailer|turbo-?mailer|mailking|super\s*mailer/i;
  if (BULK.test(mailer)) flag('warn', 'bulk_tool', mailer);
  else if (/phpmailer/i.test(mailer) || h['x-php-originating-script'] || h['x-php-script']) flag('info', 'web_script');

  // Brand impersonation: the name says "PayPal" but the address isn't one of PayPal's official domains.
  // The address's local part counts too ("paypal-service@evil.ru"), but not for ambiguous names (orange@gmail.com is a person).
  const claim = claimedBrand(from.name) || claimedBrand(from.email.split('@')[0], { allowAmbiguous: false });
  if (claim && from.domain) {
    if (isOfficial(claim.brand, from.domain)) flag('ok', 'brand_ok', claim.brand.brand);
    // Softer when the brand is only mentioned ("Les offres Amazon du jour") or the sender has a verified logo (BIMI:
    // a registered trademark owner our list may simply not know yet).
    // A verified newsletter that merely mentions the brand ("Les offres Amazon du jour") is just a note.
    else flag(claim.pure && bimi !== 'pass' ? 'high' : confirmed && marketing ? 'info' : 'warn', 'brand_spoof', claim.brand.brand, from.domain);
  }

  // What the email talks about: a typo or "brand + trap word" domain is only reported when the email mentions that brand.
  const text = out.parts.map(p => p.html ? p.text.replace(/<style[\s\S]*?<\/style>|<[^>]+>/gi, ' ') : p.text).join(' ').slice(0, 50000);
  const about = ` ${skeleton([from.name, decodeWords(h.subject?.[0] || ''), text].join(' '))} `;
  const mentions = brand => BRAND_NAMES.get(brand).some(n => about.includes(` ${n} `));
  const imitation = domain => {
    const l = lookalikeOf(domain);
    return l && (l.deliberate || mentions(l.brand)) && !(confirmed && isOfficial(l.brand, from.domain)) ? l : null;
  };
  const fromFake = imitation(from.domain);
  if (!fromFake && mixedScripts(from.domain)) flag('warn', 'from_lookalike', unicodeHost(from.domain));
  if (fromFake && fromFake.brand !== claim?.brand) flag('high', 'sender_lookalike', from.domain, fromFake.real);
  const rtEarly = addr(h['reply-to']?.[0]);
  // A brand in the Reply-To's name ("Wells Fargo Online" <x@random.eu>): replies go to an impostor, even when the
  // email itself really comes from Google Drive, PayPal or DocuSign (their sharing / invoicing features are abused).
  const rtClaim = rtEarly.domain && claimedBrand(rtEarly.name);
  if (rtClaim && rtClaim.brand !== claim?.brand && !isOfficial(rtClaim.brand, rtEarly.domain)) flag(rtClaim.pure ? 'high' : 'warn', 'brand_spoof', rtClaim.brand.brand, rtEarly.domain);
  const rtFake = rtEarly.domain !== from.domain && imitation(rtEarly.domain);
  if (rtFake) flag('high', 'sender_lookalike', rtEarly.domain, rtFake.real);

  // ---- Personal context, from the local database ----
  const trusted = inList(context.trusted, from.email, from.domain);
  if (inList(context.blocked, from.email, from.domain)) flag('high', 'blocked_sender', from.email);
  const trustedConfirmed = trusted && confirmed; // a trusted address is only trusted when it isn't forged
  if (trustedConfirmed) flag('ok', 'trusted_sender');
  const nameKey = skeleton(from.name);
  const fullName = nameKey.split(' ').length >= 2; // "Marc" alone collides with every other Marc
  // VIPs: their name, from an address that isn't theirs.
  for (const v of context.vips || []) {
    const vk = skeleton(v.label || '');
    if (vk && ` ${nameKey} `.includes(` ${vk} `) && from.email !== (v.value || '').toLowerCase()) flag('high', 'vip_spoof', v.label, from.email);
  }
  // Colleagues: a full name only ever seen from the organization's domain, now writing from outside it.
  const selfDomain = self.split('@')[1]?.toLowerCase();
  const org = [...(context.orgDomains || []), ...(selfDomain && !FREEMAIL.has(selfDomain) ? [selfDomain] : [])];
  const inOrg = d => org.some(o => d === o || d.endsWith('.' + o));
  if (fullName && from.domain && !inOrg(from.domain)) {
    const colleague = (context.sameName || []).find(s => s.email !== from.email && inOrg(s.domain));
    if (colleague) flag('high', 'colleague_spoof', from.name, colleague.email);
  }
  // context.seen: null = never seen before, undefined = no history available (e.g. tests, dropped file).
  const firstContact = !ownSent && context.seen === null;
  if (firstContact) flag('info', 'first_contact');
  // Content signals (urgency, threats…) stay notes only for a sender both verified AND already seen before:
  // a scammer's own domain passes SPF/DKIM too.
  const known = confirmed && !!context.seen;
  const soft = known ? 'info' : 'warn';

  const nameEmail = /[\w.+-]+@[\w-]+(\.[\w-]+)+/.exec(from.name)?.[0]?.toLowerCase();
  // "news@shop.com" <info@shop.com> is just sloppy; the trick is a name showing another organization's address.
  if (nameEmail && nameEmail !== from.email && !sameOrg(nameEmail.split('@')[1])) flag('high', 'display_spoof', nameEmail, from.email);

  // Free personal mailbox posing as a company, an administration or a department.
  if (FREEMAIL.has(from.domain) && !ownSent && !claim) {
    const words = skeleton(from.name).split(' ').filter(Boolean);
    const selfCore = selfDomain && !FREEMAIL.has(selfDomain) ? skeleton(coreLabel(selfDomain)) : null;
    const subjectWords = ` ${skeleton(subject)} `;
    const subjectBrand = BRANDS.find(b => !b.ambiguous && BRAND_NAMES.get(b).some(n => n.length >= 4 && subjectWords.includes(` ${n} `)));
    if (words.length && words.every(w => ROLE_WORDS.has(w) || w === selfCore || /^\d+$/.test(w)) && words.some(w => w !== selfCore && !/^\d+$/.test(w))) {
      flag(soft, 'freemail_impersonation', from.name, from.domain);
    } else if (subjectBrand && BUSINESS_WORDS.some(w => subjectWords.includes(` ${w} `)) && /\d{3,}|[®™#]/.test(subject)) {
      // Brand + business word + a reference number or ® ("PayPal Billing Service 6428"): written as the brand, not by a
      // friend asking "Ma commande Amazon est arrivée ?".
      flag(soft, 'freemail_impersonation', subjectBrand.brand, from.domain);
    }
  }

  const rp = addr(h['return-path']?.[0]);
  // Emailing platforms always use their own bounce address: only worth a note, and nothing once DMARC vouched for the sender.
  if (!confirmed && rp.domain && from.domain && base(rp.domain) !== base(from.domain)) flag('info', 'return_path', rp.domain, from.domain);

  const rt = addr(h['reply-to']?.[0]);
  // Replies going to a support desk or a sister domain are normal for a verified sender; to a free mailbox they're the classic diversion.
  if (rt.domain && from.domain && base(rt.domain) !== base(from.domain) && !sameBrand(rt.domain, from.domain)) {
    flag((!confirmed && !marketing) || (FREEMAIL.has(rt.domain) && !FREEMAIL.has(from.domain)) ? 'warn' : 'info', 'reply_to', rt.email);
  }

  // Credential context: talk of logging in / verifying, or of a known brand. Free-hosting links only become an alert then.
  // Ambiguous brand names (Orange, Free, Apple…) are ordinary words: they don't make an email "about a brand".
  const credContext = CRED_WORDS.some(w => about.includes(` ${w} `)) || BRANDS.some(b => !b.ambiguous && mentions(b));

  const links = [];
  const risky = []; // links worth a warning page when clicked: { href, host, findings }
  const checkLink = (href, inner = '') => {
    const own = [];
    const flag = (...a) => { const f = outerFlag(...a); if (f) own.push(f); };
    const resolved = resolveLink(href.replace(/&amp;/g, '&'));
    // data:text/html opens a page built inside the email itself: only phishing does that. javascript: / vbscript: run
    // code; old templates used them for pop-ups and browsers neutralize them, so they're an alert, not a strong one.
    if (resolved && /^(javascript|vbscript|data):$/i.test(resolved.url.protocol)) {
      const scheme = resolved.url.protocol.slice(0, -1).toLowerCase();
      if (scheme === 'data' ? !/^data:image\//i.test(resolved.url.href) : !/^javascript:\s*(void\b|;|$)/i.test(resolved.url.href)) {
        flag(scheme === 'data' ? 'high' : 'warn', 'link_script', scheme);
      }
      return;
    }
    if (!resolved || !/^https?:$/.test(resolved.url.protocol)) return;
    const { url, via } = resolved;
    const host = url.hostname.toLowerCase();
    if (IP_HOST.test(host)) flag('high', 'link_ip', host);
    // https://www.paypal.com@evil.ru/ : everything before "@" is a user name, the site is what comes after.
    const user = decodeURIComponent(url.username || '');
    if (user.includes('.')) flag('high', 'link_userinfo', user, host);
    // The brand's name in the path of another site (evil.ru/paypal/login), in an email about that brand asking to log in.
    const segs = ` ${skeleton(url.pathname)} `;
    const pathBrand = !(confirmed && marketing) && BRANDS.find(b => !b.ambiguous && mentions(b) && !isOfficial(b, host)
      && BRAND_NAMES.get(b).some(n => n.length >= 5 && segs.includes(` ${n} `)));
    if (pathBrand && CRED_WORDS.some(w => ` ${skeleton(inner + ' ' + url.pathname)} `.includes(` ${w} `)) && !(confirmed && isOfficial(pathBrand, from.domain))) {
      flag('warn', 'link_brand_path', host, pathBrand.brand);
    }
    const linkFake = imitation(host);
    if (linkFake) flag('high', 'link_brand_lookalike', unicodeHost(host), linkFake.real);
    else if (mixedScripts(host)) flag('warn', 'link_lookalike', unicodeHost(host));
    const shown = DOMAIN_IN_TEXT.exec(inner.replace(/<[^>]+>/g, ' '))?.[1];
    if (shown && base(shown) !== base(host) && !sameBrand(shown, host)) {
      // Through an emailing platform's click tracker or the sender's own domain: normal for a verified sender,
      // and only a note in unverified mass mail (already called spam: no need to pile alerts on its plumbing).
      const tracked = isListed(TRACKERS, host) || (confirmed && sameOrg(host));
      if (!(tracked && confirmed)) flag(!tracked ? 'high' : marketing ? 'info' : 'warn', 'link_mismatch', shown, host);
    }
    if (isListed(SHORTENERS, host)) flag('info', 'link_shortener', host);
    const free = freeHost(url);
    if (free) {
      const risky = ALWAYS_RISKY.test(host) || !(confirmed && marketing) && (credContext || CRED_WORDS.some(w => ` ${skeleton(inner + ' ' + url.pathname)} `.includes(` ${w} `)));
      flag(risky ? 'warn' : 'info', 'link_free_host', free);
    }
    if (links.length < 30 && !links.some(l => l.host === host && l.shown === shown)) links.push({ shown: shown || null, host, via });
    if (own.length) risky.push({ href, host, findings: own });
  };
  // ponytail: regex over HTML, not a DOM parser — good enough for <a href>, misses links built by CSS/JS tricks.
  for (const p of out.parts) {
    if (p.html) for (const [, href, inner] of p.text.matchAll(/<a\b[^>]*?href\s*=\s*["']?([^"'\s>]+)[^>]*>([\s\S]*?)<\/a>/gi)) checkLink(href, inner);
    else for (const [href] of p.text.matchAll(/https?:\/\/[^\s<>"')\]]+/gi)) checkLink(href);
  }

  // ---- Content ----
  const hits = list => list.filter(p => CJK.test(p) ? about.includes(p) : about.includes(` ${p} `));
  const urgency = hits(PHRASES.urgency), secrecy = hits(PHRASES.secrecy);
  // Ads live on "last chance", responsive templates hide whole blocks, promos are often one big picture:
  // in mass mailings those are notes. Threats, credential requests and the rest keep their level.
  const promo = marketing ? 'info' : soft;
  if (urgency.length) flag(promo, 'urgency');
  // News and newsletters quote "legal action" in headlines: in mass mail a threat only counts next to a credentials request.
  const credentials = hits(PHRASES.credentials).length;
  if (hits(PHRASES.threat).length) flag(marketing && !credentials ? 'info' : soft, 'threat');
  // Webmail lures: always in the subject; in the body only outside newsletters (tech news talks about passwords too).
  const subjectKey = ` ${skeleton(subject)} `;
  const lure = PHRASES.mailboxLure.some(p => subjectKey.includes(CJK.test(p) ? p : ` ${p} `)) || (!marketing && hits(PHRASES.mailboxLure).length);
  if (credentials || lure) flag(soft, 'credentials');
  // "Your jose@monkey.org storage is full", "(monkey.org) password expiry": phishing kits put the victim's address or
  // domain in the subject. Real notices about your account come from your own organization or the service itself.
  const selfAddr = self.toLowerCase();
  const subj = subject.toLowerCase();
  if (selfAddr && !ownSent && !sameOrg(selfDomain) && !officialDomain
    && (subj.includes(selfAddr) || (!FREEMAIL.has(selfDomain) && subj.includes(selfDomain)))) flag(soft, 'recipient_in_subject', selfAddr);
  if (secrecy.length) flag(soft, 'secrecy');
  // Bank details change: the heart of invoice / CEO fraud. Stays an alert even for known senders: it usually
  // comes from a real but hacked mailbox. With a valid IBAN in the email it's a strong alert.
  const ibans = findIbans(text);
  if (hits(PHRASES.paymentChange).length) flag(ibans.length ? 'high' : 'warn', 'payment_change');
  // Gift cards: an ad says "buy a gift card"; a scam asks for the codes, or pushes secrecy and urgency.
  if (hits(PHRASES.giftCard).length && (hits(PHRASES.giftAsk).length || (secrecy.length && urgency.length))) {
    flag(known ? 'warn' : 'high', 'gift_card_scam');
  }
  // Crypto: an address alone is a note; with the sextortion script it's the classic blackmail email.
  const wallets = findWallets(text);
  const sextortion = hits(PHRASES.sextortion).length;
  if (wallets.length && sextortion >= 2) flag('high', 'sextortion');
  else if (sextortion >= 4) flag('warn', 'sextortion');
  else if (wallets.length) flag('info', 'crypto_address');
  // Invisible text: zero-width characters splitting words ("Pay\u200bPal") and big hidden blocks meant for filters.
  // Newsletters hide a short preview line ("preheader"): only large hidden blocks count.
  const zw = text.match(ZERO_WIDTH_IN_WORD) || [];
  if (zw.length) {
    const joined = ` ${skeleton(text.replace(ZERO_WIDTH_ALL, ''))} `;
    const broken = BRANDS.find(b => BRAND_NAMES.get(b).some(n => n.length >= 4 && joined.includes(` ${n} `) && !about.includes(` ${n} `)));
    if (broken) flag('high', 'zero_width', broken.brand);
    else if (zw.length >= 3) flag('warn', 'zero_width_text');
  }
  let hidden = 0;
  for (const p of out.parts.filter(p => p.html)) {
    for (const m of p.text.matchAll(HIDDEN_BLOCK)) hidden += m[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().length;
  }
  if (hidden >= (rules.hiddenTextMin ?? 200)) flag(marketing ? 'info' : 'warn', 'hidden_text');
  // Fake reply: "RE:" with none of the headers a real reply carries. Forwards (Fwd:, TR:, WG:…) never carry them,
  // and discussion lists (List-Id) often strip them: not checked.
  if (!ownSent && /^\s*(re|aw|sv|vs|odp|antw|r)\s*:/i.test(subject) && !h['in-reply-to'] && !h.references && !h['thread-index'] && !h['list-id']) {
    flag(soft, 'fake_reply');
  }
  // An email that is just a picture: nothing for filters (or the user) to read.
  if (out.parts.some(p => p.html && /<img\b/i.test(p.text)) && text.replace(/\s+/g, ' ').trim().length < (rules.imageOnlyMax ?? 30)) {
    flag(promo, 'image_only');
  }
  // Callback phishing: fake renewal / charge + a phone number to call, and (almost) no links.
  const phone = [...text.matchAll(/(?:\+|\b)\d[\d\s().-]{7,}\d\b/g)].map(m => m[0].trim()).find(p => { const d = p.replace(/\D/g, '').length; return d >= 9 && d <= 15; });
  if (phone && hits(PHRASES.subscription).length >= 2 && links.length <= 1) {
    flag(known ? 'warn' : 'high', 'callback_scam', phone);
  }
  for (const k of context.keywords || []) {
    const kk = skeleton(k);
    if (kk && (CJK.test(kk) ? about.includes(kk) : about.includes(` ${kk} `))) flag('warn', 'custom_keyword', k);
  }

  for (const f of out.files) {
    const name = f.name.replace(BIDI_ALL, '');
    // "facture\u202Efdp.exe" displays as "factureexe.pdf": the bidi override flips the end of the name.
    if (BIDI.test(f.name)) { flag('high', 'attachment_rtlo', name); continue; }
    if (DOUBLE_EXT.test(name) && DANGEROUS_EXT.test(name)) { flag('high', 'attachment_double', name); continue; }
    // Real type from the first bytes vs the extension it pretends to have. Office files are zips: only flag
    // archives for extensions that never are.
    const kind = magicKind(f.head);
    if (DOC_EXT.test(name)) {
      if (kind === 'program') { flag('high', 'attachment_fake_program', name); continue; }
      if (kind === 'html' && !/\.(txt|csv)$/i.test(name)) { flag('high', 'attachment_fake_html', name); continue; }
      if (kind === 'archive' && !/\.(docx|xlsx|pptx|odt|ods|odp)$/i.test(name)) { flag('warn', 'attachment_fake_archive', name); continue; }
    }
    if (DANGEROUS_EXT.test(name)) flag('high', 'attachment', name);
  }

  // Cold sales outreach: a stranger's "came across your project… just reply yes". One strong phrase or two weaker ones,
  // only from someone never seen before and outside the organization.
  const cold = PHRASES.coldOutreach.filter(p => about.includes(` ${p} `));
  const coldFlag = !context.seen && !ownSent && !inOrg(from.domain) && (cold.some(p => PHRASES.coldStrong.includes(p)) || cold.length >= 2)
    && flag('warn', 'cold_outreach');
  // Gmail itself filed it in Spam: Peeky must not contradict that with "no warning signs".
  const gmailSpam = context.gmailSpam && flag('warn', 'gmail_spam');
  // Mass mailing: from a verified sender it's a newsletter / ad, from an unverifiable one it's spam.
  const massSpam = !confirmed && (marketing || unsubLink) && flag('warn', 'spam');
  const kind = massSpam || coldFlag || gmailSpam ? 'spam' : confirmed && marketing && flag('info', 'commercial') ? 'commercial' : null;

  // The words behind each content alert, to highlight them in the email (only for alerts, after trust and settings).
  const evidence = [
    ['urgency', urgency], ['threat', hits(PHRASES.threat)], ['secrecy', secrecy],
    ['credentials', [...hits(PHRASES.credentials), ...(marketing ? [] : hits(PHRASES.mailboxLure))]],
    ['payment_change', hits(PHRASES.paymentChange)], ['payment_change', ibans, true],
    ['gift_card_scam', [...hits(PHRASES.giftCard), ...hits(PHRASES.giftAsk)]],
    ['sextortion', hits(PHRASES.sextortion)], ['sextortion', wallets, true], ['crypto_address', wallets, true],
    ['callback_scam', hits(PHRASES.subscription)], ['callback_scam', phone ? [phone] : [], true],
    ['cold_outreach', cold], ['custom_keyword', (context.keywords || []).filter(Boolean)],
  ];

  // A verified sender the user trusts: everything becomes a note, except what stays dangerous even from a real
  // (possibly hacked) account.
  if (trustedConfirmed) for (const f of findings) if ((f.level === 'warn' || f.level === 'high') && !KEEP_FOR_TRUSTED.has(f.code)) f.level = 'info';
  const { score, verdict } = scoreOf(findings);
  // loose: IBANs / wallets / phone numbers, which the email may space or punctuate differently.
  const marks = [];
  for (const [code, list, loose] of evidence) {
    if (!findings.some(f => f.code === code && (f.level === 'warn' || f.level === 'high'))) continue;
    for (const p of list) {
      const t = loose ? p : ORIGINAL.get(p) ?? p;
      if (marks.length < 40 && !marks.some(m => m.text === t)) marks.push({ code, text: t, ...(loose && { loose: true }) });
    }
  }
  // Only links that ended up as an alert (after the user's levels and trust) get the warning page.
  const riskyLinks = risky.map(r => ({ href: r.href, host: r.host, findings: r.findings.filter(f => f.level === 'warn' || f.level === 'high') }))
    .filter(r => r.findings.length).slice(0, 50);
  // Raw facts behind the verdict, shown in expert mode.
  const details = {
    authServer: authRaw.split(';')[0].trim() || null, ...res, dkimDomain, spfDomain, arc, forwarder, bimi,
    hops: hops.length, origin, date, messageId: msgId || null, mailer: mailer || null,
    brand: claim ? `${claim.brand.brand} (${from.domain && isOfficial(claim.brand, from.domain) ? 'official' : 'not official'})` : null,
    from: from.email || null, returnPath: rp.email || null, replyTo: rt.email || null,
    links, attachments: out.attachments, ibans, wallets, firstContact, trusted: trustedConfirmed,
  };
  // excerpt: what the optional local AI reads (never leaves the computer either).
  const excerpt = `From: ${from.name} <${from.email}>\nSubject: ${subject}\n\n${text.replace(/\s+/g, ' ').slice(0, 2500)}`;
  return { verdict, score, kind, findings, details, riskyLinks, marks, excerpt, from: from.email, subject };
}
