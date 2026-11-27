// Parse a raw .eml and flag phishing signals. Pure function: runs in the browser and in Node.

const DANGEROUS_EXT = /\.(exe|scr|com|pif|bat|cmd|msi|js|jse|vbs|vbe|wsf|hta|jar|ps1|lnk|iso|img|vhdx?|html?|svg|docm|xlsm|pptm)$/i;
const IP_HOST = /^\d{1,3}(\.\d{1,3}){3}$|^\[/;
const DOMAIN_IN_TEXT = /\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b/i;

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
  if (filename) out.attachments.push(filename);
  else if (/^text\//i.test(ct)) out.parts.push({ html: /html/i.test(ct), text: decodeBody(body, h['content-transfer-encoding']?.[0], param(ct, 'charset')) });
}

export function addr(s = '') {
  s = decodeWords(s);
  const m = /<([^>]*)>/.exec(s);
  const email = (m ? m[1] : s).trim().toLowerCase();
  const name = m ? s.slice(0, m.index).trim().replace(/^"|"$/g, '') : '';
  return { name, email, domain: email.split('@')[1] || '' };
}

// ponytail: naive "last two labels" — wrong for co.uk / gouv.fr etc. Swap in a Public Suffix List if false positives bite.
const base = d => (d || '').toLowerCase().replace(/\.$/, '').split('.').slice(-2).join('.');

export function analyze(raw) {
  const findings = [];
  const seen = new Set();
  const flag = (level, msg) => { if (!seen.has(msg)) { seen.add(msg); findings.push({ level, msg }); } };

  const h = parseHeaders(split(raw).head);
  const out = { parts: [], attachments: [] };
  walk(raw, out);

  // Authentication-Results: the topmost one is added by the receiving server; lower ones can be forged by the sender.
  const auth = (h['authentication-results']?.[0] || '').toLowerCase();
  for (const k of ['spf', 'dkim', 'dmarc']) {
    const r = new RegExp(`\\b${k}=(\\w+)`).exec(auth)?.[1];
    if (!r) flag('warn', `${k.toUpperCase()} : aucun résultat dans les en-têtes`);
    else if (r === 'pass') flag('ok', `${k.toUpperCase()} = pass`);
    else flag('high', `${k.toUpperCase()} = ${r}`);
  }

  const from = addr(h.from?.[0]);
  if (!from.domain) flag('high', 'Expéditeur (From) absent ou invalide');
  if (from.domain.includes('xn--')) flag('warn', `Domaine expéditeur en punycode (${from.domain}) : possible homoglyphe`);

  const nameEmail = /[\w.+-]+@[\w-]+(\.[\w-]+)+/.exec(from.name)?.[0]?.toLowerCase();
  if (nameEmail && nameEmail !== from.email) flag('high', `Nom affiché « ${from.name} » masque l'adresse réelle ${from.email}`);

  const rp = addr(h['return-path']?.[0]);
  if (rp.domain && from.domain && base(rp.domain) !== base(from.domain)) flag('warn', `Return-Path (${rp.domain}) ≠ From (${from.domain})`);

  const rt = addr(h['reply-to']?.[0]);
  if (rt.domain && from.domain && base(rt.domain) !== base(from.domain)) flag('warn', `Les réponses partent vers ${rt.email}, pas vers ${from.domain}`);

  // ponytail: regex over HTML, not a DOM parser — good enough for <a href>, misses links built by CSS/JS tricks.
  for (const p of out.parts.filter(p => p.html)) {
    for (const [, href, inner] of p.text.matchAll(/<a\b[^>]*?href\s*=\s*["']?([^"'\s>]+)[^>]*>([\s\S]*?)<\/a>/gi)) {
      let url;
      try { url = new URL(href.replace(/&amp;/g, '&')); } catch { continue; }
      if (!/^https?:$/.test(url.protocol)) continue;
      const host = url.hostname;
      if (IP_HOST.test(host)) flag('high', `Lien vers une adresse IP : ${host}`);
      if (host.includes('xn--')) flag('warn', `Lien vers un domaine punycode : ${host}`);
      const shown = DOMAIN_IN_TEXT.exec(inner.replace(/<[^>]+>/g, ' '))?.[1];
      if (shown && base(shown) !== base(host)) flag('high', `Lien trompeur : affiche « ${shown} » mais mène à ${host}`);
    }
  }

  for (const name of out.attachments) {
    if (DANGEROUS_EXT.test(name)) flag('high', `Pièce jointe à risque : ${name}`);
  }

  const score = findings.reduce((s, f) => s + ({ high: 3, warn: 1 }[f.level] || 0), 0);
  const verdict = score >= 3 ? 'danger' : score >= 1 ? 'suspect' : 'ok';
  return { verdict, score, findings, from: from.email, subject: decodeWords(h.subject?.[0] || '') };
}
