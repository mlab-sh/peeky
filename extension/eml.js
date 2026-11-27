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

// self: the mailbox owner's address, if known. Lets us recognize the user's own sent mail.
export function analyze(raw, { self = '' } = {}) {
  const findings = [];
  const seen = new Set();
  // Findings carry a code + args; the UI turns them into plain-language text in the user's language.
  const flag = (level, code, ...args) => {
    const key = code + args.join('|');
    if (!seen.has(key)) { seen.add(key); findings.push({ level, code, args }); }
  };

  const h = parseHeaders(split(raw).head);
  const out = { parts: [], attachments: [] };
  walk(raw, out);

  const from = addr(h.from?.[0]);
  if (!from.domain) flag('high', 'from_missing');
  if (from.domain.includes('xn--')) flag('warn', 'from_lookalike', from.domain);

  // Authentication-Results: the topmost one is added by the receiving server; lower ones can be forged by the sender.
  const authRaw = h['authentication-results']?.[0] || '';
  const auth = authRaw.toLowerCase();
  const res = Object.fromEntries(['spf', 'dkim', 'dmarc'].map(k => [k, new RegExp(`\\b${k}=(\\w+)`).exec(auth)?.[1] || null]));
  // Domains that SPF / DKIM actually vouched for, to check they match the visible sender.
  const dkimDomain = /dkim=pass[^;]*?header\.[id]=@?([\w.-]+)/.exec(auth)?.[1] || null;
  const spfDomain = /spf=pass[^;]*?smtp\.mailfrom=(?:[^@;\s]*@)?([\w.-]+)/.exec(auth)?.[1] || null;
  const aligned = [dkimDomain, spfDomain].some(d => d && from.domain && base(d) === base(from.domain));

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
  if (ownSent) flag('info', 'own_message');
  else if (forwarded && [res.spf, res.dkim, res.dmarc].some(r => r !== 'pass')) {
    flag('ok', 'auth_ok'); flag('info', 'forwarded', forwarder || '?');
  } else {
    for (const k of ['spf', 'dkim', 'dmarc']) if (res[k] && res[k] !== 'pass') flag('high', `${k}_fail`);
    if (!res.spf || !res.dkim) flag('warn', 'auth_unknown');
    else if (!res.dmarc) {
      // No DMARC record: Gmail just omits it. If SPF/DKIM passed for the sender's own domain, identity still holds.
      if (aligned) { flag('ok', 'auth_ok'); flag('info', 'dmarc_missing'); } else flag('warn', 'auth_unknown');
    } else if (res.spf === 'pass' && res.dkim === 'pass' && res.dmarc === 'pass') flag('ok', 'auth_ok');
  }
  // BIMI: the receiver checked the brand's registered logo. Only trusted from the receiver's own header.
  const bimi = /\bbimi=(\w+)/.exec(auth)?.[1] || null;
  if (bimi === 'pass') flag('ok', 'bimi_ok');

  // Delivery route. Received headers are newest first; each server stamps the time after the last ";".
  // The lowest hops can be written by the sender, so contradictions there are themselves a sign of forgery.
  const HOUR = 3600e3;
  const stamp = v => Date.parse(v.replace(/\([^)]*\)/g, ' ').trim());
  const hops = (h.received || []).map(v => ({ raw: v, t: stamp(v.slice(v.lastIndexOf(';') + 1)) }));
  const times = hops.map(x => x.t).filter(t => !Number.isNaN(t));
  if (times.some((t, i) => i > 0 && t - times[i - 1] > HOUR)) flag('warn', 'received_time');
  const transit = times.length > 1 ? (times[0] - times.at(-1)) / HOUR : 0;
  if (transit > 24) flag('info', 'slow_transit', String(Math.round(transit)));
  const originRaw = hops.at(-1)?.raw || '';
  const origin = [/^from\s+(\S+)/i.exec(originRaw)?.[1], /\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]*:[0-9a-f:]+)\]?/i.exec(/\(([^)]*)\)/.exec(originRaw)?.[1] || '')?.[1]]
    .filter(Boolean).join(' ') || null;

  // Date and Message-ID: real mail software always sets both.
  const date = h.date?.[0] || null;
  if (!date) flag('warn', 'date_missing');
  else if (times.length && stamp(date) - times[0] > HOUR / 4) flag('warn', 'date_future');
  const msgId = h['message-id']?.[0] || '';
  const msgIdDomain = /@([\w.-]+)>?\s*$/.exec(msgId)?.[1]?.toLowerCase() || null;
  // Gmail invents a "...@mx.google.com" ID when the sender didn't provide one.
  if (!ownSent && (!msgIdDomain || msgIdDomain.endsWith('mx.google.com'))) flag('warn', 'msgid_missing');

  // Sending software.
  const mailer = (h['x-mailer']?.[0] || h['user-agent']?.[0] || '').slice(0, 80);
  const BULK = /leaf\s*php\s*mailer|atomic\s*mail|sendblaster|mass\s*mail|gammadyne|bulk\s*mail|ultimate\s*mailer|turbo-?mailer|mailking|super\s*mailer/i;
  if (BULK.test(mailer)) flag('warn', 'bulk_tool', mailer);
  else if (/phpmailer/i.test(mailer) || h['x-php-originating-script'] || h['x-php-script']) flag('info', 'web_script');

  const nameEmail = /[\w.+-]+@[\w-]+(\.[\w-]+)+/.exec(from.name)?.[0]?.toLowerCase();
  if (nameEmail && nameEmail !== from.email) flag('high', 'display_spoof', nameEmail, from.email);

  const rp = addr(h['return-path']?.[0]);
  if (rp.domain && from.domain && base(rp.domain) !== base(from.domain)) flag('warn', 'return_path', rp.domain, from.domain);

  const rt = addr(h['reply-to']?.[0]);
  if (rt.domain && from.domain && base(rt.domain) !== base(from.domain)) flag('warn', 'reply_to', rt.email);

  const links = [];
  // ponytail: regex over HTML, not a DOM parser — good enough for <a href>, misses links built by CSS/JS tricks.
  for (const p of out.parts.filter(p => p.html)) {
    for (const [, href, inner] of p.text.matchAll(/<a\b[^>]*?href\s*=\s*["']?([^"'\s>]+)[^>]*>([\s\S]*?)<\/a>/gi)) {
      let url;
      try { url = new URL(href.replace(/&amp;/g, '&')); } catch { continue; }
      if (!/^https?:$/.test(url.protocol)) continue;
      // Google (Docs, Calendar, Groups…) wraps links as google.com/url?q=<real link>: judge the real destination.
      if (/(^|\.)google\.[a-z.]+$/.test(url.hostname) && url.pathname === '/url') {
        try { url = new URL(url.searchParams.get('q') || url.searchParams.get('url')); } catch { /* keep the wrapper */ }
      }
      const host = url.hostname;
      if (IP_HOST.test(host)) flag('high', 'link_ip', host);
      if (host.includes('xn--')) flag('warn', 'link_lookalike', host);
      const shown = DOMAIN_IN_TEXT.exec(inner.replace(/<[^>]+>/g, ' '))?.[1];
      if (shown && base(shown) !== base(host)) flag('high', 'link_mismatch', shown, host);
      if (links.length < 30 && !links.some(l => l.host === host && l.shown === shown)) links.push({ shown: shown || null, host });
    }
  }

  for (const name of out.attachments) {
    if (DANGEROUS_EXT.test(name)) flag('high', 'attachment', name);
  }

  const score = findings.reduce((s, f) => s + ({ high: 3, warn: 1 }[f.level] || 0), 0);
  const verdict = score >= 3 ? 'danger' : score >= 1 ? 'suspect' : 'ok';
  // Raw facts behind the verdict, shown in expert mode.
  const details = {
    authServer: authRaw.split(';')[0].trim() || null, ...res, dkimDomain, spfDomain, arc, forwarder, bimi,
    hops: hops.length, origin, date, messageId: msgId || null, mailer: mailer || null,
    from: from.email || null, returnPath: rp.email || null, replyTo: rt.email || null,
    links, attachments: out.attachments,
  };
  return { verdict, score, findings, details, from: from.email, subject: decodeWords(h.subject?.[0] || '') };
}
