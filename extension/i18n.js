// Language picked by the user (chrome.i18n only follows the browser's language, so we load messages ourselves).

export const LANGS = {
  en: 'English', fr: 'Français', es: 'Español', de: 'Deutsch', it: 'Italiano',
  pt_BR: 'Português (Brasil)', nl: 'Nederlands', pl: 'Polski', ja: '日本語', zh_CN: '简体中文',
};

export function detectLang() {
  const ui = chrome.i18n.getUILanguage().replace('-', '_');
  return LANGS[ui] ? ui : Object.keys(LANGS).find(k => k.split('_')[0] === ui.split('_')[0]) || 'en';
}

export async function getSettings() {
  const s = await chrome.storage.sync.get({ lang: '', showSafe: true, highlight: true, theme: 'light', expert: false, ai: false, cacheHours: 24, linkGuard: 'all', rules: { levels: {} } });
  return { ...s, lang: LANGS[s.lang] ? s.lang : detectLang() };
}

export async function loadT(lang) {
  const msgs = await (await fetch(chrome.runtime.getURL(`_locales/${lang}/messages.json`))).json();
  return (key, args = []) => (msgs[key]?.message ?? key).replace(/\$(\d)/g, (_, i) => args[i - 1] ?? '');
}

// Turns an analyze() result (or null on failure) into ready-to-display text for report.js.
export function localize(report, t, settings) {
  const text = f => t('f_' + f.code, f.args.map(a => a.startsWith?.('@') ? t(a.slice(1)) : a));
  const verdict = report ? report.verdict : 'error';
  const riskyLinks = (report?.riskyLinks || [])
    .map(r => ({ href: r.href, host: r.host, level: r.findings.some(f => f.level === 'high') ? 'high' : 'warn', reasons: r.findings.map(text) }));
  const titleKey = report?.kind === 'commercial' && verdict === 'ok' ? 'verdict_commercial'
    : report?.kind === 'spam' && verdict === 'suspect' ? 'verdict_spam' : 'verdict_' + verdict;
  return {
    verdict,
    theme: settings.theme || 'light',
    // Newsletters / ads get their own title when nothing else is wrong, and unverifiable mass mail is called spam.
    title: t(titleKey),
    // Otherwise the category shows as a tag next to the title (a dangerous email Gmail filed in Spam: "dangerous" + "Spam").
    tag: report?.kind && titleKey === 'verdict_' + verdict ? t('tag_' + report.kind) : null,
    seeWhy: t('seeWhy'),
    hidden: verdict === 'ok' && !settings.showSafe,
    // args starting with "@" are message keys (e.g. the AI's intent), translated too.
    findings: (report?.findings || []).map(f => ({ level: f.level, text: text(f) })),
    // Links that get a warning page when clicked (Settings: alerts and strong alerts / strong only / off).
    risky: settings.linkGuard === 'off' ? [] : riskyLinks.filter(r => settings.linkGuard !== 'high' || r.level === 'high'),
    // Links framed in the email: every risky one, whatever the click-warning setting.
    flagged: settings.highlight === false ? [] : riskyLinks,
    // In-email highlighting: risky links (above) and the exact words behind each alert, with the alert's text on hover.
    highlight: settings.highlight !== false,
    marks: settings.highlight === false ? [] : (report?.marks || []).map(m => {
      const f = report.findings.find(x => x.code === m.code && (x.level === 'warn' || x.level === 'high'));
      return f && { text: m.text, loose: !!m.loose, level: f.level, reason: text(f) };
    }).filter(Boolean),
    guard: { title: t('guard_title'), dest: t('guard_dest'), back: t('guard_back'), open: t('guard_open') },
    ...(settings.expert && report && { detailsTitle: t('expert_details'), details: detailRows(report.details) }),
  };
}

// Placeholder card shown while the email is being fetched and analyzed.
export const checkingView = (t, settings) => ({ verdict: 'checking', theme: settings.theme || 'light', title: t('checking'), findings: [] });

// Expert mode: raw facts as [label, value] rows. Labels are the standard technical names, left untranslated on purpose.
function detailRows(d) {
  const v = x => x || '—';
  return [
    ['Auth server', v(d.authServer)], ['SPF', v(d.spf)], ['DKIM', v(d.dkim)], ['DMARC', v(d.dmarc)],
    ['DKIM domain', v(d.dkimDomain)], ['SPF domain', v(d.spfDomain)],
    ['ARC', d.arc ? `${d.arc}${d.forwarder ? ` (${d.forwarder})` : ''}` : '—'], ['BIMI', v(d.bimi)],
    ['Hops', String(d.hops)], ['Origin', v(d.origin)], ['Date', v(d.date)], ['Message-ID', v(d.messageId)], ['Mailer', v(d.mailer)], ['Brand', v(d.brand)],
    ['From', v(d.from)], ['Return-Path', v(d.returnPath)], ['Reply-To', v(d.replyTo)],
    ...d.links.map(l => ['Link', (l.shown && l.shown !== l.host ? `${l.shown} → ${l.host}` : l.host) + (l.via?.length ? ` (via ${l.via.join(', ')})` : '')]),
    ...d.attachments.map(a => ['Attachment', a]),
  ];
}
