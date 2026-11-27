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
  const s = await chrome.storage.sync.get({ lang: '', showSafe: true, theme: 'light', expert: false });
  return { ...s, lang: LANGS[s.lang] ? s.lang : detectLang() };
}

export async function loadT(lang) {
  const msgs = await (await fetch(chrome.runtime.getURL(`_locales/${lang}/messages.json`))).json();
  return (key, args = []) => (msgs[key]?.message ?? key).replace(/\$(\d)/g, (_, i) => args[i - 1] ?? '');
}

// Turns an analyze() result (or null on failure) into ready-to-display text for report.js.
export function localize(report, t, settings) {
  const verdict = report ? report.verdict : 'error';
  return {
    verdict,
    theme: settings.theme || 'light',
    title: t('verdict_' + verdict),
    seeWhy: t('seeWhy'),
    hidden: verdict === 'ok' && !settings.showSafe,
    findings: (report?.findings || []).map(f => ({ level: f.level, text: t('f_' + f.code, f.args) })),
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
    ['Hops', String(d.hops)], ['Origin', v(d.origin)], ['Date', v(d.date)], ['Message-ID', v(d.messageId)], ['Mailer', v(d.mailer)],
    ['From', v(d.from)], ['Return-Path', v(d.returnPath)], ['Reply-To', v(d.replyTo)],
    ...d.links.map(l => ['Link', l.shown && l.shown !== l.host ? `${l.shown} → ${l.host}` : l.host]),
    ...d.attachments.map(a => ['Attachment', a]),
  ];
}
