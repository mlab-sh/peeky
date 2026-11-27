import { analyze } from './eml.js';
import { checkingView, getSettings, loadT, localize } from './i18n.js';

chrome.runtime.onInstalled.addListener(({ reason }) => {
  if (reason === 'install') chrome.tabs.create({ url: 'setup.html' });
});

// Content scripts can't import modules: they send the raw email (or null if fetching it failed) and get back display-ready text.
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (!msg || !('raw' in msg || msg.checking)) return;
  (async () => {
    const settings = await getSettings();
    if (msg.checking) return reply(checkingView(await loadT(settings.lang), settings));
    const report = typeof msg.raw === 'string' ? analyze(msg.raw, { self: msg.self }) : null;
    reply(localize(report, await loadT(settings.lang), settings));
  })();
  return true; // async reply
});
