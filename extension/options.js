import { LANGS, getSettings, loadT } from './i18n.js';
import { db } from './db.js';

// Every check Peeky runs, grouped as shown in Settings → Detections. "ok" checks (positive signals) are on/off only.
const GROUPS = {
  grp_identity: ['auth_ok', 'auth_freemail', 'auth_unknown', 'auth_unaligned', 'spf_fail', 'dkim_fail', 'dmarc_fail', 'dmarc_missing', 'forwarded', 'bimi_ok', 'from_missing', 'own_message'],
  grp_headers: ['return_path', 'reply_to', 'received_time', 'slow_transit', 'date_future', 'date_missing', 'msgid_missing', 'bulk_tool', 'web_script'],
  grp_brand: ['brand_spoof', 'freemail_impersonation', 'brand_ok', 'display_spoof', 'sender_lookalike', 'from_lookalike'],
  grp_links: ['link_mismatch', 'link_ip', 'link_script', 'link_userinfo', 'link_brand_path', 'link_brand_lookalike', 'link_lookalike', 'link_shortener', 'link_free_host'],
  grp_attachments: ['attachment', 'attachment_double', 'attachment_rtlo', 'attachment_fake_program', 'attachment_fake_html', 'attachment_fake_archive'],
  grp_content: ['urgency', 'threat', 'credentials', 'recipient_in_subject', 'secrecy', 'payment_change', 'gift_card_scam', 'sextortion', 'crypto_address',
    'commercial', 'spam', 'cold_outreach', 'gmail_spam', 'zero_width', 'zero_width_text', 'hidden_text', 'fake_reply', 'image_only', 'callback_scam', 'custom_keyword'],
  grp_context: ['blocked_sender', 'trusted_sender', 'vip_spoof', 'colleague_spoof', 'first_contact'],
  grp_ai: ['ai_intent'],
};
const POSITIVE = new Set(['auth_ok', 'bimi_ok', 'brand_ok', 'trusted_sender']);
const LIST_FIELDS = { trusted: ['ph_value'], blocked: ['ph_value'], vip: ['ph_name', 'ph_email'], org: ['ph_domain'], keyword: ['ph_keyword'] };

const settings = await getSettings();
let t = await loadT(settings.lang);
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };
const save = patch => { Object.assign(settings, patch); return chrome.storage.sync.set(patch); };
const levels = () => settings.rules.levels ??= {};

// ---- page chrome: navigation, static texts, theme ----
function applyTexts() {
  document.documentElement.lang = settings.lang.replace('_', '-');
  document.documentElement.dataset.theme = settings.theme;
  for (const n of document.querySelectorAll('[data-t]')) n.textContent = t(n.dataset.t);
  $('senderSearch').placeholder = t('senders_search');
}
function go(id) {
  for (const s of document.querySelectorAll('section')) s.classList.toggle('on', s.id === id);
  for (const b of document.querySelectorAll('#nav button')) { if (b.dataset.go === id) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); }
  history.replaceState(null, '', '#' + id);
}
for (const b of document.querySelectorAll('#nav button')) b.addEventListener('click', () => go(b.dataset.go));
addEventListener('hashchange', () => go(location.hash.slice(1) || 'general'));

// ---- General ----
for (const [code, name] of Object.entries(LANGS)) $('lang').append(el('option', { value: code, textContent: name }));
$('lang').value = settings.lang;
$('lang').addEventListener('change', async () => { await save({ lang: $('lang').value }); t = await loadT(settings.lang); renderAll(); });
$('theme').value = settings.theme;
$('theme').addEventListener('change', async () => { await save({ theme: $('theme').value }); applyTexts(); });
for (const key of ['showSafe', 'highlight', 'expert']) {
  $(key).checked = settings[key];
  $(key).addEventListener('change', () => save({ [key]: $(key).checked }));
}

$('linkGuard').value = settings.linkGuard;
$('linkGuard').addEventListener('change', () => save({ linkGuard: $('linkGuard').value }));
$('cacheHours').value = settings.cacheHours;
$('cacheHours').addEventListener('change', () => save({ cacheHours: Math.max(0, Math.min(720, Math.round(+$('cacheHours').value) || 0)) }));
$('clearCache').addEventListener('click', async () => { await db.clearCache(); $('clearCache').textContent = t('cache_cleared'); });

// ---- Detections: a level per check ----
// The check's own message, with its blanks shown as "…", says what it does.
const describe = code => t('f_' + code, ['…', '…']).replace(/@intent_/, '');
function renderChecks() {
  const box = $('checks');
  box.replaceChildren();
  for (const [group, codes] of Object.entries(GROUPS)) {
    box.append(el('h3', { textContent: t(group) }));
    for (const code of codes) {
      const select = el('select', { 'aria-label': describe(code) });
      const opts = POSITIVE.has(code) ? [['', 'lvl_on'], ['off', 'lvl_off']]
        : [['', 'lvl_default'], ['off', 'lvl_off'], ['info', 'lvl_info'], ['warn', 'lvl_warn'], ['high', 'lvl_high']];
      for (const [v, k] of opts) select.append(el('option', { value: v, textContent: t(k) }));
      select.value = levels()[code] ?? '';
      select.addEventListener('change', () => {
        if (select.value) levels()[code] = select.value; else delete levels()[code];
        save({ rules: settings.rules });
      });
      box.append(el('div', { className: 'row' }, el('span', { className: 'desc', textContent: describe(code) }), select));
    }
    if (group === 'grp_content') {
      for (const [key, label, fallback] of [['hiddenTextMin', 'opt_hiddenTextMin', 200], ['imageOnlyMax', 'opt_imageOnlyMax', 30]]) {
        const input = el('input', { type: 'number', min: 0, value: settings.rules[key] ?? fallback });
        input.addEventListener('change', () => { settings.rules[key] = Math.max(0, +input.value || 0); save({ rules: settings.rules }); });
        box.append(el('div', { className: 'row' }, el('span', { className: 'desc', textContent: t(label) }), input));
      }
    }
  }
}

// ---- Lists (local database) ----
async function renderLists() {
  const all = await db.allLists();
  const box = $('listCards');
  box.replaceChildren();
  for (const [list, fields] of Object.entries(LIST_FIELDS)) {
    const inputs = fields.map(f => el('input', { type: f === 'ph_email' ? 'email' : 'text', placeholder: t(f) }));
    const add = el('button', { className: 'small primary', textContent: t('btn_add') });
    const submit = async () => {
      const vals = inputs.map(i => i.value.trim());
      if (vals.some(v => !v)) return inputs[vals.findIndex(v => !v)].focus();
      // vip: label = name, value = address; other lists: one value
      if (list === 'vip') await db.add('vip', vals[1].toLowerCase(), vals[0]);
      else await db.add(list, list === 'keyword' ? vals[0] : vals[0].toLowerCase().replace(/^@/, ''));
      renderLists();
    };
    add.addEventListener('click', submit);
    for (const i of inputs) i.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
    const ul = el('ul', { className: 'items' });
    for (const item of all.filter(l => l.list === list).sort((a, b) => b.added - a.added)) {
      const rm = el('button', { className: 'small', textContent: t('btn_remove') });
      rm.addEventListener('click', async () => { await db.remove(list, item.value); renderLists(); });
      ul.append(el('li', {}, el('span', {}, item.label ? `${item.label} ` : '', item.label ? el('small', { textContent: item.value }) : item.value), rm));
    }
    box.append(el('div', { className: 'card' }, el('h2', { textContent: t('list_' + list) }), el('p', { className: 'hint', textContent: t(`list_${list}_hint`) }),
      el('div', { className: 'add' }, ...inputs, add), ul));
  }
}

// ---- Known senders ----
let senders = [];
async function loadSenders() { senders = (await db.allSenders()).sort((a, b) => b.last - a.last); renderSenders(); }
function renderSenders() {
  const q = $('senderSearch').value.trim().toLowerCase();
  const shown = senders.filter(s => !q || s.email.includes(q) || (s.name || '').toLowerCase().includes(q)).slice(0, 300);
  $('senderCount').textContent = t('senders_count', [senders.length]);
  $('senderEmpty').hidden = senders.length > 0;
  $('senderRows').replaceChildren(...shown.map(s => {
    const act = (key, fn) => { const b = el('button', { className: 'small', textContent: t(key) }); b.addEventListener('click', fn); return b; };
    return el('tr', {},
      el('td', {}, s.name ? `${s.name} ` : '', el('small', { className: 'hint', textContent: s.email })),
      el('td', { textContent: new Date(s.first).toLocaleDateString(settings.lang.replace('_', '-')) }),
      el('td', { textContent: s.count }),
      el('td', { className: 'actions' },
        act('btn_trust', async () => { await db.add('trusted', s.email); renderLists(); }), ' ',
        act('btn_block', async () => { await db.add('blocked', s.email); renderLists(); }), ' ',
        act('btn_forget', async () => { await db.deleteSender(s.email); loadSenders(); })));
  }));
}
$('senderSearch').addEventListener('input', renderSenders);
$('clearSenders').addEventListener('click', async () => { if (confirm(t('confirm_clear'))) { await db.clearSenders(); loadSenders(); } });

// ---- Local AI ----
$('aiOn').checked = settings.ai;
$('aiOn').addEventListener('change', () => save({ ai: $('aiOn').checked }));
async function renderAi() {
  const state = typeof LanguageModel === 'undefined' ? 'unavailable' : await LanguageModel.availability().catch(() => 'unavailable');
  $('aiStatus').textContent = t('ai_status_' + (state === 'downloading' ? 'downloading' : state), ['0']);
  $('aiDownload').hidden = state !== 'downloadable';
}
// Downloading the model needs a click (user gesture), so it happens here, never during an analysis.
$('aiDownload').addEventListener('click', async () => {
  $('aiDownload').hidden = true;
  try {
    const s = await LanguageModel.create({ monitor: m => m.addEventListener('downloadprogress', e => {
      $('aiStatus').textContent = t('ai_status_downloading', [Math.round(e.loaded * 100)]);
    }) });
    s.destroy();
  } catch (e) { console.warn(e); }
  renderAi();
});

// ---- Backup ----
$('export').addEventListener('click', async () => {
  const data = { peeky: 1, settings: await chrome.storage.sync.get(null), lists: await db.allLists(), senders: await db.allSenders() };
  const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 1)], { type: 'application/json' })),
    download: `peeky-backup-${new Date().toISOString().slice(0, 10)}.json` });
  a.click();
  URL.revokeObjectURL(a.href);
});
$('importBtn').addEventListener('click', () => $('importFile').click());
$('importFile').addEventListener('change', async () => {
  try {
    const data = JSON.parse(await $('importFile').files[0].text());
    if (data.peeky !== 1) throw new Error('not a backup');
    await chrome.storage.sync.clear();
    await chrome.storage.sync.set(data.settings || {});
    await db.replaceAll(data);
    $('backupStatus').textContent = t('import_done');
    setTimeout(() => location.reload(), 800);
  } catch { $('backupStatus').textContent = t('import_error'); }
});
$('reset').addEventListener('click', async () => {
  if (!confirm(t('confirm_reset'))) return;
  await chrome.storage.sync.clear();
  await db.replaceAll({});
  location.reload();
});

function renderAll() { applyTexts(); renderChecks(); renderLists(); renderSenders(); renderAi(); }
navigator.storage?.persist?.(); // ask the browser never to evict the local database
renderAll();
loadSenders();
go(location.hash.slice(1) || 'general');
