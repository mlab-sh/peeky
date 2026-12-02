// Gmail: for each opened message, fetch its raw source with the user's own session,
// have the background analyze it, and show the report card above the message.

const BASE = location.pathname.match(/^\/mail\/u\/\d+\//)?.[0] || '/mail/u/0/';
// Firefox content scripts must use content.fetch to send the page's cookies.
const pageFetch = typeof content !== 'undefined' && content.fetch ? content.fetch.bind(content) : fetch;
const done = new WeakSet();
let ik;

// ponytail: Gmail's account key "ik" read from its inline GLOBALS array — breaks if Google changes the layout; requests are tried without it too.
function findIk() {
  if (ik !== undefined) return ik;
  for (const s of document.scripts) {
    const m = /GLOBALS=\[(?:[^,\]]*,){9}"([0-9a-f]{6,16})"/.exec(s.textContent);
    if (m) return (ik = m[1]);
  }
  return (ik = '');
}

// The signed-in address: Gmail puts it in the tab title ("Inbox - me@gmail.com - Gmail") and the account button.
const EMAIL = /[\w.+-]+@[\w-]+(\.[\w-]+)+/;
const accountEmail = () => EMAIL.exec(document.title)?.[0] || EMAIL.exec(document.querySelector('a[aria-label*="@"]')?.getAttribute('aria-label') || '')?.[0] || '';

const looksRaw = text => /^[\w-]+:/m.test(text.slice(0, 2000)) && !/^\s*<(!doctype|html)/i.test(text);

async function fetchRaw(permmsgid) {
  const q = p => BASE + '?' + new URLSearchParams({ ...(findIk() && { ik }), permmsgid, ...p });
  // 1) "Download message": raw .eml bytes.
  let res = await pageFetch(q({ view: 'att', attid: '0', disp: 'comp', safe: '1', zw: '' }), { credentials: 'include' });
  let text = res.ok ? await res.text() : '';
  if (looksRaw(text)) return text;
  // 2) "Show original": HTML page with the source in <pre id="raw_message_text">. DOMParser never runs its scripts.
  res = await pageFetch(q({ view: 'om' }), { credentials: 'include' });
  text = res.ok ? await res.text() : '';
  const pre = new DOMParser().parseFromString(text, 'text/html').querySelector('#raw_message_text');
  if (pre && looksRaw(pre.textContent)) return pre.textContent;
  throw new Error(`Peeky: raw source unavailable (HTTP ${res.status})`);
}

async function check(msgEl) {
  done.add(msgEl);
  const id = msgEl.getAttribute('data-message-id').replace(/^#/, '');
  // Gmail's own verdict: the conversation is open from the Spam folder (#spam/…, the same in every language).
  const spam = location.hash.startsWith('#spam');
  const key = id + (spam ? ':spam' : ''); // marked "not spam" later: analyzed again, not served the spam verdict
  // Already analyzed recently: show the verdict at once, no download, no new analysis.
  const cached = await chrome.runtime.sendMessage({ cached: key });
  if (cached) { guard(msgEl, cached); highlight(msgEl, cached); if (!cached.hidden) msgEl.before(peekyReport(cached)); return; }
  const loader = peekyReport(await chrome.runtime.sendMessage({ checking: true }));
  // Inside the message Gmail lays children out side by side; as a sibling the card spans the full width above it.
  msgEl.before(loader);
  let raw = null;
  try { raw = await fetchRaw(id); } catch (e) { console.warn(e); }
  const view = await chrome.runtime.sendMessage({ raw, self: accountEmail(), spam, record: true, cacheKey: key });
  guard(msgEl, view);
  highlight(msgEl, view);
  if (!view || view.hidden) loader.remove(); else loader.replaceWith(peekyReport(view));
}

// ---- Highlighting inside the email ----
// The body (.a3s) only exists once a message is expanded: collapsed ones in a thread wait for the next DOM change.
const toHighlight = new Map(); // message element → view
function highlight(msgEl, view) {
  if (!view?.highlight || !(view.flagged?.length || view.marks?.length)) return;
  const body = msgEl.querySelector('.a3s');
  if (!body) { toHighlight.set(msgEl, view); return; }
  toHighlight.delete(msgEl);
  peekyHighlight(body, view, a => {
    const href = a.getAttribute('href');
    return view.flagged.find(r => sameHref(href, r.href) || destHost(href) === r.host);
  });
}

// ---- Warning page on risky links ----
// Even when the card is hidden (safe-looking email, "show card on safe emails" off) its risky links stay guarded.
const guarded = new WeakMap(); // message element → view with its risky links
const guard = (msgEl, view) => { if (view?.risky?.length) guarded.set(msgEl, view); };
// Same link as in the email, or same real destination (Gmail may wrap links in google.com/url?q=…). Never the
// wrapper's own host: Safe Links rewrites every link to the same host, one bad link must not block the others.
const destHost = href => {
  try {
    let u = new URL(href, location.href);
    if (/(^|\.)google\.[a-z.]+$/.test(u.hostname) && u.pathname === '/url') u = new URL(u.searchParams.get('q') || u.searchParams.get('url'));
    return u.hostname.toLowerCase();
  } catch { return ''; }
};
const sameHref = (a, b) => { try { return new URL(a, location.href).href === new URL(b.replace(/&amp;/g, '&')).href; } catch { return false; } };
function onLinkClick(e) {
  const a = e.target.closest?.('a[href]');
  const view = a && guarded.get(a.closest('[data-message-id]'));
  if (!view) return;
  const href = a.getAttribute('href');
  const risk = view.risky.find(r => sameHref(href, r.href) || destHost(href) === r.host);
  if (!risk) return;
  e.preventDefault();
  e.stopImmediatePropagation();
  peekyGuard(view, risk, new URL(href, location.href).href);
}
// capture phase: before Gmail's own handlers open the link; auxclick = middle click (new tab)
document.addEventListener('click', onLinkClick, true);
document.addEventListener('auxclick', onLinkClick, true);

// ponytail: one fetch per message, no concurrency cap — fine for normal threads, add a queue if 100-message threads hurt.
let scheduled = false;
new MutationObserver(() => {
  if (scheduled) return;
  scheduled = true;
  setTimeout(() => {
    scheduled = false;
    for (const m of document.querySelectorAll('[data-message-id^="#msg-"]')) if (!done.has(m)) check(m);
    for (const [m, view] of toHighlight) if (m.isConnected) highlight(m, view); else toHighlight.delete(m);
  }, 300);
}).observe(document.body, { childList: true, subtree: true });
