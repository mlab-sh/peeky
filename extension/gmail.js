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
  const loader = peekyReport(await chrome.runtime.sendMessage({ checking: true }));
  // Inside the message Gmail lays children out side by side; as a sibling the card spans the full width above it.
  msgEl.before(loader);
  let raw = null;
  try { raw = await fetchRaw(id); } catch (e) { console.warn(e); }
  const view = await chrome.runtime.sendMessage({ raw, self: accountEmail() });
  if (view.hidden) loader.remove(); else loader.replaceWith(peekyReport(view));
}

// ponytail: one fetch per message, no concurrency cap — fine for normal threads, add a queue if 100-message threads hurt.
let scheduled = false;
new MutationObserver(() => {
  if (scheduled) return;
  scheduled = true;
  setTimeout(() => {
    scheduled = false;
    for (const m of document.querySelectorAll('[data-message-id^="#msg-"]')) if (!done.has(m)) check(m);
  }, 300);
}).observe(document.body, { childList: true, subtree: true });
