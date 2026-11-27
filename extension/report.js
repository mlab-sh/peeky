// Builds the verdict card from localize()/checkingView() output. Shared by the Gmail content script and the drop page (classic script, sets a global).
// Shadow DOM keeps Gmail's CSS out; email-derived text only ever goes through textContent.
globalThis.peekyReport = function (view) {
  const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text ?? '', className: cls || '' });

  const host = document.createElement('div');
  const root = host.attachShadow({ mode: 'closed' });
  root.append(Object.assign(document.createElement('style'), { textContent: `
    .card { --bg: #fff; --text: #0F172A; --muted: #64748B; --line: #E2E8F0; --accent: #2563EB;
            --safe: #16A34A; --safe-bg: #F0FDF4; --safe-line: #86EFAC;
            --caution: #D97706; --caution-bg: #FFFBEB; --caution-line: #FCD34D;
            --danger: #DC2626; --danger-bg: #FEF2F2; --danger-line: #FCA5A5; --blue-bg: #EFF6FF; --blue-line: #BFDBFE;
            font: 14px/1.5 Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: var(--text);
            background: var(--tint, var(--bg)); border: 1px solid var(--edge, var(--line)); border-radius: 12px;
            padding: 14px 18px; margin: 12px 16px 16px; box-shadow: 0 1px 3px rgb(15 23 42 / .06); }
    .card.dark { --bg: #18181B; --text: #FAFAFA; --muted: #A1A1AA; --line: #27272A; --accent: #60A5FA;
            --safe: #4ADE80; --safe-bg: #052E16; --safe-line: #14532D; --caution: #FBBF24; --caution-bg: #2B1D05; --caution-line: #713F12;
            --danger: #F87171; --danger-bg: #2A0B0B; --danger-line: #7F1D1D; --blue-bg: #0B1630; --blue-line: #1E3A8A; }
    .card.danger { --c: var(--danger); --tint: var(--danger-bg); --edge: var(--danger-line); }
    .card.suspect { --c: var(--caution); --tint: var(--caution-bg); --edge: var(--caution-line); }
    .card.ok { --c: var(--safe); --tint: var(--safe-bg); --edge: var(--safe-line); }
    .card.checking { --c: var(--accent); --tint: var(--blue-bg); --edge: var(--blue-line); }
    .card.error { --c: var(--muted); }
    .top { display: flex; align-items: center; gap: 10px; }
    .brand { font-weight: 600; color: var(--c); }
    .sep { width: 1px; height: 14px; background: var(--edge, var(--line)); }
    .title { font-weight: 500; }
    .led { width: 8px; height: 8px; border-radius: 50%; background: var(--c); box-shadow: 0 0 0 3px color-mix(in srgb, var(--c) 18%, transparent); flex: none; }
    /* "Checking…" state: a small LED dot matrix breathing in waves. */
    .matrix { display: grid; grid-template-columns: repeat(3, 4px); gap: 2px; flex: none; }
    .matrix i { width: 4px; height: 4px; border-radius: 50%; background: var(--accent); animation: breathe 1.2s ease-in-out infinite; }
    @keyframes breathe { 0%, 100% { opacity: .2; } 50% { opacity: 1; } }
    @media (prefers-reduced-motion: reduce) { .matrix i { animation: none; opacity: .7; } }
    summary { cursor: pointer; color: var(--muted); font-size: 13px; margin-top: 6px; list-style: none; width: fit-content; }
    summary::-webkit-details-marker { display: none; }
    summary::before { content: "▸ "; } details[open] summary::before { content: "▾ "; }
    ul { list-style: none; margin: 8px 0 2px; padding: 0; display: grid; gap: 6px; }
    li { display: flex; gap: 10px; align-items: baseline; }
    li .led { width: 6px; height: 6px; transform: translateY(-2px); box-shadow: none; }
    li.high { --c: var(--danger); } li.warn { --c: var(--caution); } li.ok { --c: var(--safe); } li.info { --c: var(--muted); }
    .ul-sep { border-top: 1px solid var(--edge, var(--line)); margin: 10px 0 0; padding-top: 8px; }
    dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 8px 0 2px; font: 12px/1.5 ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
    dt { color: var(--muted); } dd { margin: 0; word-break: break-all; }
  ` }));

  const card = el('div', '', `card ${view.verdict} ${view.theme === 'dark' ? 'dark' : ''}`);
  card.setAttribute('role', 'status');
  const top = el('div', '', 'top');
  if (view.verdict === 'checking') {
    const m = el('span', '', 'matrix');
    for (let i = 0; i < 9; i++) m.append(Object.assign(el('i'), { style: `animation-delay:${((i % 3) + Math.floor(i / 3)) * 0.15}s` }));
    top.append(m);
  } else {
    top.append(el('span', '', 'led'));
  }
  top.append(el('span', 'Peeky', 'brand'), el('span', '', 'sep'), el('span', view.title, 'title'));
  card.append(top);
  if (view.findings.length) {
    const details = el('details');
    details.open = view.verdict !== 'ok';
    const ul = el('ul');
    for (const f of view.findings) {
      const li = el('li', '', f.level);
      li.append(el('span', '', 'led'), el('span', f.text));
      ul.append(li);
    }
    details.append(el('summary', view.seeWhy), ul);
    card.append(details);
  }
  if (view.details) {
    const tech = el('details', '', 'ul-sep');
    const dl = el('dl');
    for (const [k, v] of view.details) dl.append(el('dt', k), el('dd', v));
    tech.append(el('summary', view.detailsTitle), dl);
    card.append(tech);
  }
  root.append(card);
  return host;
};

// Warning page shown over the mailbox when a risky link is clicked. "Go back" is focused (Enter / Escape = safe);
// opening anyway is a deliberate second choice.
globalThis.peekyGuard = function (view, risk, href) {
  const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text ?? '', className: cls || '' });
  const host = document.createElement('div');
  const root = host.attachShadow({ mode: 'closed' });
  root.append(Object.assign(document.createElement('style'), { textContent: `
    .backdrop { position: fixed; inset: 0; z-index: 2147483647; display: grid; place-items: center; padding: 24px;
      background: rgb(15 23 42 / .45); font: 14px/1.5 Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .box { --bg: #fff; --text: #0F172A; --muted: #64748B; --line: #E2E8F0; --accent: #2563EB; --c: #DC2626; --tint: #FEF2F2;
      width: min(520px, 100%); background: var(--bg); color: var(--text); border: 1px solid var(--line); border-radius: 14px;
      box-shadow: 0 20px 50px rgb(15 23 42 / .25); padding: 22px 24px; }
    .box.dark { --bg: #18181B; --text: #FAFAFA; --muted: #A1A1AA; --line: #27272A; --accent: #60A5FA; --c: #F87171; --tint: #2A0B0B; }
    .box.warn { --c: #D97706; --tint: #FFFBEB; } .box.dark.warn { --c: #FBBF24; --tint: #2B1D05; }
    .top { display: flex; gap: 10px; align-items: center; }
    .led { width: 10px; height: 10px; border-radius: 50%; background: var(--c); box-shadow: 0 0 0 4px color-mix(in srgb, var(--c) 20%, transparent); flex: none; }
    .brand { font-weight: 600; color: var(--c); }
    h2 { font-size: 17px; margin: 14px 0 8px; letter-spacing: -.01em; }
    ul { margin: 0 0 14px; padding-left: 18px; } li { margin: 4px 0; }
    .dest { background: var(--tint); border: 1px solid color-mix(in srgb, var(--c) 35%, transparent); border-radius: 10px; padding: 10px 12px; margin-bottom: 18px; }
    .dest small { display: block; color: var(--muted); font-size: 12px; }
    .dest code { font: 13px ui-monospace, "SF Mono", Menlo, Consolas, monospace; word-break: break-all; }
    .actions { display: flex; gap: 10px; justify-content: flex-end; flex-wrap: wrap; }
    button { font: 500 14px inherit; font-family: inherit; height: 38px; padding: 0 16px; border-radius: 8px; cursor: pointer; border: 1px solid var(--line); background: var(--bg); color: var(--text); }
    button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    button.link { border: 0; background: none; color: var(--muted); text-decoration: underline; }
    button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  ` }));
  const box = el('div', '', `box ${risk.level === 'high' ? '' : 'warn'} ${view.theme === 'dark' ? 'dark' : ''}`);
  box.setAttribute('role', 'alertdialog');
  box.setAttribute('aria-modal', 'true');
  const title = el('h2', view.guard.title);
  title.id = 'peeky-guard-title';
  box.setAttribute('aria-labelledby', title.id);
  const top = el('div', '', 'top');
  top.append(el('span', '', 'led'), el('span', 'Peeky', 'brand'));
  const ul = el('ul');
  for (const r of risk.reasons) ul.append(el('li', r));
  const dest = el('div', '', 'dest');
  dest.append(el('small', view.guard.dest), el('code', risk.host));
  const back = el('button', view.guard.back, 'primary');
  const open = el('button', view.guard.open, 'link');
  const actions = el('div', '', 'actions');
  actions.append(open, back);
  box.append(top, title, ul, dest, actions);
  const backdrop = el('div', '', 'backdrop');
  backdrop.append(box);
  root.append(backdrop);

  const previous = document.activeElement;
  const close = () => { host.remove(); previous?.focus?.(); };
  back.addEventListener('click', close);
  open.addEventListener('click', () => { close(); window.open(href, '_blank', 'noopener,noreferrer'); });
  backdrop.addEventListener('click', e => { if (e.target === backdrop) close(); });
  box.addEventListener('keydown', e => {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    if (e.key === 'Tab') { e.preventDefault(); (root.activeElement === back ? open : back).focus(); } // keep focus in the dialog
    e.stopPropagation(); // don't let Gmail's keyboard shortcuts react
  });
  document.body.append(host);
  back.focus();
};
