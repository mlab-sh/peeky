// Builds the verdict card from localize()/checkingView() output. Shared by the Gmail content script and the drop page (classic script, sets a global).
// Shadow DOM keeps Gmail's CSS out; email-derived text only ever goes through textContent.
globalThis.peekyReport = function (view) {
  const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text ?? '', className: cls || '' });

  const host = document.createElement('div');
  const root = host.attachShadow({ mode: 'closed' });
  root.append(Object.assign(document.createElement('style'), { textContent: `
    /* Same design language as peekymail.com (notion.com in spirit): ink text, warm grays, tinted verdict, no shadow. */
    .card { --bg: #fff; --text: #191918; --body: #37352F; --muted: #6F6E69; --line: rgb(0 0 0 / .09); --accent: #2563EB;
            --safe: #16A34A; --safe-bg: #F0FDF4; --safe-line: #86EFAC;
            --caution: #D97706; --caution-bg: #FFFBEB; --caution-line: #FCD34D;
            --danger: #DC2626; --danger-bg: #FEF2F2; --danger-line: #FCA5A5; --blue-bg: #E7F0FD; --blue-line: rgb(37 99 235 / .25);
            font: 14px/1.5 Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Noto Sans", sans-serif; color: var(--text);
            -webkit-font-smoothing: antialiased; background: var(--tint, var(--bg)); border: 1px solid var(--edge, var(--line));
            border-radius: 12px; padding: 14px 18px; margin: 12px 16px 16px; }
    .card.dark { --bg: #252525; --text: #F1F1EF; --body: #D3D3D1; --muted: #9B9B98; --line: rgb(255 255 255 / .09); --accent: #4C8DF6;
            --safe: #4ADE80; --safe-bg: #1F3326; --safe-line: #2F5D3D; --caution: #FBBF24; --caution-bg: #372E1A; --caution-line: #6B5420;
            --danger: #F87171; --danger-bg: #3B2222; --danger-line: #6E3535; --blue-bg: #1F2B3D; --blue-line: #2E4A75; }
    .card.danger { --c: var(--danger); --tint: var(--danger-bg); --edge: var(--danger-line); }
    .card.suspect { --c: var(--caution); --tint: var(--caution-bg); --edge: var(--caution-line); }
    .card.ok { --c: var(--safe); --tint: var(--safe-bg); --edge: var(--safe-line); }
    .card.checking { --c: var(--accent); --tint: var(--blue-bg); --edge: var(--blue-line); }
    .card.error { --c: var(--muted); }
    .top { display: flex; align-items: center; gap: 10px; }
    .brand { font-weight: 600; color: var(--c); }
    .sep { width: 1px; height: 14px; background: var(--edge, var(--line)); }
    .title { font-weight: 500; }
    /* Category, in line with the mailbox provider's own filing (Spam / Newsletter), whatever the verdict. */
    .tag { font-size: 12px; font-weight: 500; color: var(--muted); border: 1px solid var(--edge, var(--line)); border-radius: 999px; padding: 0 8px; line-height: 20px; }
    .led { width: 8px; height: 8px; border-radius: 50%; background: var(--c); box-shadow: 0 0 0 3px color-mix(in srgb, var(--c) 18%, transparent); flex: none; }
    /* "Checking…" state: a small LED dot matrix breathing in waves. */
    .matrix { display: grid; grid-template-columns: repeat(3, 4px); gap: 2px; flex: none; }
    .matrix i { width: 4px; height: 4px; border-radius: 50%; background: var(--accent); animation: breathe 1.2s ease-in-out infinite; }
    @keyframes breathe { 0%, 100% { opacity: .2; } 50% { opacity: 1; } }
    @media (prefers-reduced-motion: reduce) { .matrix i { animation: none; opacity: .7; } }
    /* Notion-style toggle */
    summary { cursor: pointer; color: var(--muted); font-size: 13px; font-weight: 500; margin-top: 6px; list-style: none; width: fit-content;
      display: flex; align-items: center; gap: 7px; border-radius: 4px; padding: 1px 4px 1px 0; }
    summary:hover { color: var(--text); }
    summary::-webkit-details-marker { display: none; }
    summary::before { content: ""; border-left: 6px solid currentColor; border-top: 4px solid transparent; border-bottom: 4px solid transparent; transition: transform .15s; }
    details[open] > summary::before { transform: rotate(90deg); }
    @media (prefers-reduced-motion: reduce) { summary::before { transition: none; } }
    ul { list-style: none; margin: 8px 0 2px; padding: 0; display: grid; gap: 6px; }
    li { display: flex; gap: 10px; align-items: baseline; color: var(--body); }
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
  if (view.tag) top.append(el('span', view.tag, 'tag'));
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
      background: rgb(25 25 24 / .35); font: 14px/1.55 Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Noto Sans", sans-serif;
      -webkit-font-smoothing: antialiased; }
    .box { --bg: #fff; --text: #191918; --body: #37352F; --muted: #6F6E69; --gray: #F6F5F4; --gray-2: #EFEEEC; --line: rgb(0 0 0 / .09);
      --accent: #2563EB; --accent-2: #1D4ED8; --c: #DC2626; --tint: #FDEBEC;
      width: min(520px, 100%); background: var(--bg); color: var(--body); border-radius: 12px; padding: 24px;
      box-shadow: 0 0 0 1px var(--line), 0 12px 32px -8px rgb(0 0 0 / .18); }
    .box.dark { --bg: #252525; --text: #F1F1EF; --body: #D3D3D1; --muted: #9B9B98; --gray: #2F2F2F; --gray-2: #373737; --line: rgb(255 255 255 / .09);
      --accent: #4C8DF6; --accent-2: #6AA1F8; --c: #F87171; --tint: #3B2222; box-shadow: 0 0 0 1px var(--line), 0 12px 32px -8px rgb(0 0 0 / .6); }
    .box.warn { --c: #D97706; --tint: #FBF3DB; } .box.dark.warn { --c: #FBBF24; --tint: #372E1A; }
    .top { display: flex; gap: 10px; align-items: center; }
    .led { width: 8px; height: 8px; border-radius: 50%; background: var(--c); box-shadow: 0 0 0 3px color-mix(in srgb, var(--c) 18%, transparent); flex: none; }
    .brand { font-weight: 600; color: var(--c); }
    h2 { font-size: 19px; font-weight: 700; letter-spacing: -.02em; line-height: 1.25; color: var(--text); margin: 12px 0 10px; }
    ul { margin: 0 0 16px; padding-left: 18px; } li { margin: 4px 0; }
    .dest { background: var(--tint); border-radius: 8px; padding: 10px 14px; margin-bottom: 20px; }
    .dest small { display: block; color: var(--muted); font-size: 12px; font-weight: 500; }
    .dest code { font: 500 14px ui-monospace, "SF Mono", Menlo, Consolas, monospace; color: var(--c); word-break: break-all; }
    .actions { display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
    button { font: 600 14px/1 inherit; font-family: inherit; height: 36px; padding: 0 14px; border-radius: 8px; border: 0; cursor: pointer;
      display: inline-flex; align-items: center; gap: 8px; background: var(--gray); color: var(--text); transition: background .12s; }
    button:hover { background: var(--gray-2); }
    button.primary { background: var(--accent); color: #fff; } button.primary:hover { background: var(--accent-2); }
    button svg { width: 13px; height: 13px; transition: transform .18s ease; }
    button:hover svg, button:focus-visible svg { transform: translate(2px, -2px); }
    button:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
    @media (prefers-reduced-motion: reduce) { button, button svg { transition: none; } }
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
  const open = el('button', view.guard.open);
  // the site's ↗ arrow, drawn inline (no external file to load inside the mailbox)
  const arrow = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  arrow.setAttribute('viewBox', '0 0 24 24');
  arrow.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  for (const [k, v] of Object.entries({ d: 'M7 17L17 7M8 7h9v9', fill: 'none', stroke: 'currentColor', 'stroke-width': '2.4', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })) path.setAttribute(k, v);
  arrow.append(path);
  open.append(arrow);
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
