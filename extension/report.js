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
