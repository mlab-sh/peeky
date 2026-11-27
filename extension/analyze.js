import { analyze } from './eml.js';

const out = document.getElementById('out');
const drop = document.getElementById('drop');
const LABEL = { danger: 'Dangereux', suspect: 'Suspect', ok: 'Aucun signal évident' };

const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text, className: cls || '' });

// Email content is untrusted: only ever written through textContent.
async function run(file) {
  if (!file) return;
  const r = analyze(await file.text());
  const ul = el('ul');
  for (const f of r.findings) ul.append(el('li', f.msg, f.level));
  out.replaceChildren(
    el('div', `${LABEL[r.verdict]} (score ${r.score})`, `verdict ${r.verdict}`),
    el('p', `De : ${r.from}  —  Objet : ${r.subject}`),
    ul,
  );
}

document.getElementById('file').addEventListener('change', e => run(e.target.files[0]));
document.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
document.addEventListener('dragleave', () => drop.classList.remove('over'));
document.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); run(e.dataTransfer.files[0]); });
