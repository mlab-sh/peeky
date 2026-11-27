import { getSettings, loadT } from './i18n.js';

const out = document.getElementById('out');
const drop = document.getElementById('drop');
const settings = await getSettings();
const t = await loadT(settings.lang);
document.getElementById('hint').textContent = t('dropHint');
for (const n of document.querySelectorAll('[data-t]')) n.textContent = t(n.dataset.t);
document.documentElement.lang = settings.lang.replace('_', '-');
document.documentElement.dataset.theme = settings.theme;

async function run(file) {
  if (!file) return;
  // Same path as Gmail (lists, settings, local AI), but the sender isn't added to the "already seen" history.
  const view = await chrome.runtime.sendMessage({ raw: await file.text(), record: false });
  // Always show the card here, even for safe emails: the user asked for a verdict.
  if (view) out.replaceChildren(peekyReport({ ...view, hidden: false }));
}

document.getElementById('file').addEventListener('change', e => run(e.target.files[0]));
document.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
document.addEventListener('dragleave', () => drop.classList.remove('over'));
document.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); run(e.dataTransfer.files[0]); });
