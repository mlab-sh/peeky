import { analyze } from './eml.js';
import { getSettings, loadT, localize } from './i18n.js';

const out = document.getElementById('out');
const drop = document.getElementById('drop');
const settings = await getSettings();
const t = await loadT(settings.lang);
document.getElementById('hint').textContent = t('dropHint');
document.documentElement.lang = settings.lang.replace('_', '-');
document.documentElement.dataset.theme = settings.theme;

async function run(file) {
  // Always show the card here, even for safe emails: the user asked for a verdict.
  if (file) out.replaceChildren(peekyReport(localize(analyze(await file.text()), t, { ...settings, showSafe: true })));
}

document.getElementById('file').addEventListener('change', e => run(e.target.files[0]));
document.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
document.addEventListener('dragleave', () => drop.classList.remove('over'));
document.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); run(e.dataTransfer.files[0]); });
