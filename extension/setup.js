import { LANGS, getSettings, loadT } from './i18n.js';

const STEPS = ['setup_lang', 'setup_prefs', 'setup_done']; // heading of each step
const settings = await getSettings();
// First run = wizard. Afterwards (toolbar menu, Options) the same page opens as a flat settings view.
const { setupDone } = await chrome.storage.sync.get({ setupDone: false });
let step = 1;
if (setupDone) document.body.classList.add('settings');

async function render() {
  const t = await loadT(settings.lang);
  const html = document.documentElement;
  html.lang = settings.lang.replace('_', '-');
  html.dataset.theme = settings.theme;
  for (const n of document.querySelectorAll('[data-t]')) n.textContent = t(n.dataset.t);
  document.getElementById('stepLabel').textContent = t('step', [step, STEPS.length]);
  document.getElementById('heading').textContent = t(setupDone ? 'menu_settings' : STEPS[step - 1]);
  for (const s of document.querySelectorAll('[data-step]')) s.hidden = +s.dataset.step !== step;
  document.querySelectorAll('#steps li').forEach((li, i) => {
    // On the last step everything is done, including "Ready".
    li.className = i + 1 < step || step === STEPS.length ? 'done' : i + 1 === step ? 'current' : '';
    if (i + 1 === step) li.setAttribute('aria-current', 'step'); else li.removeAttribute('aria-current');
  });
  for (const b of document.querySelectorAll('[data-lang]')) b.setAttribute('aria-pressed', b.dataset.lang === settings.lang);
  for (const b of document.querySelectorAll('[data-theme-choice]')) b.setAttribute('aria-pressed', b.dataset.themeChoice === settings.theme);
  document.getElementById('back').style.visibility = step === 1 ? 'hidden' : '';
  document.getElementById('next').hidden = step === STEPS.length;
}

const save = patch => { Object.assign(settings, patch); return chrome.storage.sync.set(patch); };

// Language first, each shown in its own name so anyone can find theirs.
const langs = document.getElementById('langs');
for (const [code, name] of Object.entries(LANGS)) {
  const b = Object.assign(document.createElement('button'), { textContent: name, lang: code.replace('_', '-'), className: 'choice' });
  b.dataset.lang = code;
  b.addEventListener('click', async () => { await save({ lang: code }); render(); });
  langs.append(b);
}

for (const b of document.querySelectorAll('[data-theme-choice]')) {
  b.addEventListener('click', async () => { await save({ theme: b.dataset.themeChoice }); render(); });
}

for (const key of ['showSafe', 'expert']) {
  const box = document.getElementById(key);
  box.checked = settings[key];
  box.addEventListener('change', () => save({ [key]: box.checked }));
}

document.getElementById('next').addEventListener('click', async () => {
  if (step === 1) await save({ lang: settings.lang }); // keep the detected language if the user didn't click one
  step++;
  if (step === STEPS.length) await chrome.storage.sync.set({ setupDone: true });
  render();
});
document.getElementById('back').addEventListener('click', () => { step--; render(); });
// window.close() is refused for tabs the user didn't open by script; removing our own tab always works.
document.getElementById('close').addEventListener('click', async () => chrome.tabs.remove((await chrome.tabs.getCurrent()).id));

render();
