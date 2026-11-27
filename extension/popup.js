import { getSettings, loadT } from './i18n.js';

const settings = await getSettings();
const t = await loadT(settings.lang);
document.documentElement.lang = settings.lang.replace('_', '-');
document.documentElement.dataset.theme = settings.theme;
for (const n of document.querySelectorAll('[data-t]')) n.textContent = t(n.dataset.t);

for (const b of document.querySelectorAll('[data-open]')) {
  b.addEventListener('click', async () => {
    if (b.dataset.open === 'options') await chrome.runtime.openOptionsPage();
    else await chrome.tabs.create({ url: b.dataset.open });
    window.close();
  });
}

const expert = document.getElementById('expert');
expert.checked = settings.expert;
expert.addEventListener('change', () => chrome.storage.sync.set({ expert: expert.checked }));
