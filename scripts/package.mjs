// Builds one store package per browser from extension/: dist/peeky-chrome-<v>.zip and dist/peeky-firefox-<v>.zip.
// The shared manifest carries both browsers' keys; each package gets only its own, so neither store warns.
// Usage: node scripts/package.mjs
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const root = new URL('..', import.meta.url).pathname;
const manifest = JSON.parse(readFileSync(`${root}extension/manifest.json`, 'utf8'));
const { version } = manifest;

const targets = {
  // Chrome: service worker background, no Firefox-only keys.
  chrome: m => {
    m.background = { service_worker: m.background.service_worker, type: 'module' };
    delete m.browser_specific_settings;
  },
  // Firefox: event page background scripts (no service_worker key).
  firefox: m => {
    m.background = { scripts: m.background.scripts, type: 'module' };
  },
};

rmSync(`${root}dist`, { recursive: true, force: true });
for (const [name, adapt] of Object.entries(targets)) {
  const dir = `${root}dist/${name}`;
  mkdirSync(dir, { recursive: true });
  cpSync(`${root}extension`, dir, { recursive: true, filter: src => !/\/\.DS_Store$/.test(src) });
  const m = structuredClone(manifest);
  adapt(m);
  writeFileSync(`${dir}/manifest.json`, JSON.stringify(m, null, 2) + '\n');
  const zip = `${root}dist/peeky-${name}-${version}.zip`;
  execFileSync('zip', ['-r', '-X', '-q', zip, '.'], { cwd: dir }); // -X: no macOS extra attributes
  console.log(zip);
}
