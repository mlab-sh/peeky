# peeky

Extension navigateur (Chrome + Firefox, Manifest V3) qui analyse un fichier `.eml` et signale les indices de phishing. Tout est fait en local, rien n'est envoyé.

## Ce qui est vérifié
- SPF / DKIM / DMARC (premier en-tête `Authentication-Results`)
- Nom affiché qui contient une autre adresse que la vraie
- `Return-Path` et `Reply-To` sur un autre domaine que `From`
- Domaines en punycode (homoglyphes)
- Liens dont le texte affiche un domaine et mènent vers un autre, liens vers des adresses IP
- Pièces jointes à risque (`.exe`, `.js`, `.html`, `.iso`, `.docm`…)

## Charger l'extension
- **Chrome** : `chrome://extensions` → Mode développeur → « Charger l'extension non empaquetée » → dossier `extension/`
- **Firefox** (≥ 121) : `about:debugging#/runtime/this-firefox` → « Charger un module temporaire » → `extension/manifest.json`

Cliquez sur l'icône, puis déposez un `.eml` (par exemple `samples/phish.eml`).

## Tests
```
npm test
```
