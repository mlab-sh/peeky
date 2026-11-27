# Peeky – Is this email safe?

Browser extension (Chrome + Firefox, Manifest V3). When you open an email in Gmail, Peeky reads its raw source with your own session, analyzes it **locally**, and shows a plain-language verdict right above the message. No server, no account, nothing sent anywhere.

## What it checks
- Sender identity (SPF / DKIM / DMARC from the receiving server)
- Display name hiding a different address, look-alike (punycode) domains
- Replies or bounces going to another domain than the sender
- Links whose text shows one site but lead to another, links to bare IP addresses
- Risky attachments (`.exe`, `.js`, `.html`, `.iso`, `.docm`…)

## Supported
- Mailboxes: Gmail. Other webmails: drop a `.eml` file on the Peeky page (click the toolbar icon).
- Languages: English, Français, Español, Deutsch, Italiano, Português (Brasil), Nederlands, Polski, 日本語, 简体中文. Chosen in the setup screen shown at install (also under the extension's Options).

## Load it
- **Chrome**: `chrome://extensions` → Developer mode → Load unpacked → `extension/`
- **Firefox** (≥ 121): `about:debugging#/runtime/this-firefox` → Load Temporary Add-on → `extension/manifest.json`

## Layout
- `extension/eml.js`: parser + checks (pure, returns codes)
- `extension/i18n.js`: chosen language, settings, code → text
- `extension/gmail.js`: Gmail content script; `report.js`: the verdict card
- `extension/setup.*`: install / options screen; `analyze.*`: drop-a-file page
- `extension/_locales/*`: translations; `brand/`: logo

## Tests
```
npm test
```

## License
Mozilla Public License 2.0, see [LICENSE](LICENSE).
