import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze } from './extension/eml.js';

const r = analyze(readFileSync('samples/phish.eml', 'utf8'));
const has = s => assert.ok(r.findings.some(f => f.msg.includes(s)), `missing finding: ${s}\n${JSON.stringify(r.findings, null, 2)}`);
assert.equal(r.verdict, 'danger');
assert.equal(r.subject, 'Compte suspendu');
['SPF = fail', 'DKIM = none', 'DMARC = fail', 'masque', 'Return-Path', 'support@collect-data.xyz',
 'affiche « www.paypal.com »', 'adresse IP', 'facture.pdf.exe'].forEach(has);

const clean = analyze([
  'Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass',
  'From: Alice <alice@example.com>', 'Return-Path: <bounce@mail.example.com>', 'Subject: Salut',
  'Content-Type: text/html', '', '<a href="https://www.example.com/a">example.com</a>',
].join('\r\n'));
assert.equal(clean.verdict, 'ok', JSON.stringify(clean.findings));
console.log('ok');
