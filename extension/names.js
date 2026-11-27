// "Skeleton" of a display name: collapses the disguises scammers use so "PayPaI", "P@yPal", "Рaypal" (Cyrillic Р)
// and "Pay-Pal" all compare equal to "paypal". Applied the same way to brand names at build time and to senders at runtime.

const CONFUSABLE = {
  // Cyrillic and Greek letters that look Latin
  'а': 'a', 'в': 'b', 'е': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x',
  'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ӏ': 'l', 'ɡ': 'g', 'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
  'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
  // digits and symbols used as letters
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '$': 's', '@': 'a', '|': 'l', '!': 'l',
};

export function skeleton(s = '') {
  // Drop every combining mark (accents, Japanese dakuten) rather than leaving gaps inside words.
  s = s.normalize('NFKC').replace(/\+/g, ' plus ').normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
  s = [...s].map(c => CONFUSABLE[c] ?? c).join('');
  s = s.replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  // Shapes that read alike in most fonts: I/l, rn/m, vv/w.
  return s.replace(/i/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');
}

// Words that may surround a brand in a legitimate-looking display name ("PayPal Service Client", "Apple Support").
export const SERVICE_WORDS = new Set([
  'service', 'services', 'client', 'clients', 'clientele', 'customer', 'customers', 'support', 'team', 'equipe', 'security',
  'securite', 'account', 'accounts', 'compte', 'comptes', 'assistance', 'help', 'aide', 'notification', 'notifications',
  'info', 'infos', 'information', 'informations', 'billing', 'facturation', 'alert', 'alerts', 'alerte', 'alertes',
  'noreply', 'no', 'reply', 'ne', 'pas', 'repondre', 'official', 'officiel', 'officielle', 'online', 'en', 'ligne',
  'center', 'centre', 'care', 'the', 'le', 'la', 'les', 'de', 'du', 'des', 'from', 'mail', 'email', 'e', 'mobile', 'app',
  'premium', 'plus', 'france', 'fr', 'us', 'uk', 'kundenservice', 'servicio', 'cliente', 'clientes', 'atendimento',
  'klantenservice', 'obsluga', 'klienta', 'sicherheit', 'seguridad', 'seguranca', 'sicurezza', 'konto', 'cuenta', 'conta',
  'verification', 'verify', 'update', 'mise', 'jour', 'inc', 'sa', 'ltd', 'group', 'groupe', 'id', 'store', 'pay',
].map(skeleton));
