// Peeky's local database: IndexedDB in the extension's own storage. Persistent, never synced, never sent anywhere.
//   senders: one row per sender address  { email, domain, name, nameKey, first, last, count, firstMsg }
//   lists:   user-managed entries       { id: "list:value", list, value, label, added }
//            list = trusted | blocked | vip | org | keyword
//            trusted / blocked values are an address (jo@x.com) or a domain (x.com, matches its subdomains);
//            vip: value = the person's real address, label = their name; org: a domain; keyword: a phrase.
//   cache:   analysis results           { key: Gmail message id, report, at }
const NAME = 'peeky', VERSION = 2;
export const LISTS = ['trusted', 'blocked', 'vip', 'org', 'keyword'];

let opening;
function open() {
  return opening ??= new Promise((resolve, reject) => {
    const r = indexedDB.open(NAME, VERSION);
    r.onupgradeneeded = e => {
      const db = r.result;
      if (e.oldVersion < 1) {
        db.createObjectStore('senders', { keyPath: 'email' }).createIndex('nameKey', 'nameKey');
        db.createObjectStore('lists', { keyPath: 'id' }).createIndex('list', 'list');
      }
      if (e.oldVersion < 2) db.createObjectStore('cache', { keyPath: 'key' });
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
const done = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
const store = async (name, mode = 'readonly') => (await open()).transaction(name, mode).objectStore(name);

export const db = {
  getSender: async email => done((await store('senders')).get(email)),
  sendersNamed: async nameKey => nameKey ? done((await store('senders')).index('nameKey').getAll(nameKey)) : [],
  allSenders: async () => done((await store('senders')).getAll()),
  async recordSender({ email, domain, name, nameKey, msgId = '' }) {
    const s = await store('senders', 'readwrite');
    const old = await done(s.get(email));
    const now = Date.now();
    return done(s.put({ email, domain, name: name || old?.name || '', nameKey: nameKey || old?.nameKey || '',
      first: old?.first ?? now, last: now, count: (old?.count || 0) + 1, firstMsg: old ? old.firstMsg : msgId }));
  },
  deleteSender: async email => done((await store('senders', 'readwrite')).delete(email)),
  clearSenders: async () => done((await store('senders', 'readwrite')).clear()),

  list: async list => done((await store('lists')).index('list').getAll(list)),
  allLists: async () => done((await store('lists')).getAll()),
  // Changing a list changes verdicts: cached results are dropped.
  async add(list, value, label = '') {
    await done((await store('lists', 'readwrite')).put({ id: `${list}:${value}`, list, value, label, added: Date.now() }));
    await db.clearCache();
  },
  async remove(list, value) {
    await done((await store('lists', 'readwrite')).delete(`${list}:${value}`));
    await db.clearCache();
  },
  async replaceAll({ senders = [], lists = [] }) { // import a backup
    const tx = (await open()).transaction(['senders', 'lists', 'cache'], 'readwrite');
    tx.objectStore('senders').clear(); tx.objectStore('lists').clear(); tx.objectStore('cache').clear();
    for (const s of senders) tx.objectStore('senders').put(s);
    for (const l of lists) tx.objectStore('lists').put(l);
    return new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); });
  },

  // Analysis results, so re-opening an email shows its verdict at once instead of analyzing it again.
  async cacheGet(key, maxAgeMs) {
    const row = await done((await store('cache')).get(key));
    return row && Date.now() - row.at < maxAgeMs ? row.report : null;
  },
  cachePut: async (key, report) => done((await store('cache', 'readwrite')).put({ key, report, at: Date.now() })),
  clearCache: async () => done((await store('cache', 'readwrite')).clear()),
  async purgeCache(maxAgeMs) {
    const s = await store('cache', 'readwrite');
    for (const row of await done(s.getAll())) if (Date.now() - row.at >= maxAgeMs) s.delete(row.key);
  },
};
