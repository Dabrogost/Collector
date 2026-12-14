const DB_NAME = 'devtools-re-collector';
const DB_VERSION = 1;

let dbPromise = null;

function reqToPromise(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('IndexedDB request failed'));
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
    tx.onerror = () => reject(tx.error || new Error('IndexedDB transaction failed'));
  });
}

/**
 * Open (or return cached) IndexedDB database handle.
 * Safe in both Service Worker and Side Panel contexts.
 * @returns {Promise<IDBDatabase>}
 */
export function openDb() {
  if (dbPromise) return dbPromise;

  dbPromise = new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) {
      reject(new Error('IndexedDB is unavailable in this context'));
      return;
    }

    const request = globalThis.indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;

      if (!db.objectStoreNames.contains('sessions')) {
        const sessions = db.createObjectStore('sessions', { keyPath: 'id' });
        sessions.createIndex('startedAt', 'startedAt', { unique: false });
      }

      if (!db.objectStoreNames.contains('requests')) {
        const requests = db.createObjectStore('requests', { keyPath: 'key' });
        requests.createIndex('sessionId', 'sessionId', { unique: false });
      }

      if (!db.objectStoreNames.contains('bodies')) {
        db.createObjectStore('bodies', { keyPath: 'hash' });
      }

      if (!db.objectStoreNames.contains('scripts')) {
        const scripts = db.createObjectStore('scripts', { keyPath: 'key' });
        scripts.createIndex('sessionId', 'sessionId', { unique: false });
        scripts.createIndex('hash', 'hash', { unique: false });
      }

      if (!db.objectStoreNames.contains('events')) {
        const events = db.createObjectStore('events', { keyPath: 'id', autoIncrement: true });
        events.createIndex('sessionId', 'sessionId', { unique: false });
        events.createIndex('sessionKind', ['sessionId', 'kind'], { unique: false });
      }

      if (!db.objectStoreNames.contains('snapshots')) {
        const snapshots = db.createObjectStore('snapshots', { keyPath: 'id', autoIncrement: true });
        snapshots.createIndex('sessionId', 'sessionId', { unique: false });
        snapshots.createIndex('sessionKind', ['sessionId', 'kind'], { unique: false });
      }

      if (!db.objectStoreNames.contains('settings')) {
        db.createObjectStore('settings', { keyPath: 'key' });
      }
    };

    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      db.onclose = () => {
        dbPromise = null;
      };
      resolve(db);
    };

    request.onerror = () => {
      dbPromise = null;
      reject(request.error || new Error('Failed to open IndexedDB'));
    };
  });

  return dbPromise;
}

export async function createSession(session) {
  const db = await openDb();
  const tx = db.transaction('sessions', 'readwrite');
  tx.objectStore('sessions').put(session);
  await txDone(tx);
  return session;
}

export async function getSession(sessionId) {
  const db = await openDb();
  const tx = db.transaction('sessions', 'readonly');
  const result = await reqToPromise(tx.objectStore('sessions').get(sessionId));
  await txDone(tx);
  return result || null;
}

/**
 * Atomically read-modify-write a session record inside a single readwrite transaction.
 * @param {string} sessionId
 * @param {(current: object | null) => object | null} updaterFn
 */
export async function updateSession(sessionId, updaterFn) {
  const db = await openDb();
  const tx = db.transaction('sessions', 'readwrite');
  const store = tx.objectStore('sessions');
  const existing = await reqToPromise(store.get(sessionId));
  const next = updaterFn(existing || null);
  if (next) {
    store.put(next);
  }
  await txDone(tx);
  return next || null;
}

/**
 * Atomically increment session counters inside a single readwrite transaction.
 * @param {string} sessionId
 * @param {Record<string, number>} delta
 */
export async function incrementSessionCounts(sessionId, delta) {
  return updateSession(sessionId, (existing) => {
    if (!existing) return null;
    const counts = {
      requests: 0,
      thirdPartyRequests: 0,
      bodies: 0,
      scripts: 0,
      consoleTotal: 0,
      consoleErrors: 0,
      snapshots: 0,
      mutations: 0,
      ...(existing.counts || {}),
    };
    for (const [k, v] of Object.entries(delta || {})) {
      counts[k] = (counts[k] || 0) + (Number(v) || 0);
    }
    return { ...existing, counts };
  });
}

export async function listSessions() {
  const db = await openDb();
  const tx = db.transaction('sessions', 'readonly');
  const all = await reqToPromise(tx.objectStore('sessions').getAll());
  await txDone(tx);
  return (all || []).sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0));
}

/**
 * Atomically read-modify-write a request record on key `${sessionId}:${requestId}`.
 * Prevents race conditions between extraInfo / responseReceived / loadingFinished.
 */
export async function upsertRequest(sessionId, requestId, updaterFn) {
  const key = `${sessionId}:${requestId}`;
  const db = await openDb();
  const tx = db.transaction('requests', 'readwrite');
  const store = tx.objectStore('requests');
  const existing = await reqToPromise(store.get(key));
  const next = updaterFn(existing || null, key);
  if (next) {
    store.put(next);
  }
  await txDone(tx);
  return next || null;
}

export async function putRequest(record) {
  const db = await openDb();
  const tx = db.transaction('requests', 'readwrite');
  tx.objectStore('requests').put(record);
  await txDone(tx);
  return record;
}

export async function getRequest(sessionId, requestId) {
  const db = await openDb();
  const tx = db.transaction('requests', 'readonly');
  const result = await reqToPromise(tx.objectStore('requests').get(`${sessionId}:${requestId}`));
  await txDone(tx);
  return result || null;
}

export async function getSessionRequests(sessionId) {
  const db = await openDb();
  const tx = db.transaction('requests', 'readonly');
  const index = tx.objectStore('requests').index('sessionId');
  const items = await reqToPromise(index.getAll(sessionId));
  await txDone(tx);
  return (items || []).sort((a, b) => (a.wallTime || a.timestamp || 0) - (b.wallTime || b.timestamp || 0));
}

/**
 * Deduplicating body insert inside a single readwrite transaction.
 * @param {{ hash: string, ext: string, mimeType: string, isText: boolean, size: number, content: string | Uint8Array, createdAt: number }} bodyRecord
 * @returns {Promise<{ inserted: boolean }>}
 */
export async function putBodyIfAbsent(bodyRecord) {
  const db = await openDb();
  const tx = db.transaction('bodies', 'readwrite');
  const store = tx.objectStore('bodies');
  const existing = await reqToPromise(store.get(bodyRecord.hash));
  let inserted = false;
  if (!existing) {
    store.put(bodyRecord);
    inserted = true;
  }
  await txDone(tx);
  return { inserted };
}

export async function getBody(hash) {
  if (!hash) return null;
  const db = await openDb();
  const tx = db.transaction('bodies', 'readonly');
  const result = await reqToPromise(tx.objectStore('bodies').get(hash));
  await txDone(tx);
  return result || null;
}

export async function getBodiesByHashes(hashes) {
  const unique = Array.from(new Set((hashes || []).filter(Boolean)));
  const map = new Map();
  if (unique.length === 0) return map;
  const db = await openDb();
  const tx = db.transaction('bodies', 'readonly');
  const store = tx.objectStore('bodies');
  const results = await Promise.all(unique.map((hash) => reqToPromise(store.get(hash))));
  await txDone(tx);
  for (let i = 0; i < unique.length; i += 1) {
    if (results[i]) {
      map.set(unique[i], results[i]);
    }
  }
  return map;
}

export async function putScript(record) {
  const db = await openDb();
  const tx = db.transaction('scripts', 'readwrite');
  tx.objectStore('scripts').put(record);
  await txDone(tx);
  return record;
}

export async function getSessionScripts(sessionId) {
  const db = await openDb();
  const tx = db.transaction('scripts', 'readonly');
  const index = tx.objectStore('scripts').index('sessionId');
  const items = await reqToPromise(index.getAll(sessionId));
  await txDone(tx);
  return (items || []).sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
}

export async function addEvent(eventRecord) {
  const db = await openDb();
  const tx = db.transaction('events', 'readwrite');
  const id = await reqToPromise(tx.objectStore('events').add(eventRecord));
  await txDone(tx);
  return { ...eventRecord, id };
}

export async function addEventsBulk(eventRecords) {
  if (!Array.isArray(eventRecords) || eventRecords.length === 0) return 0;
  const db = await openDb();
  const tx = db.transaction('events', 'readwrite');
  const store = tx.objectStore('events');
  for (const record of eventRecords) {
    store.add(record);
  }
  await txDone(tx);
  return eventRecords.length;
}

export async function getSessionEvents(sessionId, kind = null) {
  const db = await openDb();
  const tx = db.transaction('events', 'readonly');
  const store = tx.objectStore('events');
  const items = kind
    ? await reqToPromise(store.index('sessionKind').getAll([sessionId, kind]))
    : await reqToPromise(store.index('sessionId').getAll(sessionId));
  await txDone(tx);
  return (items || []).sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0) || (a.id || 0) - (b.id || 0));
}

export async function addSnapshot(snapshotRecord) {
  const db = await openDb();
  const tx = db.transaction('snapshots', 'readwrite');
  const id = await reqToPromise(tx.objectStore('snapshots').add(snapshotRecord));
  await txDone(tx);
  return { ...snapshotRecord, id };
}

export async function getSessionSnapshots(sessionId, kind = null) {
  const db = await openDb();
  const tx = db.transaction('snapshots', 'readonly');
  const store = tx.objectStore('snapshots');
  const items = kind
    ? await reqToPromise(store.index('sessionKind').getAll([sessionId, kind]))
    : await reqToPromise(store.index('sessionId').getAll(sessionId));
  await txDone(tx);
  return (items || []).sort((a, b) => (a.capturedAt || 0) - (b.capturedAt || 0) || (a.id || 0) - (b.id || 0));
}

export async function getLatestDomSnapshot(sessionId) {
  const items = await getSessionSnapshots(sessionId, 'dom_snapshot');
  return items.length > 0 ? items[items.length - 1] : null;
}

export async function getInitialHtmlSnapshot(sessionId) {
  const items = await getSessionSnapshots(sessionId, 'initial_html');
  return items.length > 0 ? items[0] : null;
}

async function deleteBySessionIndex(store, indexName, sessionId) {
  const keys = await reqToPromise(store.index(indexName).getAllKeys(sessionId));
  for (const key of keys || []) {
    store.delete(key);
  }
}

/**
 * Delete a session and all its child records, then garbage-collect unreferenced bodies.
 * @param {string} sessionId
 */
export async function deleteSession(sessionId) {
  const db = await openDb();
  const tx = db.transaction(['sessions', 'requests', 'scripts', 'events', 'snapshots', 'bodies'], 'readwrite');

  tx.objectStore('sessions').delete(sessionId);
  await deleteBySessionIndex(tx.objectStore('requests'), 'sessionId', sessionId);
  await deleteBySessionIndex(tx.objectStore('scripts'), 'sessionId', sessionId);
  await deleteBySessionIndex(tx.objectStore('events'), 'sessionId', sessionId);
  await deleteBySessionIndex(tx.objectStore('snapshots'), 'sessionId', sessionId);

  const referencedHashes = new Set();
  const remainingRequests = await reqToPromise(tx.objectStore('requests').getAll());
  for (const req of remainingRequests || []) {
    if (req.bodyHash) referencedHashes.add(req.bodyHash);
  }
  const remainingScripts = await reqToPromise(tx.objectStore('scripts').getAll());
  for (const sc of remainingScripts || []) {
    if (sc.hash) referencedHashes.add(sc.hash);
  }

  const bodiesStore = tx.objectStore('bodies');
  const allBodyKeys = await reqToPromise(bodiesStore.getAllKeys());
  for (const hash of allBodyKeys || []) {
    if (!referencedHashes.has(hash)) {
      bodiesStore.delete(hash);
    }
  }

  await txDone(tx);
}

export async function clearAllSessions() {
  const db = await openDb();
  const tx = db.transaction(['sessions', 'requests', 'bodies', 'scripts', 'events', 'snapshots'], 'readwrite');
  tx.objectStore('sessions').clear();
  tx.objectStore('requests').clear();
  tx.objectStore('bodies').clear();
  tx.objectStore('scripts').clear();
  tx.objectStore('events').clear();
  tx.objectStore('snapshots').clear();
  await txDone(tx);
}

export async function getSetting(key, defaultValue = null) {
  const db = await openDb();
  const tx = db.transaction('settings', 'readonly');
  const row = await reqToPromise(tx.objectStore('settings').get(key));
  await txDone(tx);
  return row ? row.value : defaultValue;
}

export async function setSetting(key, value) {
  const db = await openDb();
  const tx = db.transaction('settings', 'readwrite');
  tx.objectStore('settings').put({ key, value });
  await txDone(tx);
}

export async function deleteSetting(key) {
  const db = await openDb();
  const tx = db.transaction('settings', 'readwrite');
  tx.objectStore('settings').delete(key);
  await txDone(tx);
}

/**
 * Load all stored data for exporting a session bundle.
 * @param {string} sessionId
 */
export async function loadFullSessionData(sessionId) {
  const session = await getSession(sessionId);
  if (!session) {
    throw new Error(`Session not found: ${sessionId}`);
  }
  const [requests, scripts, events, initialHtml, latestSnapshot] = await Promise.all([
    getSessionRequests(sessionId),
    getSessionScripts(sessionId),
    getSessionEvents(sessionId),
    getInitialHtmlSnapshot(sessionId),
    getLatestDomSnapshot(sessionId),
  ]);

  const hashes = [];
  for (const r of requests) {
    if (r.bodyHash) hashes.push(r.bodyHash);
  }
  for (const s of scripts) {
    if (s.hash) hashes.push(s.hash);
  }

  const bodiesByHash = await getBodiesByHashes(hashes);

  return {
    session,
    requests,
    bodiesByHash,
    scripts,
    events,
    initialHtml,
    latestSnapshot,
  };
}
