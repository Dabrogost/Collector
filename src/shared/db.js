const DB_NAME = 'devtools-re-collector';
const DB_VERSION = 1;

let dbPromise = null;

/**
 * Execute a callback inside an IndexedDB transaction, attaching tx.oncomplete /
 * tx.onabort / tx.onerror synchronously BEFORE any IDB requests can fire.
 * Never await inside `fn(tx, resolveWith)` — chain via IDB onsuccess callbacks.
 * @template T
 * @param {string | string[]} storeNames
 * @param {'readonly' | 'readwrite'} mode
 * @param {(tx: IDBTransaction, setResult: (val: T) => void, rejectTx: (err: unknown) => void) => void} fn
 * @returns {Promise<T>}
 */
async function withTx(storeNames, mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeNames, mode);
    let hasResult = false;
    let resultValue;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err || 'IndexedDB transaction error')));
    };

    tx.oncomplete = () => {
      if (settled) return;
      settled = true;
      resolve(hasResult ? resultValue : undefined);
    };
    tx.onabort = () => fail(tx.error || new Error('IndexedDB transaction aborted'));
    tx.onerror = () => fail(tx.error || new Error('IndexedDB transaction failed'));

    const setResult = (val) => {
      hasResult = true;
      resultValue = val;
    };

    const rejectTx = (err) => {
      try {
        tx.abort();
      } catch {
        // Ignore if already aborted/finished
      }
      fail(err);
    };

    try {
      fn(tx, setResult, rejectTx);
    } catch (err) {
      rejectTx(err);
    }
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
  return withTx('sessions', 'readwrite', (tx, setResult) => {
    tx.objectStore('sessions').put(session);
    setResult(session);
  });
}

export async function getSession(sessionId) {
  return withTx('sessions', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('sessions').get(sessionId);
    req.onsuccess = () => setResult(req.result || null);
  });
}

/**
 * Atomically read-modify-write a session record inside a single readwrite transaction.
 * @param {string} sessionId
 * @param {(current: object | null) => object | null} updaterFn
 */
export async function updateSession(sessionId, updaterFn) {
  return withTx('sessions', 'readwrite', (tx, setResult, rejectTx) => {
    const store = tx.objectStore('sessions');
    const getReq = store.get(sessionId);
    getReq.onsuccess = () => {
      try {
        const existing = getReq.result || null;
        const next = updaterFn(existing);
        if (next) {
          store.put(next);
          setResult(next);
        } else {
          setResult(null);
        }
      } catch (err) {
        rejectTx(err);
      }
    };
  });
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
      bodyBytes: 0,
      scripts: 0,
      consoleTotal: 0,
      consoleErrors: 0,
      snapshots: 0,
      mutations: 0,
      wsFrames: 0,
      targets: 0,
      audits: 0,
      ...(existing.counts || {}),
    };
    for (const [k, v] of Object.entries(delta || {})) {
      counts[k] = (counts[k] || 0) + (Number(v) || 0);
    }
    return { ...existing, counts };
  });
}

export async function listSessions() {
  const all = await withTx('sessions', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('sessions').getAll();
    req.onsuccess = () => setResult(req.result || []);
  });
  return (all || []).sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0));
}

/**
 * Transition any stale 'recording' sessions (except activeSessionId) to 'detached'.
 * @param {string | null} [activeSessionId=null]
 */
export async function reconcileStaleRecordingSessions(activeSessionId = null) {
  return withTx('sessions', 'readwrite', (tx, setResult, rejectTx) => {
    const store = tx.objectStore('sessions');
    const getReq = store.getAll();
    getReq.onsuccess = () => {
      try {
        const now = Date.now();
        let updatedCount = 0;
        for (const sess of getReq.result || []) {
          if (sess && sess.status === 'recording' && sess.id !== activeSessionId) {
            store.put({
              ...sess,
              status: 'detached',
              detachReason: sess.detachReason || 'browser_restart_or_crash',
              endedAt: sess.endedAt || now,
            });
            updatedCount += 1;
          }
        }
        setResult(updatedCount);
      } catch (err) {
        rejectTx(err);
      }
    };
  });
}

/**
 * Atomically read-modify-write a request record on key `${sessionId}:${requestId}`.
 * Prevents race conditions between extraInfo / responseReceived / loadingFinished.
 */
export async function upsertRequest(sessionId, requestId, updaterFn) {
  const key = `${sessionId}:${requestId}`;
  return withTx('requests', 'readwrite', (tx, setResult, rejectTx) => {
    const store = tx.objectStore('requests');
    const getReq = store.get(key);
    getReq.onsuccess = () => {
      try {
        const existing = getReq.result || null;
        const next = updaterFn(existing, key);
        if (next) {
          store.put(next);
          setResult(next);
        } else {
          setResult(null);
        }
      } catch (err) {
        rejectTx(err);
      }
    };
  });
}

export async function putRequest(record) {
  return withTx('requests', 'readwrite', (tx, setResult) => {
    tx.objectStore('requests').put(record);
    setResult(record);
  });
}

export async function getRequest(sessionId, requestId) {
  return withTx('requests', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('requests').get(`${sessionId}:${requestId}`);
    req.onsuccess = () => setResult(req.result || null);
  });
}

export async function getSessionRequests(sessionId) {
  const items = await withTx('requests', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('requests').index('sessionId').getAll(sessionId);
    req.onsuccess = () => setResult(req.result || []);
  });
  return (items || []).sort((a, b) => (a.wallTime || a.timestamp || 0) - (b.wallTime || b.timestamp || 0));
}

/**
 * Deduplicating body insert inside a single readwrite transaction.
 * @param {{ hash: string, ext: string, mimeType: string, isText: boolean, size: number, content: string | Uint8Array, createdAt: number }} bodyRecord
 * @returns {Promise<{ inserted: boolean }>}
 */
export async function putBodyIfAbsent(bodyRecord) {
  return withTx('bodies', 'readwrite', (tx, setResult, rejectTx) => {
    const store = tx.objectStore('bodies');
    const getReq = store.get(bodyRecord.hash);
    getReq.onsuccess = () => {
      try {
        if (!getReq.result) {
          store.put(bodyRecord);
          setResult({ inserted: true });
        } else {
          setResult({ inserted: false });
        }
      } catch (err) {
        rejectTx(err);
      }
    };
  });
}

export async function getBody(hash) {
  if (!hash) return null;
  return withTx('bodies', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('bodies').get(hash);
    req.onsuccess = () => setResult(req.result || null);
  });
}

export async function getBodiesByHashes(hashes) {
  const unique = Array.from(new Set((hashes || []).filter(Boolean)));
  const map = new Map();
  if (unique.length === 0) return map;
  return withTx('bodies', 'readonly', (tx, setResult) => {
    const store = tx.objectStore('bodies');
    setResult(map);
    for (const hash of unique) {
      const req = store.get(hash);
      req.onsuccess = () => {
        if (req.result) {
          map.set(hash, req.result);
        }
      };
    }
  });
}

export async function putScript(record) {
  return withTx('scripts', 'readwrite', (tx, setResult) => {
    tx.objectStore('scripts').put(record);
    setResult(record);
  });
}

export async function getSessionScripts(sessionId) {
  const items = await withTx('scripts', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('scripts').index('sessionId').getAll(sessionId);
    req.onsuccess = () => setResult(req.result || []);
  });
  return (items || []).sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
}

export async function addEvent(eventRecord) {
  return withTx('events', 'readwrite', (tx, setResult) => {
    const req = tx.objectStore('events').add(eventRecord);
    req.onsuccess = () => setResult({ ...eventRecord, id: req.result });
  });
}

export async function addEventsBulk(eventRecords) {
  if (!Array.isArray(eventRecords) || eventRecords.length === 0) return 0;
  return withTx('events', 'readwrite', (tx, setResult) => {
    const store = tx.objectStore('events');
    for (const record of eventRecords) {
      store.add(record);
    }
    setResult(eventRecords.length);
  });
}

export async function getSessionEvents(sessionId, kind = null) {
  const items = await withTx('events', 'readonly', (tx, setResult) => {
    const store = tx.objectStore('events');
    const req = kind
      ? store.index('sessionKind').getAll([sessionId, kind])
      : store.index('sessionId').getAll(sessionId);
    req.onsuccess = () => setResult(req.result || []);
  });
  return (items || []).sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0) || (a.id || 0) - (b.id || 0));
}

export async function addSnapshot(snapshotRecord) {
  return withTx('snapshots', 'readwrite', (tx, setResult) => {
    const req = tx.objectStore('snapshots').add(snapshotRecord);
    req.onsuccess = () => setResult({ ...snapshotRecord, id: req.result });
  });
}

export async function getSessionSnapshots(sessionId, kind = null) {
  const items = await withTx('snapshots', 'readonly', (tx, setResult) => {
    const store = tx.objectStore('snapshots');
    const req = kind
      ? store.index('sessionKind').getAll([sessionId, kind])
      : store.index('sessionId').getAll(sessionId);
    req.onsuccess = () => setResult(req.result || []);
  });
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

/**
 * Delete a session and all its child records, then garbage-collect unreferenced bodies
 * inside one synchronous-callback readwrite transaction (no microtask auto-commit gaps).
 * @param {string} sessionId
 */
export async function deleteSession(sessionId) {
  return withTx(
    ['sessions', 'requests', 'scripts', 'events', 'snapshots', 'bodies'],
    'readwrite',
    (tx, setResult, rejectTx) => {
      tx.objectStore('sessions').delete(sessionId);

      const childStores = ['requests', 'scripts', 'events', 'snapshots'];
      let pendingDeletes = childStores.length;

      const startBodyGc = () => {
        try {
          const reqStore = tx.objectStore('requests');
          const scriptStore = tx.objectStore('scripts');
          const snapshotStore = tx.objectStore('snapshots');
          const bodiesStore = tx.objectStore('bodies');

          let remainingRequests = null;
          let remainingScripts = null;
          let remainingSnapshots = null;
          let allBodyKeys = null;
          let pendingReads = 4;

          const finishGc = () => {
            try {
              const referenced = new Set();
              for (const r of remainingRequests || []) {
                if (r.bodyHash) referenced.add(r.bodyHash);
              }
              for (const s of remainingScripts || []) {
                if (s.hash) referenced.add(s.hash);
              }
              for (const snap of remainingSnapshots || []) {
                if (snap.screenshotHash) referenced.add(snap.screenshotHash);
              }
              for (const hash of allBodyKeys || []) {
                if (!referenced.has(hash)) {
                  bodiesStore.delete(hash);
                }
              }
              setResult(true);
            } catch (err) {
              rejectTx(err);
            }
          };

          const rReq = reqStore.getAll();
          rReq.onsuccess = () => {
            remainingRequests = rReq.result || [];
            pendingReads -= 1;
            if (pendingReads === 0) finishGc();
          };

          const sReq = scriptStore.getAll();
          sReq.onsuccess = () => {
            remainingScripts = sReq.result || [];
            pendingReads -= 1;
            if (pendingReads === 0) finishGc();
          };

          const snapReq = snapshotStore.getAll();
          snapReq.onsuccess = () => {
            remainingSnapshots = snapReq.result || [];
            pendingReads -= 1;
            if (pendingReads === 0) finishGc();
          };

          const bReq = bodiesStore.getAllKeys();
          bReq.onsuccess = () => {
            allBodyKeys = bReq.result || [];
            pendingReads -= 1;
            if (pendingReads === 0) finishGc();
          };
        } catch (err) {
          rejectTx(err);
        }
      };

      for (const storeName of childStores) {
        const store = tx.objectStore(storeName);
        const keysReq = store.index('sessionId').getAllKeys(sessionId);
        keysReq.onsuccess = () => {
          try {
            for (const key of keysReq.result || []) {
              store.delete(key);
            }
            pendingDeletes -= 1;
            if (pendingDeletes === 0) {
              startBodyGc();
            }
          } catch (err) {
            rejectTx(err);
          }
        };
      }
    },
  );
}

export async function clearAllSessions() {
  return withTx(
    ['sessions', 'requests', 'bodies', 'scripts', 'events', 'snapshots'],
    'readwrite',
    (tx, setResult) => {
      tx.objectStore('sessions').clear();
      tx.objectStore('requests').clear();
      tx.objectStore('bodies').clear();
      tx.objectStore('scripts').clear();
      tx.objectStore('events').clear();
      tx.objectStore('snapshots').clear();
      setResult(true);
    },
  );
}

export async function getSetting(key, defaultValue = null) {
  return withTx('settings', 'readonly', (tx, setResult) => {
    const req = tx.objectStore('settings').get(key);
    req.onsuccess = () => setResult(req.result ? req.result.value : defaultValue);
  });
}

export async function setSetting(key, value) {
  return withTx('settings', 'readwrite', (tx, setResult) => {
    tx.objectStore('settings').put({ key, value });
    setResult(value);
  });
}

export async function deleteSetting(key) {
  return withTx('settings', 'readwrite', (tx, setResult) => {
    tx.objectStore('settings').delete(key);
    setResult(true);
  });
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
  if (latestSnapshot?.screenshotHash) {
    hashes.push(latestSnapshot.screenshotHash);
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
