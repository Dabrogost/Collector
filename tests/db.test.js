import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

/**
 * Spec-faithful fake IndexedDB that strictly enforces transaction auto-commit:
 * - A transaction becomes inactive if a microtask turn finishes with 0 pending requests.
 * - Issuing any store/index request on an inactive transaction throws TransactionInactiveError.
 * - Fires tx.oncomplete as soon as pending requests drain and the synchronous callback returns.
 */
function createStrictFakeIndexedDB() {
  const databases = new Map();

  function cloneVal(v) {
    return structuredClone(v);
  }

  function makeKeyValueMatcher(keyOrTuple) {
    if (Array.isArray(keyOrTuple)) {
      return (candidate) =>
        Array.isArray(candidate) &&
        candidate.length === keyOrTuple.length &&
        candidate.every((v, i) => v === keyOrTuple[i]);
    }
    return (candidate) => candidate === keyOrTuple;
  }

  function extractKey(record, keyPath) {
    if (Array.isArray(keyPath)) {
      return keyPath.map((k) => record?.[k]);
    }
    return record?.[keyPath];
  }

  class FakeIndex {
    constructor(store, name, keyPath) {
      this._store = store;
      this.name = name;
      this.keyPath = keyPath;
    }

    getAll(query) {
      return this._store._queueRequest(() => {
        const match = makeKeyValueMatcher(query);
        const out = [];
        for (const rec of this._store._data.values()) {
          if (query === undefined || match(extractKey(rec, this.keyPath))) {
            out.push(cloneVal(rec));
          }
        }
        return out;
      });
    }

    getAllKeys(query) {
      return this._store._queueRequest(() => {
        const match = makeKeyValueMatcher(query);
        const out = [];
        for (const [k, rec] of this._store._data.entries()) {
          if (query === undefined || match(extractKey(rec, this.keyPath))) {
            out.push(k);
          }
        }
        return out;
      });
    }
  }

  class FakeObjectStore {
    constructor(tx, schema, dataMap) {
      this._tx = tx;
      this._schema = schema;
      this._data = dataMap;
    }

    _queueRequest(opFn, { write = false } = {}) {
      if (!this._tx._active) {
        const err = new Error('TransactionInactiveError: transaction has already finished');
        err.name = 'TransactionInactiveError';
        throw err;
      }
      if (write && this._tx.mode !== 'readwrite') {
        const err = new Error('ReadOnlyError');
        err.name = 'ReadOnlyError';
        throw err;
      }
      const req = { result: undefined, error: null, onsuccess: null, onerror: null };
      this._tx._pending += 1;
      queueMicrotask(() => {
        if (this._tx._aborted) return;
        try {
          req.result = opFn();
          this._tx._active = true;
          try {
            req.onsuccess?.({ target: req });
          } finally {
            this._tx._pending -= 1;
            this._tx._checkAutoCommit();
          }
        } catch (err) {
          req.error = err;
          this._tx.error = err;
          req.onerror?.({ target: req });
          this._tx._pending -= 1;
          this._tx.abort();
        }
      });
      return req;
    }

    put(value) {
      return this._queueRequest(
        () => {
          const copy = cloneVal(value);
          let key = copy[this._schema.keyPath];
          if (key === undefined && this._schema.autoIncrement) {
            this._schema.nextId += 1;
            key = this._schema.nextId;
            copy[this._schema.keyPath] = key;
          }
          this._data.set(key, copy);
          return key;
        },
        { write: true },
      );
    }

    add(value) {
      return this._queueRequest(
        () => {
          const copy = cloneVal(value);
          let key = copy[this._schema.keyPath];
          if (key === undefined && this._schema.autoIncrement) {
            this._schema.nextId += 1;
            key = this._schema.nextId;
            copy[this._schema.keyPath] = key;
          }
          if (this._data.has(key)) {
            throw new Error('ConstraintError: key already exists');
          }
          this._data.set(key, copy);
          return key;
        },
        { write: true },
      );
    }

    get(key) {
      return this._queueRequest(() => {
        const v = this._data.get(key);
        return v === undefined ? undefined : cloneVal(v);
      });
    }

    getAll() {
      return this._queueRequest(() => Array.from(this._data.values()).map(cloneVal));
    }

    getAllKeys() {
      return this._queueRequest(() => Array.from(this._data.keys()));
    }

    delete(key) {
      return this._queueRequest(
        () => {
          this._data.delete(key);
          return undefined;
        },
        { write: true },
      );
    }

    clear() {
      return this._queueRequest(
        () => {
          this._data.clear();
          return undefined;
        },
        { write: true },
      );
    }

    index(name) {
      const idx = this._schema.indexes.get(name);
      if (!idx) throw new Error(`NotFoundError: index ${name}`);
      return new FakeIndex(this, name, idx.keyPath);
    }
  }

  class FakeTransaction {
    constructor(db, storeNames, mode) {
      this._db = db;
      this.mode = mode;
      this._stores = new Set(Array.isArray(storeNames) ? storeNames : [storeNames]);
      this._active = true;
      this._aborted = false;
      this._completed = false;
      this._pending = 0;
      this.error = null;
      this.oncomplete = null;
      this.onabort = null;
      this.onerror = null;

      // Deactivate at end of synchronous creation turn and auto-commit if idle
      queueMicrotask(() => {
        this._checkAutoCommit();
      });
    }

    _checkAutoCommit() {
      if (this._aborted || this._completed) return;
      if (this._pending === 0) {
        this._active = false;
        this._completed = true;
        this.oncomplete?.({ target: this });
      }
    }

    objectStore(name) {
      if (!this._stores.has(name)) {
        throw new Error(`NotFoundError: store ${name} not in transaction`);
      }
      return new FakeObjectStore(this, this._db._schemas.get(name), this._db._stores.get(name));
    }

    abort() {
      if (this._aborted || this._completed) return;
      this._aborted = true;
      this._active = false;
      this.onabort?.({ target: this });
    }
  }

  class FakeDB {
    constructor(name) {
      this.name = name;
      this._schemas = new Map();
      this._stores = new Map();
      this.onversionchange = null;
      this.onclose = null;
    }

    get objectStoreNames() {
      const names = Array.from(this._schemas.keys());
      return {
        contains: (n) => names.includes(n),
      };
    }

    createObjectStore(name, { keyPath, autoIncrement = false } = {}) {
      const schema = { name, keyPath, autoIncrement, nextId: 0, indexes: new Map() };
      this._schemas.set(name, schema);
      this._stores.set(name, new Map());
      return {
        createIndex: (idxName, idxKeyPath) => {
          schema.indexes.set(idxName, { keyPath: idxKeyPath });
        },
      };
    }

    transaction(storeNames, mode = 'readonly') {
      return new FakeTransaction(this, storeNames, mode);
    }

    close() {
      this.onclose?.();
    }
  }

  return {
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let db = databases.get(name);
        const needsUpgrade = !db;
        if (!db) {
          db = new FakeDB(name);
          databases.set(name, db);
        }
        req.result = db;
        if (needsUpgrade) {
          req.onupgradeneeded?.({ target: req });
        }
        req.onsuccess?.({ target: req });
      });
      return req;
    },
    _reset() {
      for (const db of databases.values()) db.close();
      databases.clear();
    },
  };
}

const fakeIdb = createStrictFakeIndexedDB();
globalThis.indexedDB = fakeIdb;

const dbMod = await import('../src/shared/db.js');

describe('db.js (strict auto-commit IndexedDB)', () => {
  beforeEach(async () => {
    fakeIdb._reset();
    await dbMod.openDb();
  });

  it('creates, updates, increments counts, and lists sessions in descending startedAt order', async () => {
    await dbMod.createSession({ id: 's1', hostname: 'a.com', startedAt: 1000, status: 'completed', counts: {} });
    await dbMod.createSession({ id: 's2', hostname: 'b.com', startedAt: 2000, status: 'recording', counts: {} });

    await dbMod.incrementSessionCounts('s1', { requests: 3, thirdPartyRequests: 1, bodyBytes: 512 });
    await dbMod.incrementSessionCounts('s1', { requests: 2, bodies: 1, bodyBytes: 256 });

    const s1 = await dbMod.getSession('s1');
    assert.equal(s1.counts.requests, 5);
    assert.equal(s1.counts.thirdPartyRequests, 1);
    assert.equal(s1.counts.bodies, 1);
    assert.equal(s1.counts.bodyBytes, 768);

    const list = await dbMod.listSessions();
    assert.deepEqual(list.map((s) => s.id), ['s2', 's1']);
  });

  it('upserts requests atomically and deduplicates bodies', async () => {
    await dbMod.upsertRequest('s1', 'r1', (prev, key) => ({
      ...(prev || { key, sessionId: 's1', requestId: 'r1' }),
      url: 'https://example.com/a.js',
      wallTime: 10,
    }));
    await dbMod.upsertRequest('s1', 'r1', (prev) => ({
      ...prev,
      status: 200,
      bodyHash: 'hash1',
    }));

    const req = await dbMod.getRequest('s1', 'r1');
    assert.equal(req.url, 'https://example.com/a.js');
    assert.equal(req.status, 200);
    assert.equal(req.bodyHash, 'hash1');

    const firstInsert = await dbMod.putBodyIfAbsent({ hash: 'hash1', content: 'console.log(1)', size: 14 });
    const dupInsert = await dbMod.putBodyIfAbsent({ hash: 'hash1', content: 'console.log(1)', size: 14 });
    assert.equal(firstInsert.inserted, true);
    assert.equal(dupInsert.inserted, false);

    const bodies = await dbMod.getBodiesByHashes(['hash1', 'missing']);
    assert.equal(bodies.size, 1);
    assert.equal(bodies.get('hash1').content, 'console.log(1)');
  });

  it('deletes session children and garbage-collects only unreferenced bodies', async () => {
    await dbMod.createSession({ id: 's1', hostname: 'a.com', startedAt: 1000, status: 'completed' });
    await dbMod.createSession({ id: 's2', hostname: 'b.com', startedAt: 2000, status: 'completed' });

    await dbMod.putBodyIfAbsent({ hash: 'shared_hash', content: 'shared', size: 6 });
    await dbMod.putBodyIfAbsent({ hash: 'only_s1_hash', content: 'only1', size: 5 });
    await dbMod.putBodyIfAbsent({ hash: 'shot_s1_hash', content: new Uint8Array([9, 8]), size: 2 });
    await dbMod.putBodyIfAbsent({ hash: 'shot_s2_hash', content: new Uint8Array([7, 6]), size: 2 });

    await dbMod.putRequest({ key: 's1:r1', sessionId: 's1', requestId: 'r1', bodyHash: 'only_s1_hash', wallTime: 1 });
    await dbMod.putRequest({ key: 's1:r2', sessionId: 's1', requestId: 'r2', bodyHash: 'shared_hash', wallTime: 2 });
    await dbMod.putRequest({ key: 's2:r1', sessionId: 's2', requestId: 'r1', bodyHash: 'shared_hash', wallTime: 3 });

    await dbMod.putScript({ key: 's1:sc1', sessionId: 's1', scriptId: 'sc1', hash: 'only_s1_hash', timestamp: 1 });
    await dbMod.addEventsBulk([
      { sessionId: 's1', kind: 'console', timestamp: 1, text: 'hi' },
      { sessionId: 's2', kind: 'console', timestamp: 2, text: 'keep' },
    ]);
    await dbMod.addSnapshot({ sessionId: 's1', kind: 'initial_html', capturedAt: 1, html: '<html/>' });
    await dbMod.addSnapshot({ sessionId: 's1', kind: 'dom_snapshot', capturedAt: 2, renderedHtml: '<html/>', screenshotHash: 'shot_s1_hash' });
    await dbMod.addSnapshot({ sessionId: 's2', kind: 'dom_snapshot', capturedAt: 3, renderedHtml: '<html/>', screenshotHash: 'shot_s2_hash' });

    await dbMod.deleteSession('s1');

    assert.equal(await dbMod.getSession('s1'), null);
    assert.equal((await dbMod.getSessionRequests('s1')).length, 0);
    assert.equal((await dbMod.getSessionScripts('s1')).length, 0);
    assert.equal((await dbMod.getSessionEvents('s1')).length, 0);
    assert.equal((await dbMod.getSessionSnapshots('s1')).length, 0);

    // only_s1_hash and shot_s1_hash are garbage-collected; shared_hash and shot_s2_hash are preserved for s2
    assert.equal(await dbMod.getBody('only_s1_hash'), null);
    assert.equal(await dbMod.getBody('shot_s1_hash'), null);
    assert.equal((await dbMod.getBody('shared_hash')).content, 'shared');
    assert.ok(await dbMod.getBody('shot_s2_hash'));

    const s2Full = await dbMod.loadFullSessionData('s2');
    assert.equal(s2Full.requests.length, 1);
    assert.equal(s2Full.events.length, 1);
    assert.equal(s2Full.bodiesByHash.get('shared_hash').content, 'shared');
    assert.ok(s2Full.bodiesByHash.has('shot_s2_hash'));
  });

  it('reconciles stale recording sessions except the active session', async () => {
    await dbMod.createSession({ id: 'stale1', hostname: 'a.com', startedAt: 100, status: 'recording' });
    await dbMod.createSession({ id: 'active1', hostname: 'b.com', startedAt: 200, status: 'recording' });

    const count = await dbMod.reconcileStaleRecordingSessions('active1');
    assert.equal(count, 1);

    const stale = await dbMod.getSession('stale1');
    const active = await dbMod.getSession('active1');
    assert.equal(stale.status, 'detached');
    assert.equal(stale.detachReason, 'browser_restart_or_crash');
    assert.ok(stale.endedAt > 0);
    assert.equal(active.status, 'recording');
  });
});
