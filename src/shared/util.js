const textEncoder = new TextEncoder();

const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

/**
 * Compute lowercase 64-character SHA-256 hex digest of a string or byte buffer.
 * Works identically in Node.js (v20+), Chrome Service Worker, and Side Panel.
 * @param {string | Uint8Array | ArrayBuffer} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  let bytes;
  if (typeof input === 'string') {
    bytes = textEncoder.encode(input);
  } else if (input instanceof Uint8Array) {
    bytes = input;
  } else if (input instanceof ArrayBuffer) {
    bytes = new Uint8Array(input);
  } else if (ArrayBuffer.isView(input)) {
    bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  } else {
    bytes = textEncoder.encode(String(input ?? ''));
  }

  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Decode a base64 string into a Uint8Array without call-stack spread overflow.
 * @param {string} base64
 * @returns {Uint8Array}
 */
export function base64ToBytes(base64) {
  if (!base64) return new Uint8Array(0);
  const binary = globalThis.atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encode a Uint8Array into a base64 string in safe chunks.
 * @param {Uint8Array | ArrayBuffer} input
 * @returns {string}
 */
export function bytesToBase64(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || 0);
  if (bytes.length === 0) return '';
  const CHUNK = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, i + CHUNK);
    parts.push(String.fromCharCode(...slice));
  }
  return globalThis.btoa(parts.join(''));
}

/**
 * Sanitize a hostname for use as a cross-platform directory name.
 * @param {string} hostname
 * @returns {string}
 */
export function sanitizeHostname(hostname) {
  let clean = String(hostname ?? '').trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(clean)) {
    clean = clean.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    clean = clean.split('/')[0].split('?')[0].split('#')[0];
  } else {
    clean = clean.split('?')[0].split('#')[0];
  }
  clean = clean.replace(/:\d+$/, '');
  clean = clean.replace(/[^a-z0-9._-]+/g, '_');
  clean = clean.replace(/\.{2,}/g, '.');
  clean = clean.replace(/^[._-]+|[._-]+$/g, '');
  if (clean.length > 100) {
    clean = clean.slice(0, 100).replace(/[._-]+$/g, '');
  }
  if (!clean || WINDOWS_RESERVED_RE.test(clean)) {
    return clean ? `_${clean}` : 'unknown-host';
  }
  return clean;
}

function prefixReservedBase(name) {
  if (!name) return 'unnamed';
  const dotIdx = name.indexOf('.');
  const base = dotIdx === -1 ? name : name.slice(0, dotIdx);
  if (WINDOWS_RESERVED_RE.test(base)) {
    return `_${name}`;
  }
  return name;
}

/**
 * Sanitize a single path segment (no slashes, traversal, or Windows invalid chars).
 * @param {string} segment
 * @param {number} [maxLen=80]
 * @returns {string}
 */
export function sanitizePathSegment(segment, maxLen = 80) {
  let clean = String(segment ?? '').trim();
  // Strip control characters and Windows/POSIX forbidden path chars
  clean = clean.replace(/[\u0000-\u001f\u007f<>:"/\\|?*]+/g, '_');
  clean = clean.replace(/\.{2,}/g, '.');
  clean = clean.replace(/^[.\s_-]+|[.\s_-]+$/g, '');
  if (clean.length > maxLen) {
    clean = clean.slice(0, maxLen).replace(/[.\s_-]+$/g, '');
  }
  if (!clean || clean === '.' || clean === '..') {
    return 'unnamed';
  }
  return prefixReservedBase(clean);
}

/**
 * Sanitize a filename while preserving its extension when truncating.
 * @param {string} name
 * @param {number} [maxLen=64]
 * @returns {string}
 */
export function sanitizeFilename(name, maxLen = 64) {
  let raw = String(name ?? '').trim();
  raw = raw.split('?')[0].split('#')[0];
  const lastSlash = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'));
  if (lastSlash !== -1) {
    raw = raw.slice(lastSlash + 1);
  }
  let clean = raw.replace(/[\u0000-\u001f\u007f<>:"/\\|?*]+/g, '_');
  clean = clean.replace(/\.{2,}/g, '.');
  clean = clean.replace(/^[.\s]+|[.\s]+$/g, '');
  if (!clean) return 'unnamed';

  if (clean.length > maxLen) {
    const dotIdx = clean.lastIndexOf('.');
    if (dotIdx > 0 && clean.length - dotIdx <= 12) {
      const ext = clean.slice(dotIdx);
      const baseMax = Math.max(1, maxLen - ext.length);
      const base = clean.slice(0, baseMax).replace(/[.\s_-]+$/g, '') || 'file';
      clean = `${base}${ext}`;
    } else {
      clean = clean.slice(0, maxLen).replace(/[.\s_-]+$/g, '') || 'unnamed';
    }
  }
  return prefixReservedBase(clean);
}

/**
 * Format timestamp as YYYY-MM-DD_HH-mm-ss.
 * @param {number | Date} [dateOrMs=Date.now()]
 * @param {{ utc?: boolean }} [opts]
 * @returns {string}
 */
export function formatSessionTimestamp(dateOrMs = Date.now(), { utc = false } = {}) {
  const d = dateOrMs instanceof Date ? dateOrMs : new Date(dateOrMs);
  const pad = (n) => String(n).padStart(2, '0');
  const year = utc ? d.getUTCFullYear() : d.getFullYear();
  const month = pad((utc ? d.getUTCMonth() : d.getMonth()) + 1);
  const day = pad(utc ? d.getUTCDate() : d.getDate());
  const hours = pad(utc ? d.getUTCHours() : d.getHours());
  const minutes = pad(utc ? d.getUTCMinutes() : d.getMinutes());
  const seconds = pad(utc ? d.getUTCSeconds() : d.getSeconds());
  return `${year}-${month}-${day}_${hours}-${minutes}-${seconds}`;
}

/**
 * Truncate any stringable value so output length is always <= maxLen.
 * @param {unknown} value
 * @param {number} [maxLen=1000]
 * @returns {string}
 */
export function truncateString(value, maxLen = 1000) {
  const str = typeof value === 'string' ? value : String(value ?? '');
  if (maxLen <= 0) return '';
  if (str.length <= maxLen) return str;
  if (maxLen === 1) return str.slice(0, 1);
  return `${str.slice(0, maxLen - 1)}…`;
}

function isDomOrWindowObject(val) {
  if (!val || typeof val !== 'object') return false;
  if (typeof globalThis.Node === 'function' && val instanceof globalThis.Node) return true;
  if (typeof globalThis.Window === 'function' && val instanceof globalThis.Window) return true;
  let tag = '';
  try {
    tag = Object.prototype.toString.call(val);
  } catch {
    return false;
  }
  if (
    tag === '[object Window]' ||
    tag === '[object HTMLDocument]' ||
    tag === '[object Document]' ||
    tag === '[object ShadowRoot]' ||
    /^\[object (HTML|SVG|XML|Text|Comment|DocumentFragment).*\]$/.test(tag)
  ) {
    return true;
  }
  try {
    if (
      typeof val.nodeType === 'number' &&
      typeof val.nodeName === 'string' &&
      (val.nodeType === 1 || val.nodeType === 3 || val.nodeType === 8 || val.nodeType === 9 || val.nodeType === 11)
    ) {
      return true;
    }
    if (val.self === val && typeof val.location === 'object' && typeof val.navigator === 'object') {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Circular-safe, depth/key/string-bounded serializer.
 * Enforces Guardrail 6: maxDepth=3, maxKeys=50, maxStringLength=1000, skips Node/Window.
 * @param {unknown} value
 * @param {{ maxDepth?: number, maxKeys?: number, maxArrayItems?: number, maxStringLength?: number }} [opts]
 * @returns {unknown}
 */
export function safeSerialize(
  value,
  { maxDepth = 3, maxKeys = 50, maxArrayItems = 50, maxStringLength = 1000 } = {},
) {
  const seen = new WeakSet();

  function walk(val, depth) {
    if (val === null || val === undefined) return val;
    const t = typeof val;
    if (t === 'boolean' || t === 'number') {
      if (Number.isNaN(val)) return '[NaN]';
      if (val === Infinity) return '[Infinity]';
      if (val === -Infinity) return '[-Infinity]';
      return val;
    }
    if (t === 'string') return truncateString(val, maxStringLength);
    if (t === 'bigint') return `${truncateString(val.toString(), maxStringLength - 1)}n`;
    if (t === 'symbol') return truncateString(val.toString(), maxStringLength);
    if (t === 'function') {
      const fnName = val.name ? ` ${val.name}` : '';
      return `[Function${fnName}]`;
    }

    if (isDomOrWindowObject(val)) {
      let tag = 'DOM/Window';
      try {
        tag = val.tagName || val.nodeName || Object.prototype.toString.call(val);
      } catch {
        // ignore
      }
      return `[Skipped ${truncateString(tag, 64)}]`;
    }

    if (val instanceof Date) {
      return Number.isNaN(val.getTime()) ? '[Invalid Date]' : val.toISOString();
    }
    if (val instanceof RegExp) {
      return truncateString(val.toString(), maxStringLength);
    }
    if (val instanceof Error) {
      return {
        name: truncateString(val.name || 'Error', 100),
        message: truncateString(val.message || '', maxStringLength),
      };
    }
    if (val instanceof ArrayBuffer) {
      return `[ArrayBuffer(${val.byteLength})]`;
    }
    if (ArrayBuffer.isView(val)) {
      const ctor = val.constructor?.name || 'TypedArray';
      return `[${ctor}(${val.byteLength})]`;
    }

    if (seen.has(val)) return '[Circular]';

    if (Array.isArray(val)) {
      if (depth >= maxDepth) return `[MaxDepth Array(${val.length})]`;
      seen.add(val);
      const limit = Math.min(val.length, maxArrayItems);
      const out = [];
      for (let i = 0; i < limit; i += 1) {
        try {
          out.push(walk(val[i], depth + 1));
        } catch (err) {
          out.push(`[Thrown: ${truncateString(err?.message || err, 120)}]`);
        }
      }
      if (val.length > limit) {
        out.push(`[+${val.length - limit} more items]`);
      }
      seen.delete(val);
      return out;
    }

    if (val instanceof Map) {
      if (depth >= maxDepth) return `[MaxDepth Map(${val.size})]`;
      seen.add(val);
      const entries = [];
      let count = 0;
      const limit = Math.max(0, maxKeys - 1);
      for (const [k, v] of val.entries()) {
        if (count >= limit && val.size > maxKeys) break;
        if (count >= maxKeys) break;
        entries.push([walk(k, depth + 1), walk(v, depth + 1)]);
        count += 1;
      }
      seen.delete(val);
      return {
        __type: 'Map',
        size: val.size,
        entries,
      };
    }

    if (val instanceof Set) {
      if (depth >= maxDepth) return `[MaxDepth Set(${val.size})]`;
      seen.add(val);
      const values = [];
      let count = 0;
      for (const item of val.values()) {
        if (count >= maxArrayItems) break;
        values.push(walk(item, depth + 1));
        count += 1;
      }
      seen.delete(val);
      return {
        __type: 'Set',
        size: val.size,
        values,
      };
    }

    if (depth >= maxDepth) {
      let ctorName = 'Object';
      try {
        ctorName = val.constructor?.name || 'Object';
      } catch {
        // ignore
      }
      return `[MaxDepth ${truncateString(ctorName, 40)}]`;
    }

    seen.add(val);
    let keys;
    try {
      keys = Object.keys(val);
    } catch {
      seen.delete(val);
      return '[Unreadable Object]';
    }

    const out = {};
    const hasTruncation = keys.length > maxKeys;
    const limit = hasTruncation ? Math.max(0, maxKeys - 1) : keys.length;
    for (let i = 0; i < limit; i += 1) {
      const k = keys[i];
      try {
        out[k] = walk(val[k], depth + 1);
      } catch (err) {
        out[k] = `[Thrown: ${truncateString(err?.message || err, 120)}]`;
      }
    }
    if (hasTruncation) {
      out.__truncatedKeys = keys.length - limit;
    }
    seen.delete(val);
    return out;
  }

  return walk(value, 0);
}

/**
 * Generate a compact unique session ID.
 * @returns {string}
 */
export function generateSessionId() {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return `sess_${globalThis.crypto.randomUUID()}`;
  }
  const rand = Math.random().toString(36).slice(2, 10);
  return `sess_${Date.now().toString(36)}_${rand}`;
}

/**
 * Format byte count into a human-readable string.
 * @param {number} bytes
 * @returns {string}
 */
export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/**
 * Format duration in milliseconds.
 * @param {number} ms
 * @returns {string}
 */
export function formatDuration(ms) {
  const safe = Math.max(0, Number(ms) || 0);
  if (safe < 1000) return `${Math.round(safe)} ms`;
  const secs = safe / 1000;
  if (secs < 60) return `${secs.toFixed(1)} s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return `${mins}m ${rem}s`;
}

/**
 * Normalize an optional user-supplied run label (e.g. "baseline", "filtered", "no-hooks")
 * into a filesystem-safe, lowercase token. Returns '' when empty or reserved.
 * @param {string} raw
 * @param {number} [maxLen=32]
 * @returns {string}
 */
export function sanitizeRunLabel(raw, maxLen = 32) {
  let clean = String(raw ?? '').trim().toLowerCase();
  if (!clean) return '';
  clean = clean.replace(/[^a-z0-9_-]+/g, '-');
  clean = clean.replace(/-{2,}/g, '-');
  clean = clean.replace(/^[-_]+|[-_]+$/g, '');
  if (clean.length > maxLen) {
    clean = clean.slice(0, maxLen).replace(/[-_]+$/g, '');
  }
  if (!clean || WINDOWS_RESERVED_RE.test(clean)) return '';
  return clean;
}

/**
 * Merge child target lifecycle events (`attached`, `navigated`, `updated`) into
 * one consolidated record per child target with its latest non-empty URL/title.
 * @param {object[]} events
 * @returns {object[]}
 */
export function mergeChildTargetEvents(events = []) {
  const byKey = new Map();
  const targetIdToKey = new Map();

  for (const ev of events) {
    if (!ev || ev.kind !== 'target') continue;
    const key =
      ev.childSessionId ||
      (ev.targetId ? targetIdToKey.get(ev.targetId) : null) ||
      ev.targetId;
    if (!key) continue;

    let entry = byKey.get(key);
    if (!entry) {
      entry = {
        sessionId: ev.sessionId,
        kind: 'target',
        action: ev.action || 'attached',
        childSessionId: ev.childSessionId || '',
        targetId: ev.targetId || '',
        targetType: ev.targetType || 'other',
        url: ev.url || '',
        title: ev.title || '',
        timestamp: ev.timestamp || 0,
      };
      byKey.set(key, entry);
    } else {
      if (ev.url) entry.url = ev.url;
      if (ev.title) entry.title = ev.title;
      if (ev.targetType && entry.targetType === 'other') entry.targetType = ev.targetType;
      if (ev.childSessionId && !entry.childSessionId) entry.childSessionId = ev.childSessionId;
      if (ev.targetId && !entry.targetId) entry.targetId = ev.targetId;
    }

    if (entry.targetId) {
      targetIdToKey.set(entry.targetId, key);
    }
  }

  return Array.from(byKey.values());
}
