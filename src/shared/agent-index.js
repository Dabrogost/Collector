import { getHostname, isMediaOrManifestRequest } from './classify.js';
import { mergeChildTargetEvents, truncateString } from './util.js';
import { extractCallerScriptFromStack } from './privacy-intel.js';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = typeof TextDecoder === 'function' ? new TextDecoder('utf-8', { fatal: false }) : null;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;
const BASE64_BLOB_RE = /^[A-Za-z0-9+/_-]{32,}={0,2}$/;
const STATIC_ASSET_TYPES = new Set(['Image', 'Font', 'Stylesheet']);
const SEGMENT_CHUNK_RE = /(?:\.(?:ts|m4s|aac|mp4|webm)(?:\?|$)|\/v\d+\/segment\/)/i;

/**
 * Synchronous 64-bit hash (two salted 32-bit FNV-1a passes -> 16 hex chars)
 * for content-addressing unpacked payloads in sync bundle builders.
 * @param {string} str
 * @returns {string}
 */
export function fnv64Hex(str) {
  const s = String(str ?? '');
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c ^ ((i * 31) & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
}

export function inferUnpackedExtension(text) {
  const trimmed = String(text || '').trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      JSON.parse(trimmed);
      return 'json';
    } catch {}
  }
  if (trimmed.startsWith('<')) return 'html';
  return 'js';
}

export function extractGqlOperationNames(postData) {
  if (typeof postData !== 'string' || !postData.includes('operationName')) return [];
  const ops = [];
  const seen = new Set();
  const re = /"operationName"\s*:\s*"([^"\\]{1,120})"/g;
  let m;
  while ((m = re.exec(postData)) !== null && ops.length < 20) {
    if (!seen.has(m[1])) {
      seen.add(m[1]);
      ops.push(m[1]);
    }
  }
  return ops;
}

function decodeBase64UrlToUtf8(b64) {
  if (!b64 || typeof globalThis.atob !== 'function') return '';
  let normalized = String(b64).trim().replace(/-/g, '+').replace(/_/g, '/');
  while (normalized.length % 4 !== 0) normalized += '=';
  try {
    const bin = globalThis.atob(normalized);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    if (TEXT_DECODER) return TEXT_DECODER.decode(bytes);
    return bin;
  } catch {
    return '';
  }
}

function tryParseStructuredToken(raw) {
  if (!raw || raw.length < 32) return null;
  if (raw.startsWith('eyJ') && raw.split('.').length === 3) {
    const parts = raw.split('.');
    try {
      const headerStr = decodeBase64UrlToUtf8(parts[0]);
      const payloadStr = decodeBase64UrlToUtf8(parts[1]);
      if (!headerStr.startsWith('{') || !payloadStr.startsWith('{')) return null;
      return {
        tokenType: 'jwt',
        decoded: {
          header: JSON.parse(headerStr),
          payload: JSON.parse(payloadStr),
        },
      };
    } catch {
      return null;
    }
  }

  if (!BASE64_BLOB_RE.test(raw)) return null;
  const decodedStr = decodeBase64UrlToUtf8(raw);
  if (!decodedStr || /[\x00-\x08\x0e-\x1f]{3,}/.test(decodedStr.slice(0, 256))) return null;
  const trimmed = decodedStr.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return {
        tokenType: 'base64_json',
        decoded: JSON.parse(trimmed),
      };
    } catch {
      return null;
    }
  }
  if (/^(?:<\?xml\b|<VAST\b)/i.test(trimmed)) {
    return {
      tokenType: 'base64_xml',
      decoded: truncateString(trimmed, 4000),
    };
  }
  return null;
}

/**
 * Extract and decode JWTs and Base64 JSON/XML payloads embedded in URLs, POST bodies, and manifests.
 * @param {{ requests?: object[], bodiesByHash?: Map<string, object>, bodyFileByHash?: Map<string, string> }} params
 */
export function extractDecodedTokens({
  requests = [],
  bodiesByHash = new Map(),
  bodyFileByHash = new Map(),
} = {}) {
  const dedup = new Map();

  const recordToken = (rawToken, meta) => {
    if (!rawToken || dedup.size >= 200) return false;
    const dedupKey = `${meta.field || ''}\0${rawToken.slice(0, 120)}`;
    const existing = dedup.get(dedupKey);
    if (existing) {
      existing.count += 1;
      return true;
    }
    const parsed = tryParseStructuredToken(rawToken);
    if (!parsed) return false;
    dedup.set(dedupKey, {
      sourceKind: meta.sourceKind,
      sourceUrl: truncateString(meta.sourceUrl || '', 220),
      bodyFile: meta.bodyFile || null,
      field: meta.field || '',
      tokenType: parsed.tokenType,
      count: 1,
      decoded: parsed.decoded,
    });
    return true;
  };

  const scannedHashes = new Set();
  for (const req of requests) {
    if (!req?.url || !/^https?:\/\//i.test(req.url)) continue;
    const bodyFile = req.bodyHash ? (bodyFileByHash.get(req.bodyHash) || null) : null;

    // 1. Scan URL query params for JWTs or base64 JSON/XML blobs
    try {
      const u = new URL(req.url);
      for (const [param, val] of u.searchParams.entries()) {
        if (val.length >= 32) {
          recordToken(val, { sourceKind: 'query_param', sourceUrl: req.url, bodyFile, field: param });
        }
      }
    } catch {}

    // 2. Scan inline JWTs anywhere in URL or POST body
    const urlJwts = req.url.match(JWT_RE);
    if (urlJwts) {
      for (const tok of urlJwts) {
        recordToken(tok, { sourceKind: 'url', sourceUrl: req.url, bodyFile, field: 'url' });
      }
    }
    if (typeof req.postData === 'string' && req.postData.includes('eyJ')) {
      const postJwts = req.postData.slice(0, 32768).match(JWT_RE);
      if (postJwts) {
        for (const tok of postJwts) {
          recordToken(tok, { sourceKind: 'post_body', sourceUrl: req.url, bodyFile, field: 'postData' });
        }
      }
    }

    // 3. Scan manifest response bodies for DATERANGE / SESSION-DATA embedded JWTs & base64 JSON
    if (req.bodyHash && !scannedHashes.has(req.bodyHash) && isMediaOrManifestRequest(req)) {
      scannedHashes.add(req.bodyHash);
      const body = bodiesByHash.get(req.bodyHash);
      const text = typeof body?.content === 'string' ? body.content : '';
      if (!text) continue;
      for (const line of text.split(/\r?\n/)) {
        if (!line.startsWith('#EXT-X-DATERANGE:') && !line.startsWith('#EXT-X-SESSION-DATA:')) {
          continue;
        }
        const attrRe = /([A-Z0-9-]+)="([A-Za-z0-9+/_.-]{32,}={0,2})"/g;
        let am;
        while ((am = attrRe.exec(line)) !== null) {
          recordToken(am[2], {
            sourceKind: 'manifest_attr',
            sourceUrl: req.url,
            bodyFile,
            field: am[1],
          });
        }
      }
    }
  }

  return Array.from(dedup.values());
}

/**
 * Identify manifest bodyFile paths containing SSAI stitched ads or MAF display ads.
 */
export function findSsaiAdManifestFiles({ requests = [], bodiesByHash = new Map(), bodyFileByHash = new Map() } = {}) {
  const adFiles = new Set();
  const checkedHashes = new Set();
  for (const req of requests) {
    if (!req?.bodyHash || checkedHashes.has(req.bodyHash) || !isMediaOrManifestRequest(req)) continue;
    checkedHashes.add(req.bodyHash);
    const bf = bodyFileByHash.get(req.bodyHash);
    if (!bf) continue;
    const body = bodiesByHash.get(req.bodyHash);
    const text = typeof body?.content === 'string' ? body.content : '';
    if (!text) continue;
    if (/(?:twitch-stitched-ad|stitched-ad|twitch-maf-ad|X-TTV-MAF-AD|EXT-X-CUE-OUT|SCTE35-OUT|<EventStream\b)/i.test(text)) {
      adFiles.add(bf);
    }
  }
  return Array.from(adFiles).slice(0, 30);
}

/**
 * Build a unified, low-noise chronological timeline merging navigations, child targets,
 * high-signal network requests, JS hooks, DOM overlay inserts, and errors/audits.
 */
export function buildTimelineEvents({
  session = null,
  requests = [],
  events = [],
  bodyFileByHash = new Map(),
  ssaiAdManifestSet = new Set(),
} = {}) {
  const timeline = [];
  const baseTs = session?.startedAt || 0;

  for (const nav of session?.topNavigations || []) {
    timeline.push({
      ts: nav.timestamp || baseTs,
      kind: 'nav',
      fromHost: nav.fromHost || '',
      toHost: nav.toHost || '',
      toUrl: truncateString(nav.toUrl || '', 240),
    });
  }

  for (const t of mergeChildTargetEvents(events)) {
    timeline.push({
      ts: t.timestamp || baseTs,
      kind: 'target',
      action: t.action || 'attached',
      targetType: t.targetType || 'other',
      childSessionId: t.childSessionId || '',
      url: truncateString(t.url || '', 240),
    });
  }

  const seenManifestHosts = new Set();
  for (const req of requests) {
    if (!req?.url || !/^https?:\/\//i.test(req.url)) continue;
    const blockedOrFailed = Boolean(req.failed);
    const hasRedirects = Array.isArray(req.redirectChain) && req.redirectChain.length > 0;
    const isAd = (req.tags || []).includes('ad/tracker-keyword');
    const bodyFile = req.bodyHash ? (bodyFileByHash.get(req.bodyHash) || null) : null;
    const isAdManifest = Boolean(bodyFile && ssaiAdManifestSet.has(bodyFile));

    if (!blockedOrFailed && !hasRedirects && !isAd && !isAdManifest) {
      if (STATIC_ASSET_TYPES.has(req.resourceType)) continue;
      if (SEGMENT_CHUNK_RE.test(req.url)) continue;
      if ((req.tags || []).includes('manifest')) {
        const mh = getHostname(req.url);
        if (seenManifestHosts.has(mh)) continue;
        seenManifestHosts.add(mh);
      }
    }

    const ts = req.wallTime ? Math.round(req.wallTime * 1000) : (req.timestamp || baseTs);
    const gqlOps = extractGqlOperationNames(req.postData);
    const caller = extractCallerScriptFromStack(req.initiator?.stack) || req.initiator?.url || '';
    timeline.push({
      ts,
      kind: 'req',
      method: req.method || 'GET',
      status: req.status ?? null,
      ...(blockedOrFailed ? { failed: true, errorText: req.errorText || null } : {}),
      type: req.resourceType || 'Other',
      url: truncateString(req.url, 260),
      ...(bodyFile ? { bodyFile } : {}),
      ...(gqlOps.length > 0 ? { gqlOps } : {}),
      ...(caller ? { initiator: truncateString(caller, 180) } : {}),
    });
  }

  const seenAudits = new Set();
  for (const ev of events) {
    if (!ev || ev.kind === 'target') continue;
    if (ev.kind === 'audit') {
      const auditKey = `${ev.code || ''}\0${ev.summary || ''}`;
      if (seenAudits.has(auditKey)) continue;
      seenAudits.add(auditKey);
      timeline.push({
        ts: ev.timestamp || baseTs,
        kind: 'audit',
        code: ev.code || 'Issue',
        summary: truncateString(ev.summary || '', 200),
      });
      continue;
    }

    if (ev.kind === 'exception' || (ev.kind === 'console' && ev.level === 'error')) {
      timeline.push({
        ts: ev.timestamp || baseTs,
        kind: ev.kind,
        text: truncateString(ev.text || '', 220),
      });
      continue;
    }

    if (ev.kind === 'hook' || ev.kind === 'mutation') {
      const caller = extractCallerScriptFromStack(ev.data?.stack) || '';
      timeline.push({
        ts: ev.timestamp || baseTs,
        kind: ev.kind,
        hookType: ev.hookType || 'hook',
        ...(ev.data?.api ? { api: ev.data.api } : {}),
        ...(ev.data?.url ? { url: truncateString(ev.data.url, 200) } : {}),
        ...(ev.data?.blobFile ? { blobFile: ev.data.blobFile } : {}),
        ...(caller ? { caller: truncateString(caller, 180) } : {}),
      });
    }
  }

  timeline.sort((a, b) => (a.ts || 0) - (b.ts || 0));
  return timeline.slice(0, 2500);
}

const HIGH_PRIORITY_BLOCKED_TYPES = new Set(['Script', 'Fetch', 'XHR', 'Document']);

function isWrapperUrl(url) {
  const s = String(url || '');
  return !s || s.startsWith('chrome-extension://') || s.startsWith('__devtools_re_collector_internal__');
}

function formatInitiatorFrame(frame) {
  if (!frame?.url) return '';
  const hasLine = typeof frame.lineNumber === 'number' && Number.isFinite(frame.lineNumber);
  const hasCol = typeof frame.columnNumber === 'number' && Number.isFinite(frame.columnNumber);
  if (!hasLine) return frame.url;
  return `${frame.url}:${frame.lineNumber}${hasCol ? `:${frame.columnNumber}` : ''}`;
}

function pickBestBlockedInitiator(req) {
  const init = req?.initiator;
  if (!init) return 'other';
  const stack = Array.isArray(init.stack) ? init.stack : [];
  for (const frame of stack) {
    if (frame?.url && !isWrapperUrl(frame.url)) return formatInitiatorFrame(frame);
  }
  if (init.url && !isWrapperUrl(init.url)) {
    return formatInitiatorFrame(init);
  }
  for (const frame of stack) {
    if (frame?.url && !String(frame.url).startsWith('__devtools_re_collector_internal__')) {
      return formatInitiatorFrame(frame);
    }
  }
  if (init.url && !String(init.url).startsWith('__devtools_re_collector_internal__')) {
    return formatInitiatorFrame(init);
  }
  return init.type || 'other';
}

function buildBlockedRequestsHighlights(requests) {
  const dedup = new Map();
  for (const r of requests || []) {
    if (!r?.failed) continue;
    const errorText = String(r.errorText || r.blockedReason || '');
    const isClientBlocked =
      Boolean(r.blockedReason) || /ERR_BLOCKED_BY_CLIENT|ERR_BLOCKED_BY_RESPONSE/i.test(errorText);
    const isAborted = /ERR_ABORTED/i.test(errorText);
    if (!isClientBlocked && isAborted) continue;

    const method = r.method || 'GET';
    const url = truncateString(r.url || '', 260);
    const resourceType = r.resourceType || 'Other';
    const initiator = pickBestBlockedInitiator(r);
    const key = `${method}\0${url}\0${errorText}\0${initiator}`;
    const existing = dedup.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      dedup.set(key, {
        url,
        method,
        resourceType,
        errorText,
        initiator,
        count: 1,
        _isClientBlocked: isClientBlocked ? 1 : 0,
        _typeRank: HIGH_PRIORITY_BLOCKED_TYPES.has(resourceType)
          ? 2
          : STATIC_ASSET_TYPES.has(resourceType) || resourceType === 'Media'
            ? 0
            : 1,
      });
    }
  }

  return Array.from(dedup.values())
    .sort(
      (a, b) =>
        b._isClientBlocked - a._isClientBlocked ||
        b._typeRank - a._typeRank ||
        b.count - a.count,
    )
    .slice(0, 25)
    .map(({ _isClientBlocked, _typeRank, ...entry }) => entry);
}

function unpackedExtRank(filePath) {
  const f = String(filePath || '').toLowerCase();
  if (f.endsWith('.js')) return 2;
  if (f.endsWith('.html')) return 1;
  return 0;
}

function summarizeUnpackedBlobs(unpackedBlobFiles) {
  const byApi = {};
  for (const entry of unpackedBlobFiles || []) {
    const api = entry?.api || 'unpack';
    byApi[api] = (byApi[api] || 0) + 1;
  }
  const top = [...(unpackedBlobFiles || [])]
    .sort(
      (a, b) =>
        unpackedExtRank(b.file) - unpackedExtRank(a.file) ||
        (b.length || 0) - (a.length || 0),
    )
    .slice(0, 5)
    .map((e) => ({
      file: e.file,
      api: e.api,
      length: e.length,
      truncated: Boolean(e.truncated),
      ...(e.caller ? { caller: e.caller } : {}),
    }));
  return { unpackedBlobsByApi: byApi, topUnpackedBlobs: top };
}

/**
 * Build root INDEX.json summarizing every bundle file, byte/line counts,
 * collection counts, and direct pointers to high-signal findings.
 */
export function buildAgentIndex({
  session = null,
  requests = [],
  files = new Map(),
  killTree = null,
  privacyIntel = null,
  ssaiAdManifestFiles = [],
  unpackedBlobFiles = [],
} = {}) {
  const structuredFiles = [];
  const collections = {
    bodies: { dir: 'network/bodies', count: 0, totalBytes: 0 },
    scripts: { dir: 'scripts', count: 0, totalBytes: 0 },
    unpackedBlobs: { dir: 'runtime/unpacked-blobs', count: 0, totalBytes: 0 },
  };

  for (const [path, content] of files.entries()) {
    let bytes = 0;
    let lines = null;
    if (typeof content === 'string') {
      bytes = TEXT_ENCODER.encode(content).byteLength;
      if (path.endsWith('.jsonl') || path.endsWith('.md') || path.endsWith('.txt')) {
        lines = content ? content.split('\n').filter((l) => l.length > 0).length : 0;
      }
    } else if (content instanceof Uint8Array) {
      bytes = content.byteLength;
    }

    if (path.startsWith('network/bodies/')) {
      collections.bodies.count += 1;
      collections.bodies.totalBytes += bytes;
    } else if (path.startsWith('scripts/') && path !== 'scripts/index.json') {
      collections.scripts.count += 1;
      collections.scripts.totalBytes += bytes;
    } else if (path.startsWith('runtime/unpacked-blobs/')) {
      collections.unpackedBlobs.count += 1;
      collections.unpackedBlobs.totalBytes += bytes;
    } else {
      structuredFiles.push({
        path,
        bytes,
        ...(lines !== null ? { lines } : {}),
      });
    }
  }

  structuredFiles.sort((a, b) => a.path.localeCompare(b.path));
  const durationMs =
    session?.endedAt && session?.startedAt ? Math.max(0, session.endedAt - session.startedAt) : 0;
  const blockedRequests = buildBlockedRequestsHighlights(requests);
  const { unpackedBlobsByApi, topUnpackedBlobs } = summarizeUnpackedBlobs(unpackedBlobFiles);

  return {
    schemaVersion: 1,
    session: {
      id: session?.id || '',
      hostname: session?.initialHostname || session?.hostname || 'unknown-host',
      url: session?.url || '',
      initialUrl: session?.initialUrl || session?.url || '',
      ...(session?.finalUrl ? { finalUrl: session.finalUrl } : {}),
      status: session?.status || 'unknown',
      sanitized: Boolean(session?.sanitized),
      durationMs,
    },
    quickStart: {
      humanReport: 'summary.md',
      generatedRules: 'filters/suggested-rules.txt',
      rootLoaders: 'network/kill-tree.json',
      privacyAndSsaiIntel: 'runtime/privacy-intel.json',
      chronologicalTimeline: 'runtime/timeline.jsonl',
      decodedTokens: files.has('runtime/decoded-tokens.jsonl') ? 'runtime/decoded-tokens.jsonl' : null,
      enrichedRequests: 'network/requests.jsonl',
      scriptIndex: 'scripts/index.json',
    },
    files: structuredFiles,
    collections,
    highlights: {
      blockedRequests,
      ssaiAdManifestFiles,
      unpackedBlobsByApi,
      unpackedBlobFiles: topUnpackedBlobs,
      topKillTreeRoots: (killTree?.roots || []).slice(0, 8).map((r) => ({
        scriptUrl: r.scriptUrl,
        safeToBlockHint: r.safeToBlockHint,
        adOrBlockedRequests: r.adOrBlockedRequests,
        totalDownstreamRequests: r.totalDownstreamRequests,
      })),
      topDgaHosts: (privacyIntel?.dgaDomains || []).slice(0, 15).map((d) => d.host),
      firstPartyAdProxies: (privacyIntel?.firstPartyAdProxies || []).map((p) => `${p.host}${p.prefix} (${p.count}x)`),
      topNavigations: session?.topNavigations || [],
    },
  };
}

/**
 * Generate a short root README.md pointing humans and AI agents straight to INDEX.json.
 */
export function buildBundleReadme({ session = null, sanitized = false } = {}) {
  const host = session?.initialHostname || session?.hostname || 'unknown-host';
  const lines = [
    `# Capture Bundle: ${host}`,
    '',
    'Start with `INDEX.json`.',
    '',
    'It maps every file in this bundle with byte/line counts, collection totals, and direct pointers to high-signal findings.',
  ];
  if (sanitized) {
    lines.push('');
    lines.push('This export is **sanitized for sharing** (cookies, auth headers, storage values, JWTs/JWEs, emails, extension IDs, sensitive query params, audit URLs, and screenshot redacted).');
  }
  lines.push(
    '',
    '## Key Entry Points',
    '- `INDEX.json` - Machine-readable manifest and quick-start index',
    '- `summary.md` - Human-readable RE and ad-block report',
    '- `filters/suggested-rules.txt` - Generated 4-tier uBlock Origin / AdGuard filter rules',
    '- `network/kill-tree.json` - Root-cause script dependency graph',
    '- `runtime/privacy-intel.json` - Fingerprinting, tracking, DGA, and SSAI intelligence',
    '- `runtime/timeline.jsonl` - Unified chronological event timeline',
    '- `network/requests.jsonl` - Enriched per-request index with `bodyFile`, `gqlOps`, and `setCookies`',
    '',
  );
  return lines.join('\n');
}
