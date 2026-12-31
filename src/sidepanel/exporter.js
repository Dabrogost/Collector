import { zipSync, strToU8 } from 'fflate';
import {
  sanitizeHostname,
  sanitizeFilename,
  sanitizePathSegment,
  sanitizeRunLabel,
  formatSessionTimestamp,
  mergeChildTargetEvents,
  truncateString,
} from '../shared/util.js';
import { inferExtension } from '../shared/classify.js';
import { buildHar } from '../shared/har.js';
import { generateSummaryMarkdown } from '../shared/summary.js';
import {
  analyzePrivacyAndTracking,
  parseSetCookieEntries,
  extractCallerScriptFromStack,
} from '../shared/privacy-intel.js';
import { buildKillTree } from '../shared/kill-tree.js';
import { generateSuggestedFilters } from '../shared/filter-gen.js';
import { sanitizeBundleInput } from '../shared/sanitizer.js';
import { buildSessionDiff, renderSessionDiffMarkdown } from '../shared/session-diff.js';
import {
  fnv64Hex,
  inferUnpackedExtension,
  extractGqlOperationNames,
  extractDecodedTokens,
  findSsaiAdManifestFiles,
  buildTimelineEvents,
  buildAgentIndex,
  buildBundleReadme,
} from '../shared/agent-index.js';
import { loadFullSessionData, getSetting, setSetting, deleteSetting } from '../shared/db.js';

const EXPORT_DIR_SETTING_KEY = 'exportDirHandle';

function deriveScriptSafeName(script) {
  const rawUrl = script?.url || '';
  if (!rawUrl) return 'eval';
  if (rawUrl.startsWith('blob:')) return 'blob';
  if (/^VM\d+/.test(rawUrl)) return sanitizeFilename(rawUrl, 32);
  try {
    const parsed = new URL(rawUrl);
    const seg = parsed.pathname.split('/').filter(Boolean).pop() || 'index';
    return sanitizeFilename(seg, 40).replace(/\.js$/i, '') || 'script';
  } catch {
    return sanitizeFilename(rawUrl, 36).replace(/\.js$/i, '') || 'script';
  }
}

/**
 * Pure bundle builder returning relative paths -> string | Uint8Array matching SPEC.md layout.
 * @param {{ session: object, requests?: object[], bodiesByHash?: Map<string, object>, scripts?: object[], events?: object[], initialHtml?: object | null, latestSnapshot?: object | null, sanitize?: boolean }} data
 */
export function buildBundleFiles({
  session,
  requests = [],
  bodiesByHash = new Map(),
  scripts = [],
  events = [],
  initialHtml = null,
  latestSnapshot = null,
  sanitize = false,
}) {
  let effSession = session;
  let effRequests = requests;
  let effBodies = bodiesByHash;
  let effScripts = scripts;
  let effEvents = events;
  let effInitialHtml = initialHtml;
  let effSnapshot = latestSnapshot;
  let redactedIdExfiltration = null;

  if (sanitize) {
    const rawPrivacyIntel = analyzePrivacyAndTracking({
      session,
      requests,
      scripts,
      events,
      latestSnapshot,
      bodiesByHash,
    });
    const sanitized = sanitizeBundleInput({
      session,
      requests,
      bodiesByHash,
      scripts,
      events,
      initialHtml,
      latestSnapshot,
      idExfiltration: rawPrivacyIntel.idExfiltration,
    });
    effSession = sanitized.session;
    effRequests = sanitized.requests;
    effBodies = sanitized.bodiesByHash;
    effScripts = sanitized.scripts;
    effEvents = sanitized.events;
    effInitialHtml = sanitized.initialHtml;
    effSnapshot = sanitized.latestSnapshot;
    redactedIdExfiltration = sanitized.idExfiltration;
  }

  const effectiveHostname = effSession?.initialHostname || effSession?.hostname || 'unknown-host';
  const hostnameSegment = sanitizeHostname(effectiveHostname);
  const baseTimestamp = sanitizePathSegment(
    formatSessionTimestamp(effSession?.startedAt || Date.now()),
  );
  const labelSegment = sanitizeRunLabel(effSession?.label || effSession?.options?.runLabel || '');
  const timestampSegment = [baseTimestamp, labelSegment || null, sanitize ? 'sanitized' : null]
    .filter(Boolean)
    .join('_');
  const rootFolderName = `${hostnameSegment}/${timestampSegment}`;

  const files = new Map();

  // Extract full runtime-unpacked payloads into deduplicated files and keep lightweight event records
  const writtenUnpackedBlobs = new Map();
  const unpackedBlobFiles = [];
  const sanitizedEvents = effEvents.map((ev) => {
    if (ev?.kind === 'hook' && typeof ev.data?.fullText === 'string' && ev.data.fullText.length > 0) {
      const hex = fnv64Hex(ev.data.fullText);
      const ext = inferUnpackedExtension(ev.data.fullText);
      let blobPath = `runtime/unpacked-blobs/${hex.slice(0, 12)}.${ext}`;
      if (writtenUnpackedBlobs.has(blobPath) && writtenUnpackedBlobs.get(blobPath) !== ev.data.fullText) {
        blobPath = `runtime/unpacked-blobs/${hex}.${ext}`;
      }
      if (!writtenUnpackedBlobs.has(blobPath)) {
        writtenUnpackedBlobs.set(blobPath, ev.data.fullText);
        files.set(blobPath, ev.data.fullText);
        unpackedBlobFiles.push({
          file: blobPath,
          api: ev.data?.api || ev.hookType || 'unpack',
          length: ev.data.fullText.length,
          truncated: Boolean(ev.data.fullTruncated),
          ...(ev.data?.stack ? { caller: extractCallerScriptFromStack(ev.data.stack) || '' } : {}),
        });
      }
      const { fullText, fullTruncated, ...restData } = ev.data;
      return { ...ev, data: { ...restData, blobFile: blobPath } };
    }
    return ev;
  });

  const wsEvents = sanitizedEvents.filter((e) => e.kind === 'ws' || e.kind === 'sse');
  const auditEvents = sanitizedEvents.filter((e) => e.kind === 'audit');
  const unpackedEvents = sanitizedEvents.filter(
    (e) => e.kind === 'hook' && (String(e.hookType || '').startsWith('unpack_') || e.hookType === 'worker_spawn'),
  );
  const targetEvents = mergeChildTargetEvents(sanitizedEvents);
  const hasScreenshot = Boolean(
    effSnapshot?.screenshotHash && effBodies.get(effSnapshot.screenshotHash),
  );
  const privacyIntel = analyzePrivacyAndTracking({
    session: effSession,
    requests: effRequests,
    scripts: effScripts,
    events: sanitizedEvents,
    latestSnapshot: effSnapshot,
    bodiesByHash: effBodies,
  });
  if (redactedIdExfiltration !== null) {
    privacyIntel.idExfiltration = redactedIdExfiltration;
  }
  const killTree = buildKillTree({
    session: effSession,
    requests: effRequests,
    scripts: effScripts,
    events: sanitizedEvents,
    privacyIntel,
  });
  const suggestedRules = generateSuggestedFilters({
    session: effSession,
    requests: effRequests,
    scripts: effScripts,
    events: sanitizedEvents,
    latestSnapshot: effSnapshot,
    privacyIntel,
    killTree,
  });
  const trackingPixelsCount =
    (privacyIntel.domTracking?.pixels?.length || 0) +
    (privacyIntel.domTracking?.hiddenIframes?.length || 0);

  const sortedRequests = [...effRequests].sort(
    (a, b) => (a.wallTime || a.timestamp || 0) - (b.wallTime || b.timestamp || 0),
  );

  // Materialize network/bodies/* map first so requests.jsonl, decoded-tokens.jsonl, and timeline.jsonl can link exact bodyFile paths
  const writtenBodyFiles = new Map(); // filename -> full hash (collision guard)
  const bodyFileByHash = new Map(); // fullHash -> 'network/bodies/<filename>'
  for (const req of sortedRequests) {
    if (!req.bodyHash) continue;
    const body = effBodies.get(req.bodyHash);
    if (!body) continue;
    if (!bodyFileByHash.has(req.bodyHash)) {
      const ext = sanitizePathSegment(body.ext || inferExtension(req.mimeType, req.url), 10);
      const prefix = req.bodyHash.slice(0, 12);
      let filename = `${prefix}.${ext}`;
      if (writtenBodyFiles.has(filename) && writtenBodyFiles.get(filename) !== req.bodyHash) {
        filename = `${req.bodyHash.slice(0, 20)}.${ext}`;
      }
      writtenBodyFiles.set(filename, req.bodyHash);
      const relPath = `network/bodies/${filename}`;
      bodyFileByHash.set(req.bodyHash, relPath);
      files.set(relPath, body.content);
    }
  }

  const decodedTokens = extractDecodedTokens({
    requests: sortedRequests,
    bodiesByHash: effBodies,
    bodyFileByHash,
  });
  const ssaiAdManifestFiles = findSsaiAdManifestFiles({
    requests: sortedRequests,
    bodiesByHash: effBodies,
    bodyFileByHash,
  });
  const timelineEvents = buildTimelineEvents({
    session: effSession,
    requests: sortedRequests,
    events: sanitizedEvents,
    bodyFileByHash,
    ssaiAdManifestSet: new Set(ssaiAdManifestFiles),
  });

  // 1. meta.json
  const meta = {
    id: effSession?.id || '',
    url: effSession?.url || '',
    title: effSession?.title || '',
    hostname: effectiveHostname,
    ...(labelSegment ? { label: labelSegment } : {}),
    initialUrl: effSession?.initialUrl || effSession?.url || '',
    ...(effSession?.finalUrl && effSession.finalUrl !== (effSession?.initialUrl || effSession?.url)
      ? { finalUrl: effSession.finalUrl, finalHostname: effSession.finalHostname || '' }
      : {}),
    ...(Array.isArray(effSession?.topNavigations) && effSession.topNavigations.length > 0
      ? { topNavigations: effSession.topNavigations }
      : {}),
    startedAt: effSession?.startedAt || null,
    startedAtIso: effSession?.startedAt ? new Date(effSession.startedAt).toISOString() : null,
    endedAt: effSession?.endedAt || null,
    endedAtIso: effSession?.endedAt ? new Date(effSession.endedAt).toISOString() : null,
    status: effSession?.status || 'unknown',
    detachReason: effSession?.detachReason || null,
    sanitized: Boolean(sanitize),
    viewport: effSnapshot?.viewport || effSession?.viewport || null,
    userAgent: effSession?.userAgent || '',
    options: effSession?.options || {},
    counts: {
      requests: effRequests.length,
      thirdPartyRequests: effRequests.filter((r) => r.isThirdParty).length,
      bodies: effRequests.filter((r) => Boolean(r.bodyHash)).length,
      scripts: effScripts.length,
      consoleEvents: effEvents.filter((e) => e.kind === 'console' || e.kind === 'exception').length,
      mutationEvents: effEvents.filter((e) => e.kind === 'mutation' || e.kind === 'hook').length,
      wsEvents: wsEvents.length,
      childTargets: targetEvents.length,
      auditEvents: auditEvents.length,
      fingerprintEvents: privacyIntel.fingerprinting?.totalCalls ?? 0,
      iframeFingerprintEvents: privacyIntel.fingerprinting?.iframeCalls ?? 0,
      cnameSuspects: privacyIntel.cnameAndInfra?.suspects?.length ?? 0,
      dgaDomains: privacyIntel.dgaDomains?.length ?? 0,
      firstPartyAdProxies: privacyIntel.firstPartyAdProxies?.length ?? 0,
      ssaiAdMarkers:
        (privacyIntel.ssaiManifests?.stitchedAdCount ?? 0) +
        (privacyIntel.ssaiManifests?.mafDisplayAdCount ?? 0),
      unpackedPayloads: privacyIntel.unpackedPayloads?.length ?? 0,
      unpackedBlobs: unpackedBlobFiles.length,
      decodedTokens: decodedTokens.length,
      timelineEvents: timelineEvents.length,
      killTreeRoots: killTree.roots?.length ?? 0,
      idExfiltrations: privacyIntel.idExfiltration?.length ?? 0,
      trackingPixels: trackingPixelsCount,
      hasScreenshot,
      snapshots: effSession?.counts?.snapshots ?? (effSnapshot ? 1 : 0),
    },
  };
  files.set('meta.json', JSON.stringify(meta, null, 2));

  // 2. summary.md
  files.set(
    'summary.md',
    generateSummaryMarkdown({
      session: effSession,
      requests: effRequests,
      scripts: effScripts,
      events: sanitizedEvents,
      latestSnapshot: effSnapshot,
      bodiesByHash: effBodies,
      privacyIntel,
      killTree,
    }),
  );

  // 3. dom/*
  files.set(
    'dom/initial.html',
    effInitialHtml?.html ||
      '<!-- Initial document HTML was not captured via network navigation. Use "Reload & Record" to capture from byte 0. -->\n',
  );
  files.set(
    'dom/rendered.html',
    effSnapshot?.renderedHtml ||
      '<!-- Rendered DOM HTML was not captured. Take a DOM snapshot or stop a recording to capture rendered HTML. -->\n',
  );
  files.set('dom/cdp-tree.json', JSON.stringify(effSnapshot?.cdpTree ?? null));
  files.set('dom/overlays.json', JSON.stringify(effSnapshot?.overlays ?? { candidates: [] }, null, 2));

  const mutationAndHookEvents = sanitizedEvents.filter((e) => e.kind === 'mutation' || e.kind === 'hook');
  if (effSession?.options?.mainHooks || mutationAndHookEvents.length > 0) {
    const jsonl = mutationAndHookEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('dom/mutations.jsonl', jsonl ? `${jsonl}\n` : '');
  }

  if (hasScreenshot) {
    const shotBody = effBodies.get(effSnapshot.screenshotHash);
    const shotExt = sanitizePathSegment(effSnapshot.screenshotExt || shotBody.ext || 'webp', 8);
    files.set(`dom/screenshot.${shotExt}`, shotBody.content);
  }

  // 4. network/*
  const har = buildHar({ session: effSession, requests: effRequests, bodiesByHash: effBodies });
  files.set('network/requests.har', JSON.stringify(har, null, 2));

  const requestsJsonl = sortedRequests
    .map((r) => {
      const mergedHeaders = { ...(r.responseHeaders || {}), ...(r.responseHeadersExtra || {}) };
      const setCookies = parseSetCookieEntries(mergedHeaders).map((c) => c.name);
      const gqlOps = extractGqlOperationNames(r.postData);
      const reqBodyPreview =
        typeof r.postData === 'string' && r.postData.length > 0 ? truncateString(r.postData, 2048) : '';
      return JSON.stringify({
        id: r.requestId || r.key || '',
        ts: r.wallTime ? Math.round(r.wallTime * 1000) : (r.timestamp ?? null),
        url: r.url || '',
        method: r.method || 'GET',
        status: r.status ?? null,
        failed: Boolean(r.failed),
        errorText: r.errorText || null,
        blockedReason: r.blockedReason || null,
        resourceType: r.resourceType || 'Other',
        mime: r.mimeType || '',
        isThirdParty: Boolean(r.isThirdParty),
        tags: Array.isArray(r.tags) ? r.tags : [],
        initiatorStack: r.initiator?.stack || [],
        bodyHash: r.bodyHash || null,
        bodyFile: r.bodyHash ? (bodyFileByHash.get(r.bodyHash) || null) : null,
        hasPostData: Boolean(r.hasPostData || r.postData),
        postDataSize: r.postData ? r.postData.length : 0,
        ...(reqBodyPreview ? { reqBodyPreview } : {}),
        ...(gqlOps.length > 0 ? { gqlOps } : {}),
        ...(setCookies.length > 0 ? { setCookies } : {}),
        targetSessionId: r.targetSessionId || null,
        remoteIPAddress: r.remoteIPAddress || '',
        securitySubject: r.securityDetails?.subjectName || null,
        redirectChainLength: Array.isArray(r.redirectChain) ? r.redirectChain.length : 0,
      });
    })
    .join('\n');
  files.set('network/requests.jsonl', requestsJsonl ? `${requestsJsonl}\n` : '');

  if (wsEvents.length > 0) {
    const wsJsonl = wsEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('network/websockets.jsonl', `${wsJsonl}\n`);
  }
  files.set('network/kill-tree.json', JSON.stringify(killTree, null, 2));
  files.set('filters/suggested-rules.txt', suggestedRules);

  // 5. scripts/*
  const scriptFileByHash = new Map();
  const usedScriptFilenames = new Set();
  const scriptIndex = [];

  for (const sc of effScripts) {
    let filename = scriptFileByHash.get(sc.hash);
    if (!filename) {
      const prefix = (sc.hash || '000000000000').slice(0, 12);
      const base = deriveScriptSafeName(sc);
      const suffix = sc.isInline ? '_inline' : '';
      let candidate = `${prefix}_${base}${suffix}.js`;
      if (usedScriptFilenames.has(candidate)) {
        candidate = `${(sc.hash || prefix).slice(0, 20)}_${base}${suffix}.js`;
      }
      usedScriptFilenames.add(candidate);
      filename = candidate;
      scriptFileByHash.set(sc.hash, filename);

      const body = sc.hash ? effBodies.get(sc.hash) : null;
      if (body && body.content !== undefined) {
        files.set(`scripts/${filename}`, body.content);
      }
    }

    scriptIndex.push({
      scriptId: sc.scriptId,
      url: sc.url || '',
      hash: sc.hash || '',
      file: `scripts/${filename}`,
      isInline: Boolean(sc.isInline),
      isEval: Boolean(sc.isEval),
      isBlob: Boolean(sc.isBlob),
      length: sc.length ?? 0,
      executionContextId: sc.executionContextId ?? null,
      sourceMapURL: sc.sourceMapURL || '',
      obfuscationScore: sc.obfuscationScore ?? 0,
      obfuscationSignals: Array.isArray(sc.obfuscationSignals) ? sc.obfuscationSignals : [],
      targetSessionId: sc.targetSessionId || null,
    });
  }
  files.set('scripts/index.json', JSON.stringify(scriptIndex, null, 2));

  // 6. runtime/*
  const consoleEvents = sanitizedEvents.filter((e) => e.kind === 'console' || e.kind === 'exception');
  const consoleJsonl = consoleEvents.map((e) => JSON.stringify(e)).join('\n');
  files.set('runtime/console.jsonl', consoleJsonl ? `${consoleJsonl}\n` : '');
  files.set('runtime/globals.json', JSON.stringify(effSnapshot?.globals ?? { count: 0, globals: [] }, null, 2));
  files.set(
    'runtime/storage.json',
    JSON.stringify(effSnapshot?.storage ?? { cookies: [], localStorage: {}, sessionStorage: {} }, null, 2),
  );
  if (targetEvents.length > 0) {
    files.set('runtime/targets.json', JSON.stringify(targetEvents, null, 2));
  }
  files.set('runtime/privacy-intel.json', JSON.stringify(privacyIntel, null, 2));
  if (effSnapshot?.adtech) {
    files.set('runtime/adtech.json', JSON.stringify(effSnapshot.adtech, null, 2));
  }
  if (auditEvents.length > 0) {
    const auditsJsonl = auditEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('runtime/audits.jsonl', `${auditsJsonl}\n`);
  }
  if (unpackedEvents.length > 0) {
    const unpackedJsonl = unpackedEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('runtime/unpacked.jsonl', `${unpackedJsonl}\n`);
  }
  if (decodedTokens.length > 0) {
    const tokensJsonl = decodedTokens.map((t) => JSON.stringify(t)).join('\n');
    files.set('runtime/decoded-tokens.jsonl', `${tokensJsonl}\n`);
  }
  if (timelineEvents.length > 0) {
    const timelineJsonl = timelineEvents.map((ev) => JSON.stringify(ev)).join('\n');
    files.set('runtime/timeline.jsonl', `${timelineJsonl}\n`);
  }

  // Root-level README.md pointing humans and agents straight to INDEX.json
  files.set('README.md', buildBundleReadme({ session: effSession, sanitized: Boolean(sanitize) }));

  // Root-level INDEX.json built last so exact byte/line counts cover every exported file
  const agentIndex = buildAgentIndex({
    session: effSession,
    requests: sortedRequests,
    files,
    killTree,
    privacyIntel,
    ssaiAdManifestFiles,
    unpackedBlobFiles,
  });
  files.set('INDEX.json', JSON.stringify(agentIndex, null, 2));

  return {
    rootFolderName,
    hostnameSegment,
    timestampSegment,
    files,
  };
}

export async function getSavedExportDirectory() {
  return getSetting(EXPORT_DIR_SETTING_KEY, null);
}

export async function pickExportDirectory() {
  if (typeof window.showDirectoryPicker !== 'function') {
    throw new Error('File System Access API (showDirectoryPicker) is unavailable in this browser.');
  }
  const handle = await window.showDirectoryPicker({
    id: 're-collector-export',
    mode: 'readwrite',
  });
  await setSetting(EXPORT_DIR_SETTING_KEY, handle);
  return handle;
}

export async function verifyDirectoryPermission(handle, requestIfNeeded = true) {
  if (!handle) return false;
  const opts = { mode: 'readwrite' };
  const current = await handle.queryPermission(opts);
  if (current === 'granted') return true;
  if (!requestIfNeeded) return false;
  const requested = await handle.requestPermission(opts);
  return requested === 'granted';
}

async function writeFileToDirHandle(dirHandle, fileName, data) {
  const fileHandle = await dirHandle.getFileHandle(fileName, { create: true });
  const writable = await fileHandle.createWritable();
  try {
    await writable.write(data);
  } finally {
    await writable.close();
  }
}

/**
 * Write a Map<relativePath, string | Uint8Array> into rootDirHandle using cached subdirectory
 * handles and a bounded concurrent worker pool, writing README.md and INDEX.json strictly last
 * as completion sentinels.
 */
export async function writeFilesToDirectory(
  rootDirHandle,
  files,
  { concurrency = 6, onProgress = null } = {},
) {
  const entries = Array.from(files.entries());
  const total = entries.length;
  if (total === 0) {
    onProgress?.({ written: 0, total: 0 });
    return;
  }

  // Split sentinel files so README.md and INDEX.json always land after every other file succeeds
  const mainEntries = [];
  const sentinelOrder = ['README.md', 'INDEX.json'];
  const sentinelMap = new Map();
  for (const entry of entries) {
    if (sentinelOrder.includes(entry[0])) {
      sentinelMap.set(entry[0], entry[1]);
    } else {
      mainEntries.push(entry);
    }
  }
  const sentinelEntries = sentinelOrder
    .filter((k) => sentinelMap.has(k))
    .map((k) => [k, sentinelMap.get(k)]);

  // Pre-resolve and cache every unique subdirectory handle in depth order before parallel writes
  const dirPaths = new Set();
  for (const [relPath] of entries) {
    const parts = relPath.split('/').filter(Boolean);
    for (let i = 1; i < parts.length; i += 1) {
      dirPaths.add(parts.slice(0, i).join('/'));
    }
  }
  const sortedDirPaths = Array.from(dirPaths).sort((a, b) => {
    const depthDiff = a.split('/').length - b.split('/').length;
    return depthDiff !== 0 ? depthDiff : a.localeCompare(b);
  });
  const dirCache = new Map([['', rootDirHandle]]);
  for (const dirPath of sortedDirPaths) {
    const parts = dirPath.split('/');
    const parentKey = parts.slice(0, -1).join('/');
    const parentHandle = dirCache.get(parentKey);
    const childHandle = await parentHandle.getDirectoryHandle(parts[parts.length - 1], {
      create: true,
    });
    dirCache.set(dirPath, childHandle);
  }

  let written = 0;
  onProgress?.({ written: 0, total });

  if (mainEntries.length > 0) {
    const poolSize = Math.min(Math.max(1, Math.floor(concurrency) || 1), mainEntries.length);
    let cursor = 0;
    let firstError = null;

    const worker = async () => {
      while (!firstError) {
        const idx = cursor;
        if (idx >= mainEntries.length) return;
        cursor += 1;
        const [relPath, content] = mainEntries[idx];
        const parts = relPath.split('/').filter(Boolean);
        const dirKey = parts.slice(0, -1).join('/');
        const fileName = parts[parts.length - 1];
        const dirHandle = dirCache.get(dirKey);
        try {
          await writeFileToDirHandle(dirHandle, fileName, content);
          written += 1;
          onProgress?.({ written, total, relPath });
        } catch (err) {
          if (!firstError) firstError = err;
          return;
        }
      }
    };

    const workers = [];
    for (let i = 0; i < poolSize; i += 1) {
      workers.push(worker());
    }
    await Promise.allSettled(workers);
    if (firstError) throw firstError;
  }

  for (const [relPath, content] of sentinelEntries) {
    await writeFileToDirHandle(rootDirHandle, relPath, content);
    written += 1;
    onProgress?.({ written, total, relPath });
  }
}

/**
 * Export a saved session directly into `<pickedRoot>/<hostname>/<timestamp>/...`.
 * Must be called from the Side Panel context.
 */
export async function exportSessionToFolder(
  sessionId,
  { sanitize = false, concurrency = 6, onProgress = null } = {},
) {
  let handle = await getSavedExportDirectory();
  if (!handle) {
    handle = await pickExportDirectory();
  }

  try {
    const granted = await verifyDirectoryPermission(handle, true);
    if (!granted) {
      throw new Error('Write permission to the selected export folder was denied.');
    }

    const fullData = await loadFullSessionData(sessionId);
    const { hostnameSegment, timestampSegment, files, rootFolderName } = buildBundleFiles({
      ...fullData,
      sanitize,
    });

    const hostDir = await handle.getDirectoryHandle(hostnameSegment, { create: true });
    const sessionDir = await hostDir.getDirectoryHandle(timestampSegment, { create: true });

    await writeFilesToDirectory(sessionDir, files, { concurrency, onProgress });

    return {
      folderName: handle.name,
      relativePath: rootFolderName,
      fileCount: files.size,
    };
  } catch (err) {
    if (err?.name === 'NotFoundError') {
      await deleteSetting(EXPORT_DIR_SETTING_KEY).catch(() => {});
      throw new Error('The previously selected export folder no longer exists or was moved. Please pick an export folder again.');
    }
    throw err;
  }
}

/**
 * Fallback ZIP export using fflate.zipSync inside Side Panel context (Guardrail 4).
 */
export async function exportSessionToZip(sessionId, { sanitize = false } = {}) {
  const fullData = await loadFullSessionData(sessionId);
  const { rootFolderName, hostnameSegment, timestampSegment, files } = buildBundleFiles({
    ...fullData,
    sanitize,
  });

  const zipInput = {};
  for (const [relPath, content] of files.entries()) {
    const entryPath = `${rootFolderName}/${relPath}`;
    if (typeof content === 'string') {
      zipInput[entryPath] = strToU8(content);
    } else if (content instanceof Uint8Array) {
      zipInput[entryPath] = content;
    } else {
      zipInput[entryPath] = strToU8(String(content ?? ''));
    }
  }

  const zipped = zipSync(zipInput, { level: 6 });
  const blob = new Blob([zipped], { type: 'application/zip' });
  const downloadName = `${hostnameSegment}_${timestampSegment}.zip`;

  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = downloadName;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  return {
    filename: downloadName,
    bytes: zipped.byteLength,
    fileCount: files.size,
  };
}

/**
 * Pure diff bundle builder returning `diff.json` and `diff.md` for two sessions.
 */
export function buildSessionDiffFiles({ baseline, comparison, sanitize = false }) {
  const diff = buildSessionDiff({ baseline, comparison, sanitize });
  const hostnameSegment = sanitizeHostname(
    diff.comparison.hostname || diff.baseline.hostname || 'unknown-host',
  );
  const baseTs = sanitizePathSegment(
    formatSessionTimestamp(baseline?.session?.startedAt || Date.now()),
  );
  const compTs = sanitizePathSegment(
    formatSessionTimestamp(comparison?.session?.startedAt || Date.now()),
  );
  const baseLabel = sanitizeRunLabel(diff.baseline.label);
  const compLabel = sanitizeRunLabel(diff.comparison.label);
  const basePart = [baseTs, baseLabel || null].filter(Boolean).join('_');
  const compPart = [compTs, compLabel || null].filter(Boolean).join('_');
  const diffFolderName = `diff_${basePart}_vs_${compPart}${sanitize ? '_sanitized' : ''}`;

  const files = new Map();
  files.set('diff.json', JSON.stringify(diff, null, 2));
  files.set('diff.md', renderSessionDiffMarkdown(diff));

  return {
    hostnameSegment,
    diffFolderName,
    rootFolderName: `${hostnameSegment}/${diffFolderName}`,
    diff,
    files,
  };
}

async function loadOrderedSessionPair(idA, idB) {
  const [dataA, dataB] = await Promise.all([loadFullSessionData(idA), loadFullSessionData(idB)]);
  const tsA = Number(dataA?.session?.startedAt || 0);
  const tsB = Number(dataB?.session?.startedAt || 0);
  return tsA <= tsB
    ? { baseline: dataA, comparison: dataB }
    : { baseline: dataB, comparison: dataA };
}

/**
 * Export a paired session diff into `<pickedRoot>/<hostname>/diff_<base>_vs_<comp>/`.
 */
export async function exportSessionDiffToFolder(idA, idB, { sanitize = false } = {}) {
  let handle = await getSavedExportDirectory();
  if (!handle) {
    handle = await pickExportDirectory();
  }
  try {
    const granted = await verifyDirectoryPermission(handle, true);
    if (!granted) {
      throw new Error('Write permission to the selected export folder was denied.');
    }
    const { baseline, comparison } = await loadOrderedSessionPair(idA, idB);
    const { hostnameSegment, diffFolderName, rootFolderName, files } = buildSessionDiffFiles({
      baseline,
      comparison,
      sanitize,
    });
    const hostDir = await handle.getDirectoryHandle(hostnameSegment, { create: true });
    const diffDir = await hostDir.getDirectoryHandle(diffFolderName, { create: true });
    await writeFilesToDirectory(diffDir, files);
    return {
      folderName: handle.name,
      relativePath: rootFolderName,
      fileCount: files.size,
    };
  } catch (err) {
    if (err?.name === 'NotFoundError') {
      await deleteSetting(EXPORT_DIR_SETTING_KEY).catch(() => {});
      throw new Error('The previously selected export folder no longer exists or was moved. Please pick an export folder again.');
    }
    throw err;
  }
}

/**
 * Export a paired session diff as a ZIP download using fflate.zipSync.
 */
export async function exportSessionDiffToZip(idA, idB, { sanitize = false } = {}) {
  const { baseline, comparison } = await loadOrderedSessionPair(idA, idB);
  const { hostnameSegment, diffFolderName, rootFolderName, files } = buildSessionDiffFiles({
    baseline,
    comparison,
    sanitize,
  });

  const zipInput = {};
  for (const [relPath, content] of files.entries()) {
    zipInput[`${rootFolderName}/${relPath}`] = strToU8(String(content ?? ''));
  }
  const zipped = zipSync(zipInput, { level: 6 });
  const blob = new Blob([zipped], { type: 'application/zip' });
  const downloadName = `${hostnameSegment}_${diffFolderName}.zip`;

  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = downloadName;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  return {
    filename: downloadName,
    bytes: zipped.byteLength,
    fileCount: files.size,
  };
}
