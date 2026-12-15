import { zipSync, strToU8 } from 'fflate';
import {
  sanitizeHostname,
  sanitizeFilename,
  sanitizePathSegment,
  formatSessionTimestamp,
  mergeChildTargetEvents,
} from '../shared/util.js';
import { inferExtension } from '../shared/classify.js';
import { buildHar } from '../shared/har.js';
import { generateSummaryMarkdown } from '../shared/summary.js';
import { analyzePrivacyAndTracking } from '../shared/privacy-intel.js';
import { buildKillTree } from '../shared/kill-tree.js';
import { generateSuggestedFilters } from '../shared/filter-gen.js';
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
 * @param {{ session: object, requests?: object[], bodiesByHash?: Map<string, object>, scripts?: object[], events?: object[], initialHtml?: object | null, latestSnapshot?: object | null }} data
 */
export function buildBundleFiles({
  session,
  requests = [],
  bodiesByHash = new Map(),
  scripts = [],
  events = [],
  initialHtml = null,
  latestSnapshot = null,
}) {
  const effectiveHostname = session?.initialHostname || session?.hostname || 'unknown-host';
  const hostnameSegment = sanitizeHostname(effectiveHostname);
  const timestampSegment = sanitizePathSegment(
    formatSessionTimestamp(session?.startedAt || Date.now()),
  );
  const rootFolderName = `${hostnameSegment}/${timestampSegment}`;

  const files = new Map();

  const wsEvents = events.filter((e) => e.kind === 'ws' || e.kind === 'sse');
  const auditEvents = events.filter((e) => e.kind === 'audit');
  const unpackedEvents = events.filter(
    (e) => e.kind === 'hook' && (String(e.hookType || '').startsWith('unpack_') || e.hookType === 'worker_spawn'),
  );
  const targetEvents = mergeChildTargetEvents(events);
  const hasScreenshot = Boolean(
    latestSnapshot?.screenshotHash && bodiesByHash.get(latestSnapshot.screenshotHash),
  );
  const privacyIntel = analyzePrivacyAndTracking({
    session,
    requests,
    scripts,
    events,
    latestSnapshot,
    bodiesByHash,
  });
  const killTree = buildKillTree({ session, requests, scripts, events, privacyIntel });
  const suggestedRules = generateSuggestedFilters({
    session,
    requests,
    scripts,
    events,
    latestSnapshot,
    privacyIntel,
    killTree,
  });
  const trackingPixelsCount =
    (privacyIntel.domTracking?.pixels?.length || 0) +
    (privacyIntel.domTracking?.hiddenIframes?.length || 0);

  // 1. meta.json
  const meta = {
    id: session?.id || '',
    url: session?.url || '',
    title: session?.title || '',
    hostname: effectiveHostname,
    initialUrl: session?.initialUrl || session?.url || '',
    ...(session?.finalUrl && session.finalUrl !== (session?.initialUrl || session?.url)
      ? { finalUrl: session.finalUrl, finalHostname: session.finalHostname || '' }
      : {}),
    ...(Array.isArray(session?.topNavigations) && session.topNavigations.length > 0
      ? { topNavigations: session.topNavigations }
      : {}),
    startedAt: session?.startedAt || null,
    startedAtIso: session?.startedAt ? new Date(session.startedAt).toISOString() : null,
    endedAt: session?.endedAt || null,
    endedAtIso: session?.endedAt ? new Date(session.endedAt).toISOString() : null,
    status: session?.status || 'unknown',
    detachReason: session?.detachReason || null,
    viewport: latestSnapshot?.viewport || session?.viewport || null,
    userAgent: session?.userAgent || '',
    options: session?.options || {},
    counts: {
      requests: requests.length,
      thirdPartyRequests: requests.filter((r) => r.isThirdParty).length,
      bodies: requests.filter((r) => Boolean(r.bodyHash)).length,
      scripts: scripts.length,
      consoleEvents: events.filter((e) => e.kind === 'console' || e.kind === 'exception').length,
      mutationEvents: events.filter((e) => e.kind === 'mutation' || e.kind === 'hook').length,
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
      killTreeRoots: killTree.roots?.length ?? 0,
      idExfiltrations: privacyIntel.idExfiltration?.length ?? 0,
      trackingPixels: trackingPixelsCount,
      hasScreenshot,
      snapshots: session?.counts?.snapshots ?? (latestSnapshot ? 1 : 0),
    },
  };
  files.set('meta.json', JSON.stringify(meta, null, 2));

  // 2. summary.md
  files.set(
    'summary.md',
    generateSummaryMarkdown({ session, requests, scripts, events, latestSnapshot, privacyIntel, killTree }),
  );

  // 3. dom/*
  files.set(
    'dom/initial.html',
    initialHtml?.html ||
      '<!-- Initial document HTML was not captured via network navigation. Use "Reload & Record" to capture from byte 0. -->\n',
  );
  files.set(
    'dom/rendered.html',
    latestSnapshot?.renderedHtml ||
      '<!-- Rendered DOM HTML was not captured. Take a DOM snapshot or stop a recording to capture rendered HTML. -->\n',
  );
  files.set('dom/cdp-tree.json', JSON.stringify(latestSnapshot?.cdpTree ?? null));
  files.set('dom/overlays.json', JSON.stringify(latestSnapshot?.overlays ?? { candidates: [] }, null, 2));

  const mutationAndHookEvents = events.filter((e) => e.kind === 'mutation' || e.kind === 'hook');
  if (session?.options?.mainHooks || mutationAndHookEvents.length > 0) {
    const jsonl = mutationAndHookEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('dom/mutations.jsonl', jsonl ? `${jsonl}\n` : '');
  }

  if (hasScreenshot) {
    const shotBody = bodiesByHash.get(latestSnapshot.screenshotHash);
    const shotExt = sanitizePathSegment(latestSnapshot.screenshotExt || shotBody.ext || 'webp', 8);
    files.set(`dom/screenshot.${shotExt}`, shotBody.content);
  }

  // 4. network/*
  const har = buildHar({ session, requests, bodiesByHash });
  files.set('network/requests.har', JSON.stringify(har, null, 2));

  const sortedRequests = [...requests].sort(
    (a, b) => (a.wallTime || a.timestamp || 0) - (b.wallTime || b.timestamp || 0),
  );
  const requestsJsonl = sortedRequests
    .map((r) =>
      JSON.stringify({
        id: r.requestId || r.key || '',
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
        hasPostData: Boolean(r.hasPostData || r.postData),
        postDataSize: r.postData ? r.postData.length : 0,
        targetSessionId: r.targetSessionId || null,
        remoteIPAddress: r.remoteIPAddress || '',
        securitySubject: r.securityDetails?.subjectName || null,
        redirectChainLength: Array.isArray(r.redirectChain) ? r.redirectChain.length : 0,
      }),
    )
    .join('\n');
  files.set('network/requests.jsonl', requestsJsonl ? `${requestsJsonl}\n` : '');

  if (wsEvents.length > 0) {
    const wsJsonl = wsEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('network/websockets.jsonl', `${wsJsonl}\n`);
  }
  files.set('network/kill-tree.json', JSON.stringify(killTree, null, 2));
  files.set('filters/suggested-rules.txt', suggestedRules);

  // network/bodies/<sha256-prefix-12>.<ext>
  const writtenBodyFiles = new Map(); // filename -> full hash (collision guard)
  for (const req of sortedRequests) {
    if (!req.bodyHash) continue;
    const body = bodiesByHash.get(req.bodyHash);
    if (!body) continue;
    const ext = sanitizePathSegment(body.ext || inferExtension(req.mimeType, req.url), 10);
    const prefix = req.bodyHash.slice(0, 12);
    let filename = `${prefix}.${ext}`;
    if (writtenBodyFiles.has(filename) && writtenBodyFiles.get(filename) !== req.bodyHash) {
      filename = `${req.bodyHash.slice(0, 20)}.${ext}`;
    }
    if (!writtenBodyFiles.has(filename)) {
      writtenBodyFiles.set(filename, req.bodyHash);
      files.set(`network/bodies/${filename}`, body.content);
    }
  }

  // 5. scripts/*
  const scriptFileByHash = new Map();
  const usedScriptFilenames = new Set();
  const scriptIndex = [];

  for (const sc of scripts) {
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

      const body = sc.hash ? bodiesByHash.get(sc.hash) : null;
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
  const consoleEvents = events.filter((e) => e.kind === 'console' || e.kind === 'exception');
  const consoleJsonl = consoleEvents.map((e) => JSON.stringify(e)).join('\n');
  files.set('runtime/console.jsonl', consoleJsonl ? `${consoleJsonl}\n` : '');
  files.set('runtime/globals.json', JSON.stringify(latestSnapshot?.globals ?? { count: 0, globals: [] }, null, 2));
  files.set(
    'runtime/storage.json',
    JSON.stringify(latestSnapshot?.storage ?? { cookies: [], localStorage: {}, sessionStorage: {} }, null, 2),
  );
  if (targetEvents.length > 0) {
    files.set('runtime/targets.json', JSON.stringify(targetEvents, null, 2));
  }
  files.set('runtime/privacy-intel.json', JSON.stringify(privacyIntel, null, 2));
  if (latestSnapshot?.adtech) {
    files.set('runtime/adtech.json', JSON.stringify(latestSnapshot.adtech, null, 2));
  }
  if (auditEvents.length > 0) {
    const auditsJsonl = auditEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('runtime/audits.jsonl', `${auditsJsonl}\n`);
  }
  if (unpackedEvents.length > 0) {
    const unpackedJsonl = unpackedEvents.map((e) => JSON.stringify(e)).join('\n');
    files.set('runtime/unpacked.jsonl', `${unpackedJsonl}\n`);
  }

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

async function writeBundleFileToDir(rootDirHandle, relativePath, data) {
  const parts = relativePath.split('/').filter(Boolean);
  let dir = rootDirHandle;
  for (let i = 0; i < parts.length - 1; i += 1) {
    dir = await dir.getDirectoryHandle(parts[i], { create: true });
  }
  const fileHandle = await dir.getFileHandle(parts[parts.length - 1], { create: true });
  const writable = await fileHandle.createWritable();
  try {
    await writable.write(data);
  } finally {
    await writable.close();
  }
}

/**
 * Export a saved session directly into `<pickedRoot>/<hostname>/<timestamp>/...`.
 * Must be called from the Side Panel context.
 */
export async function exportSessionToFolder(sessionId) {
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
    const { hostnameSegment, timestampSegment, files, rootFolderName } = buildBundleFiles(fullData);

    const hostDir = await handle.getDirectoryHandle(hostnameSegment, { create: true });
    const sessionDir = await hostDir.getDirectoryHandle(timestampSegment, { create: true });

    for (const [relPath, content] of files.entries()) {
      await writeBundleFileToDir(sessionDir, relPath, content);
    }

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
export async function exportSessionToZip(sessionId) {
  const fullData = await loadFullSessionData(sessionId);
  const { rootFolderName, hostnameSegment, timestampSegment, files } = buildBundleFiles(fullData);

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
