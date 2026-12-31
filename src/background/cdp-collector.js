import {
  sha256Hex,
  base64ToBytes,
  sanitizeHostname,
  sanitizeRunLabel,
  truncateString,
  safeSerialize,
} from '../shared/util.js';
import {
  getHostname,
  getRegistrableDomain,
  isThirdParty,
  shouldCaptureBody,
  inferExtension,
  classifyRequestTags,
  analyzeScriptObfuscation,
} from '../shared/classify.js';
import {
  createSession,
  updateSession,
  deleteSession,
  incrementSessionCounts,
  upsertRequest,
  putRequest,
  getRequest,
  putBodyIfAbsent,
  putScript,
  addEvent,
  addSnapshot,
} from '../shared/db.js';

const ACTIVE_SESSION_KEY = 'activeSession';
const INTERNAL_SOURCE_PREFIX = '__devtools_re_collector_internal__/';
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });
const TEXT_ENCODER = new TextEncoder();
const MAX_SCRIPT_BYTES = 15 * 1024 * 1024;
const MAX_POST_DATA_CHARS = 64000;
const MAX_WS_FRAMES_PER_SESSION = 2000;
const MAX_AUDITS_PER_SESSION = 500;
const CHILD_TARGET_TYPES = new Set(['iframe', 'worker', 'service_worker', 'shared_worker']);
const AUTO_ATTACH_PARAMS = Object.freeze({
  autoAttach: true,
  waitForDebuggerOnStart: false,
  flatten: true,
});
const RECURSIVE_AUTO_ATTACH_TYPES = new Set(['iframe', 'worker']);

// Ephemeral queues to serialize concurrent CDP handlers per requestId / session metadata without storing capture state.
const inFlightRequestOps = new Map();
const sessionAuditDedupe = new Map();
let sessionPatchChain = Promise.resolve();

function enqueueRequestOp(opKey, fn) {
  const prev = inFlightRequestOps.get(opKey) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tracked = next.finally(() => {
    if (inFlightRequestOps.get(opKey) === tracked) {
      inFlightRequestOps.delete(opKey);
    }
  });
  inFlightRequestOps.set(opKey, tracked);
  return tracked;
}

export function makeDebuggee(sourceOrTabId) {
  if (typeof sourceOrTabId === 'number') {
    return { tabId: sourceOrTabId };
  }
  const target = { tabId: sourceOrTabId.tabId };
  if (sourceOrTabId.sessionId) {
    target.sessionId = sourceOrTabId.sessionId;
  }
  return target;
}

function scopeId(childSessionId, rawId) {
  return childSessionId ? `${childSessionId}:${rawId}` : rawId;
}

export async function sendCdp(targetOrTabId, method, params = {}) {
  return chrome.debugger.sendCommand(makeDebuggee(targetOrTabId), method, params);
}

export async function getActiveSession() {
  const data = await chrome.storage.session.get(ACTIVE_SESSION_KEY);
  return data[ACTIVE_SESSION_KEY] || null;
}

export async function setActiveSession(sessionInfo) {
  await chrome.storage.session.set({ [ACTIVE_SESSION_KEY]: sessionInfo });
}

export async function clearActiveSession() {
  await chrome.storage.session.remove(ACTIVE_SESSION_KEY);
}

/**
 * Serialize partial updates to activeSession in chrome.storage.session so
 * Page.frameNavigated and loadingFinished (hasInitialHtml) cannot overwrite each other.
 */
function patchActiveSession(sessionId, updaterFn) {
  const op = sessionPatchChain.catch(() => {}).then(async () => {
    const current = await getActiveSession();
    if (!current || current.sessionId !== sessionId) return null;
    const next = updaterFn(current);
    if (next) {
      await setActiveSession(next);
    }
    return next || null;
  });
  sessionPatchChain = op.catch(() => {});
  return op;
}

function isInternalCollectorScriptUrl(url) {
  return String(url || '').startsWith('__devtools_re_collector_internal__/');
}

export function isPreSessionReplayedEvent(activeSession, rawTimestamp) {
  if (!activeSession?.reload) return false;
  if (typeof rawTimestamp !== 'number' || !Number.isFinite(rawTimestamp)) return false;
  if (typeof activeSession.startedAt !== 'number' || !Number.isFinite(activeSession.startedAt)) return false;
  return Math.round(rawTimestamp) < activeSession.startedAt;
}

function flattenInitiator(initiator) {
  if (!initiator || typeof initiator !== 'object') {
    return { type: 'other', url: '', lineNumber: null, columnNumber: null, stack: [] };
  }
  const frames = [];
  let stack = initiator.stack;
  let depth = 0;
  while (stack && depth < 5) {
    for (const f of stack.callFrames || []) {
      const fUrl = String(f.url || '');
      if (isInternalCollectorScriptUrl(fUrl)) continue;
      frames.push({
        functionName: truncateString(f.functionName || '(anonymous)', 160),
        url: truncateString(fUrl, 500),
        lineNumber: typeof f.lineNumber === 'number' ? f.lineNumber : null,
        columnNumber: typeof f.columnNumber === 'number' ? f.columnNumber : null,
      });
      if (frames.length >= 25) break;
    }
    if (frames.length >= 25) break;
    stack = stack.parent;
    depth += 1;
  }

  const rawInitUrl = String(initiator.url || '');
  const useInitUrl = Boolean(rawInitUrl) && !isInternalCollectorScriptUrl(rawInitUrl);
  return {
    type: initiator.type || 'other',
    url: truncateString(useInitUrl ? rawInitUrl : frames[0]?.url || '', 500),
    lineNumber:
      useInitUrl && typeof initiator.lineNumber === 'number'
        ? initiator.lineNumber
        : (frames[0]?.lineNumber ?? null),
    columnNumber:
      useInitUrl && typeof initiator.columnNumber === 'number'
        ? initiator.columnNumber
        : (frames[0]?.columnNumber ?? null),
    stack: frames,
  };
}

async function recordTopFrameNavigation(sessionId, active, nextUrl, mainFrameId = null) {
  const nextHost = sanitizeHostname(getHostname(nextUrl) || active.hostname);
  const initialHost = active.initialHostname || active.hostname || '';
  const initialReg = getRegistrableDomain(initialHost) || initialHost;
  const nextReg = getRegistrableDomain(nextHost) || nextHost;
  const isUnsetInitial = !initialHost || initialHost === 'unknown-host' || initialHost === 'newtab';
  const isCrossOriginHijack = !isUnsetInitial && Boolean(nextReg && initialReg && nextReg !== initialReg);

  if (isCrossOriginHijack) {
    const navEntry = {
      fromUrl: truncateString(active.finalUrl || active.url || '', 500),
      toUrl: truncateString(nextUrl, 500),
      fromHost: active.finalHostname || active.hostname || initialHost,
      toHost: nextHost,
      timestamp: Date.now(),
    };
    await patchActiveSession(sessionId, (cur) => ({
      ...cur,
      ...(mainFrameId ? { mainFrameId } : {}),
      finalUrl: nextUrl,
      finalHostname: nextHost,
    }));
    await updateSession(sessionId, (s) => {
      if (!s) return null;
      const list = Array.isArray(s.topNavigations) ? [...s.topNavigations] : [];
      if (list.length < 20) list.push(navEntry);
      return {
        ...s,
        hostname: s.initialHostname || s.hostname,
        finalUrl: nextUrl,
        finalHostname: nextHost,
        topNavigations: list,
      };
    });
    await addEvent({
      sessionId,
      kind: 'navigation',
      crossOrigin: true,
      fromHost: navEntry.fromHost,
      toHost: nextHost,
      toUrl: navEntry.toUrl,
      timestamp: navEntry.timestamp,
    });
    return;
  }

  await patchActiveSession(sessionId, (cur) => ({
    ...cur,
    ...(mainFrameId ? { mainFrameId } : {}),
    url: nextUrl,
    hostname: nextHost,
    finalUrl: nextUrl,
    finalHostname: nextHost,
    ...(isUnsetInitial ? { initialUrl: nextUrl, initialHostname: nextHost } : {}),
  }));
  await updateSession(sessionId, (s) =>
    s
      ? {
          ...s,
          url: nextUrl,
          hostname: nextHost,
          finalUrl: nextUrl,
          finalHostname: nextHost,
          ...(isUnsetInitial ? { initialUrl: nextUrl, initialHostname: nextHost } : {}),
        }
      : null,
  );
}

function extractHeaderCaseInsensitive(headersObj, targetName) {
  if (!headersObj || typeof headersObj !== 'object') return null;
  const target = String(targetName || '').toLowerCase();
  for (const [k, v] of Object.entries(headersObj)) {
    if (k.toLowerCase() === target && v !== undefined && v !== null) {
      return Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return null;
}

function summarizeAuditIssue(issue) {
  const code = issue?.code || 'Unknown';
  const rawDetails = issue?.details && typeof issue.details === 'object' ? issue.details : {};
  const subKey = Object.keys(rawDetails)[0] || '';
  const d = subKey ? rawDetails[subKey] || {} : rawDetails;

  const details = {};
  if (d.cookie?.name) details.cookieName = truncateString(d.cookie.name, 100);
  if (d.cookie?.domain) details.cookieDomain = truncateString(d.cookie.domain, 120);
  if (d.cookieUrl) details.url = truncateString(d.cookieUrl, 240);
  if (d.request?.url) details.url = truncateString(d.request.url, 240);
  if (d.blockedURL) details.blockedURL = truncateString(d.blockedURL, 240);
  if (d.violatedDirective) details.violatedDirective = truncateString(d.violatedDirective, 120);
  if (d.violationType) details.violationType = truncateString(d.violationType, 120);
  if (Array.isArray(d.trackingSites)) {
    details.trackingSites = d.trackingSites.slice(0, 10).map((s) => truncateString(s, 120));
  }
  if (Array.isArray(d.cookieExclusionReasons)) {
    details.exclusionReasons = d.cookieExclusionReasons.slice(0, 6);
  }
  if (Array.isArray(d.cookieWarningReasons)) {
    details.warningReasons = d.cookieWarningReasons.slice(0, 6);
  }
  if (d.operation) details.operation = String(d.operation);
  if (d.site) details.site = truncateString(d.site, 120);

  const parts = [];
  if (details.cookieName) parts.push(`cookie=${details.cookieName}${details.cookieDomain ? `@${details.cookieDomain}` : ''}`);
  if (details.violatedDirective) parts.push(`directive=${details.violatedDirective}`);
  if (details.violationType) parts.push(details.violationType);
  if (details.trackingSites?.length) parts.push(`sites=${details.trackingSites.join(',')}`);
  if (details.exclusionReasons?.length) parts.push(details.exclusionReasons.join(','));
  if (details.warningReasons?.length) parts.push(details.warningReasons.join(','));
  const targetUrl = details.blockedURL || details.url || details.site;
  if (targetUrl) parts.push(targetUrl);

  return {
    code,
    summary: truncateString(parts.join(' | ') || subKey || code, 300),
    details,
  };
}

function extractPostData(request) {
  if (!request?.hasPostData) return null;
  if (typeof request.postData === 'string' && request.postData.length > 0) {
    return truncateString(request.postData, MAX_POST_DATA_CHARS);
  }
  if (Array.isArray(request.postDataEntries) && request.postDataEntries.length > 0) {
    const parts = [];
    for (const entry of request.postDataEntries) {
      if (typeof entry?.bytes === 'string' && entry.bytes.length > 0) {
        try {
          parts.push(TEXT_DECODER.decode(base64ToBytes(entry.bytes)));
        } catch {
          // ignore malformed entry
        }
      }
    }
    if (parts.length > 0) {
      return truncateString(parts.join(''), MAX_POST_DATA_CHARS);
    }
  }
  return null;
}

function isTextMime(mimeType, url) {
  const mime = String(mimeType || '').toLowerCase();
  if (
    mime.includes('javascript') ||
    mime.includes('ecmascript') ||
    mime.includes('json') ||
    mime.includes('html') ||
    mime.includes('css') ||
    mime.includes('xml') ||
    mime.includes('mpegurl') ||
    mime.includes('dash+xml') ||
    mime.startsWith('text/')
  ) {
    return true;
  }
  return /\.(m3u8|mpd|m?js|cjs|json|css|html?|xml|txt|vtt|svg)(\?|#|$)/i.test(url || '');
}

function formatRemoteObject(arg) {
  if (!arg || typeof arg !== 'object') return '';
  if (arg.type === 'undefined') return 'undefined';
  if ('value' in arg) {
    if (typeof arg.value === 'string') return truncateString(arg.value, 1000);
    try {
      return truncateString(JSON.stringify(safeSerialize(arg.value)), 1000);
    } catch {
      return truncateString(String(arg.value), 1000);
    }
  }
  if (arg.unserializableValue) return truncateString(arg.unserializableValue, 1000);
  if (arg.preview && Array.isArray(arg.preview.properties)) {
    const props = arg.preview.properties.slice(0, 20).map((p) => `${p.name}: ${p.value ?? p.type}`);
    const prefix = arg.preview.description || arg.className || arg.type || 'Object';
    return truncateString(`${prefix} { ${props.join(', ')}${arg.preview.overflow ? ', ...' : ''} }`, 1000);
  }
  return truncateString(arg.description || `[${arg.type || 'object'}]`, 1000);
}

function formatCallFrames(stackTrace) {
  if (!stackTrace || !Array.isArray(stackTrace.callFrames)) return [];
  return stackTrace.callFrames.slice(0, 20).map((f) => ({
    functionName: truncateString(f.functionName || '(anonymous)', 160),
    url: truncateString(f.url || '', 500),
    lineNumber: typeof f.lineNumber === 'number' ? f.lineNumber : null,
    columnNumber: typeof f.columnNumber === 'number' ? f.columnNumber : null,
  }));
}

async function loadTaggedMainHooksSource({ deepHooks = false } = {}) {
  const hookUrl = chrome.runtime.getURL('hooks/main-hooks.js');
  const response = await fetch(hookUrl);
  const rawSource = await response.text();
  const configPrelude = `globalThis[Symbol.for('__devtools_re_collector_hook_config_v1__')] = { deepHooks: ${Boolean(deepHooks)} };\n`;
  return `${configPrelude}${rawSource}\n//# sourceURL=${INTERNAL_SOURCE_PREFIX}main-hooks.js`;
}

export async function detachCapture(tabId) {
  if (typeof tabId !== 'number') return;
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Already detached or tab closed
  }
}

/**
 * Attach chrome.debugger to tab, persist session before enabling CDP domains so
 * replayed Debugger.scriptParsed events are captured, neutralize anti-debugging pauses,
 * auto-attach OOPIFs/workers if enabled, and optionally reload the tab.
 */
export async function attachAndStartCapture({ tab, sessionId, options, reload = false }) {
  const tabId = tab.id;
  const targets = await chrome.debugger.getTargets();
  const existingTarget = targets.find((t) => t.tabId === tabId && t.attached);
  if (existingTarget) {
    await detachCapture(tabId);
  }

  try {
    await chrome.debugger.attach({ tabId }, '1.3');
  } catch (err) {
    const msg = String(err?.message || err);
    if (/another debugger/i.test(msg)) {
      throw new Error('Another debugger (such as Chrome DevTools) is already attached to this tab. Close it and retry.');
    }
    throw new Error(`Failed to attach debugger: ${msg}`);
  }

  const hostname = sanitizeHostname(getHostname(tab.url) || 'unknown-host');
  const startedAt = Date.now();
  const mainHooks = Boolean(options?.mainHooks);
  const deepHooks = Boolean(mainHooks && options?.deepHooks);
  const runLabel = sanitizeRunLabel(options?.runLabel || '');
  const normalizedOptions = {
    mainHooks,
    deepHooks,
    runLabel,
    maxBodyMb: Math.min(50, Math.max(1, Number(options?.maxBodyMb) || 3)),
    skipBinaryMedia: options?.skipBinaryMedia !== false,
    captureScreenshot: options?.captureScreenshot !== false,
    attachChildTargets: options?.attachChildTargets !== false,
  };

  const sessionRecord = {
    id: sessionId,
    tabId,
    url: tab.url || '',
    title: tab.title || '',
    hostname,
    label: runLabel,
    initialUrl: tab.url || '',
    initialHostname: hostname,
    finalUrl: tab.url || '',
    finalHostname: hostname,
    topNavigations: [],
    startedAt,
    endedAt: null,
    status: 'recording',
    detachReason: null,
    userAgent: '',
    viewport: null,
    options: normalizedOptions,
    counts: {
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
    },
  };

  try {
    // Persist session & active marker BEFORE enabling domains so replayed scriptParsed events are captured
    sessionAuditDedupe.clear();
    sessionAuditDedupe.set(sessionId, new Set());
    await createSession(sessionRecord);
    await setActiveSession({
      sessionId,
      tabId,
      hostname,
      initialHostname: hostname,
      initialUrl: tab.url || '',
      finalHostname: hostname,
      finalUrl: tab.url || '',
      url: tab.url || '',
      mainFrameId: null,
      hasInitialHtml: false,
      reload: Boolean(reload),
      options: normalizedOptions,
      startedAt,
    });

    await sendCdp(tabId, 'Network.enable', {
      maxTotalBufferSize: 100000000,
      maxResourceBufferSize: 10000000,
    });
    await sendCdp(tabId, 'Page.enable');
    if (reload) {
      try {
        await sendCdp(tabId, 'Runtime.discardConsoleEntries');
      } catch {
        // Non-fatal if Runtime.discardConsoleEntries is unsupported before Runtime.enable
      }
    }
    await sendCdp(tabId, 'Runtime.enable');
    await sendCdp(tabId, 'Debugger.enable');
    // Guardrail 3: immediately neutralize debugger; anti-RE pauses
    await sendCdp(tabId, 'Debugger.setSkipAllPauses', { skip: true });
    await sendCdp(tabId, 'DOM.enable');
    try {
      await sendCdp(tabId, 'Storage.enable');
    } catch {
      // Storage domain does not require/support Storage.enable in all Chrome versions
    }
    try {
      await sendCdp(tabId, 'Audits.enable');
    } catch {
      // Audits domain optional across Chrome builds
    }

    if (normalizedOptions.attachChildTargets) {
      try {
        await sendCdp(tabId, 'Target.setAutoAttach', AUTO_ATTACH_PARAMS);
      } catch (targetErr) {
        console.warn('Target.setAutoAttach failed:', targetErr);
      }
    }

    let mainFrameId = null;
    try {
      const frameTree = await sendCdp(tabId, 'Page.getFrameTree');
      mainFrameId = frameTree?.frameTree?.frame?.id || null;
    } catch {
      // ignore
    }

    let envInfo = { userAgent: '', viewport: null };
    try {
      const evalRes = await sendCdp(tabId, 'Runtime.evaluate', {
        expression: `(() => ({
          userAgent: globalThis.navigator?.userAgent || '',
          viewport: {
            width: globalThis.innerWidth || 0,
            height: globalThis.innerHeight || 0,
            devicePixelRatio: globalThis.devicePixelRatio || 1
          }
        }))()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}env-info.js`,
        returnByValue: true,
      });
      if (evalRes?.result?.value) {
        envInfo = evalRes.result.value;
      }
    } catch {
      // ignore if page is mid-navigation
    }

    if (mainFrameId) {
      await patchActiveSession(sessionId, (cur) => ({ ...cur, mainFrameId }));
    }
    if (envInfo.userAgent || envInfo.viewport) {
      await updateSession(sessionId, (s) =>
        s
          ? {
              ...s,
              userAgent: envInfo.userAgent || s.userAgent,
              viewport: envInfo.viewport || s.viewport,
            }
          : null,
      );
    }

    if (normalizedOptions.mainHooks) {
      try {
        const source = await loadTaggedMainHooksSource({ deepHooks: normalizedOptions.deepHooks });
        await sendCdp(tabId, 'Page.addScriptToEvaluateOnNewDocument', { source });
        if (!reload) {
          await chrome.scripting.executeScript({
            target: { tabId },
            func: (cfg) => {
              globalThis[Symbol.for('__devtools_re_collector_hook_config_v1__')] = cfg;
            },
            args: [{ deepHooks: normalizedOptions.deepHooks }],
            world: 'MAIN',
          });
          await chrome.scripting.executeScript({
            target: { tabId },
            files: ['hooks/main-hooks.js'],
            world: 'MAIN',
          });
        }
      } catch (hookErr) {
        console.warn('Failed to register MAIN-world hooks:', hookErr);
      }
    }

    if (reload) {
      await sendCdp(tabId, 'Page.reload', { ignoreCache: true });
    }

    return sessionRecord;
  } catch (err) {
    await clearActiveSession();
    await deleteSession(sessionId).catch(() => {});
    await detachCapture(tabId);
    throw err;
  }
}

export async function enableChildTargetDomains(childDebuggee, targetType, options = {}) {
  try {
    await sendCdp(childDebuggee, 'Network.enable', {
      maxTotalBufferSize: 50000000,
      maxResourceBufferSize: 5000000,
    });
  } catch {}
  try {
    await sendCdp(childDebuggee, 'Runtime.enable');
  } catch {}
  try {
    await sendCdp(childDebuggee, 'Debugger.enable');
    await sendCdp(childDebuggee, 'Debugger.setSkipAllPauses', { skip: true });
  } catch {}

  if (targetType === 'iframe') {
    try {
      await sendCdp(childDebuggee, 'Page.enable');
    } catch {}
    try {
      await sendCdp(childDebuggee, 'DOM.enable');
    } catch {}
    try {
      await sendCdp(childDebuggee, 'Audits.enable');
    } catch {}
    if (options?.mainHooks) {
      try {
        const hookSource = await loadTaggedMainHooksSource({ deepHooks: Boolean(options?.deepHooks) });
        await sendCdp(childDebuggee, 'Page.addScriptToEvaluateOnNewDocument', { source: hookSource });
        await sendCdp(childDebuggee, 'Runtime.evaluate', { expression: hookSource }).catch(() => {});
      } catch {}
    }
  }

  if (options?.attachChildTargets !== false && RECURSIVE_AUTO_ATTACH_TYPES.has(targetType)) {
    try {
      await sendCdp(childDebuggee, 'Target.setAutoAttach', AUTO_ATTACH_PARAMS);
    } catch {}
  }
}

/**
 * Handle an incoming CDP event for the active capture session (main target or child OOPIF/worker).
 */
export async function handleCdpEvent(source, method, params, onTelemetryChange, onActivityLog) {
  if (
    method === 'Network.requestWillBeSent' ||
    method === 'Network.requestWillBeSentExtraInfo' ||
    method === 'Network.responseReceived' ||
    method === 'Network.responseReceivedExtraInfo' ||
    method === 'Network.loadingFinished' ||
    method === 'Network.loadingFailed'
  ) {
    const rawReqId = params?.requestId;
    if (!rawReqId) return;
    const scopedReqId = scopeId(source.sessionId, rawReqId);
    const opKey = `${source.tabId}:${scopedReqId}`;
    return enqueueRequestOp(opKey, async () => {
      const active = await getActiveSession();
      if (!active || active.tabId !== source.tabId) return;
      await handleNetworkEvent(active, source, method, params, rawReqId, scopedReqId, onTelemetryChange, onActivityLog);
    });
  }

  const active = await getActiveSession();
  if (!active || active.tabId !== source.tabId) return;
  const { sessionId, tabId } = active;
  const debuggee = makeDebuggee(source);

  switch (method) {
    case 'Target.attachedToTarget': {
      const childSessionId = params?.sessionId;
      const info = params?.targetInfo || {};
      const targetUrl = info.url || '';
      if (
        !childSessionId ||
        targetUrl.startsWith('chrome-extension://') ||
        targetUrl.startsWith('chrome://') ||
        targetUrl.startsWith('devtools://')
      ) {
        if (params?.waitingForDebugger && childSessionId) {
          try {
            await sendCdp({ tabId, sessionId: childSessionId }, 'Runtime.runIfWaitingForDebugger');
          } catch {}
        }
        break;
      }

      const childDebuggee = { tabId, sessionId: childSessionId };
      const targetType = info.type || 'other';
      await enableChildTargetDomains(childDebuggee, targetType, active.options);

      if (params?.waitingForDebugger) {
        try {
          await sendCdp(childDebuggee, 'Runtime.runIfWaitingForDebugger');
        } catch {}
      }

      await addEvent({
        sessionId,
        kind: 'target',
        action: 'attached',
        childSessionId,
        parentSessionId: source.sessionId || null,
        targetId: info.targetId || '',
        targetType,
        url: truncateString(targetUrl, 1000),
        title: truncateString(info.title || '', 300),
        timestamp: Date.now(),
      });
      await incrementSessionCounts(sessionId, { targets: 1 });
      onActivityLog?.({
        level: 'info',
        message: `Attached ${targetType}: ${truncateString(targetUrl || info.targetId || childSessionId, 110)}`,
        timestamp: Date.now(),
      });

      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Target.detachedFromTarget': {
      const childSessionId = params?.sessionId;
      if (childSessionId) {
        await addEvent({
          sessionId,
          kind: 'target',
          action: 'detached',
          childSessionId,
          targetId: params?.targetId || '',
          timestamp: Date.now(),
        });
      }
      break;
    }

    case 'Target.targetInfoChanged': {
      const info = params?.targetInfo || {};
      const targetUrl = info.url || '';
      if (
        !info.attached ||
        !CHILD_TARGET_TYPES.has(info.type) ||
        !targetUrl ||
        targetUrl.startsWith('about:') ||
        targetUrl.startsWith('chrome-extension://') ||
        targetUrl.startsWith('chrome://') ||
        targetUrl.startsWith('devtools://')
      ) {
        break;
      }
      await addEvent({
        sessionId,
        kind: 'target',
        action: 'updated',
        targetId: info.targetId || '',
        targetType: info.type || 'other',
        url: truncateString(targetUrl, 1000),
        title: truncateString(info.title || '', 300),
        timestamp: Date.now(),
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Page.frameNavigated': {
      const frame = params?.frame;
      if (!frame || frame.parentId || !frame.url || frame.url.startsWith('about:')) break;
      if (source.sessionId) {
        if (!frame.url.startsWith('chrome-extension://') && !frame.url.startsWith('chrome://')) {
          await addEvent({
            sessionId,
            kind: 'target',
            action: 'navigated',
            childSessionId: source.sessionId,
            targetType: 'iframe',
            url: truncateString(frame.url, 1000),
            timestamp: Date.now(),
          });
          onTelemetryChange?.(sessionId);
        }
        break;
      }
      await recordTopFrameNavigation(sessionId, active, frame.url, frame.id);
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Page.navigatedWithinDocument': {
      if (source.sessionId) break;
      const nextUrl = params?.url;
      if (nextUrl && (!active.mainFrameId || params.frameId === active.mainFrameId)) {
        await recordTopFrameNavigation(sessionId, active, nextUrl, null);
        onTelemetryChange?.(sessionId);
      }
      break;
    }

    case 'Network.webSocketCreated': {
      const scopedReqId = scopeId(source.sessionId, params?.requestId || '');
      const url = params?.url || '';
      await addEvent({
        sessionId,
        kind: 'ws',
        wsEvent: 'created',
        requestId: scopedReqId,
        targetSessionId: source.sessionId || null,
        url: truncateString(url, 1000),
        initiator: flattenInitiator(params?.initiator),
        timestamp: Date.now(),
      });
      onActivityLog?.({
        level: 'info',
        message: `WebSocket: ${truncateString(url, 120)}`,
        timestamp: Date.now(),
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Network.webSocketClosed': {
      const scopedReqId = scopeId(source.sessionId, params?.requestId || '');
      await addEvent({
        sessionId,
        kind: 'ws',
        wsEvent: 'closed',
        requestId: scopedReqId,
        targetSessionId: source.sessionId || null,
        timestamp: Date.now(),
      });
      break;
    }

    case 'Network.webSocketFrameSent':
    case 'Network.webSocketFrameReceived': {
      const updated = await incrementSessionCounts(sessionId, { wsFrames: 1 });
      if ((updated?.counts?.wsFrames || 0) > MAX_WS_FRAMES_PER_SESSION) break;
      const scopedReqId = scopeId(source.sessionId, params?.requestId || '');
      const resp = params?.response || {};
      const opcode = resp.opcode ?? 1;
      const isBinary = opcode === 2;
      const rawData = typeof resp.payloadData === 'string' ? resp.payloadData : '';
      await addEvent({
        sessionId,
        kind: 'ws',
        wsEvent: method === 'Network.webSocketFrameSent' ? 'frame_sent' : 'frame_received',
        requestId: scopedReqId,
        targetSessionId: source.sessionId || null,
        opcode,
        binary: isBinary,
        length: rawData.length,
        payload: isBinary ? `[binary ${rawData.length} bytes]` : truncateString(rawData, 4000),
        timestamp: Date.now(),
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Network.eventSourceMessageReceived': {
      const updated = await incrementSessionCounts(sessionId, { wsFrames: 1 });
      if ((updated?.counts?.wsFrames || 0) > MAX_WS_FRAMES_PER_SESSION) break;
      const scopedReqId = scopeId(source.sessionId, params?.requestId || '');
      await addEvent({
        sessionId,
        kind: 'sse',
        wsEvent: 'sse_message',
        requestId: scopedReqId,
        targetSessionId: source.sessionId || null,
        eventName: truncateString(params?.eventName || 'message', 120),
        eventId: truncateString(params?.eventId || '', 120),
        payload: truncateString(params?.data || '', 4000),
        timestamp: Date.now(),
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Debugger.scriptParsed': {
      const rawScriptId = params?.scriptId;
      const url = params?.url || '';
      if (!rawScriptId) break;
      if (
        url.startsWith('chrome-extension://') ||
        url.startsWith('chrome://') ||
        url.startsWith('devtools://') ||
        url.startsWith(INTERNAL_SOURCE_PREFIX) ||
        params.length === 0
      ) {
        break;
      }

      let sourceRes;
      try {
        sourceRes = await sendCdp(debuggee, 'Debugger.getScriptSource', { scriptId: rawScriptId });
      } catch {
        break;
      }

      const scriptSource = sourceRes?.scriptSource || '';
      if (!scriptSource || !scriptSource.trim()) break;

      const byteLength = TEXT_ENCODER.encode(scriptSource).byteLength;
      if (byteLength > MAX_SCRIPT_BYTES) break;

      const hash = await sha256Hex(scriptSource);

      await putBodyIfAbsent({
        hash,
        ext: 'js',
        mimeType: 'application/javascript',
        isText: true,
        size: byteLength,
        content: scriptSource,
        createdAt: Date.now(),
      });

      const currentActive = (await getActiveSession()) || active;
      const isBlob = url.startsWith('blob:');
      const isEval = !url || url.startsWith('eval') || /^VM\d+/.test(url);
      const docUrlBase = (currentActive.url || '').split('#')[0];
      const scriptUrlBase = url.split('#')[0];
      const isInline =
        !isEval &&
        !isBlob &&
        Boolean(docUrlBase && scriptUrlBase === docUrlBase) &&
        ((params.startLine || 0) > 0 || (params.startColumn || 0) > 0 || !/\.(m?js|cjs)(\?|$)/i.test(url));
      const obfuscation = analyzeScriptObfuscation(scriptSource);
      const scopedScriptId = scopeId(source.sessionId, rawScriptId);

      await putScript({
        key: `${sessionId}:${scopedScriptId}`,
        sessionId,
        scriptId: scopedScriptId,
        rawScriptId,
        targetSessionId: source.sessionId || null,
        url,
        hash,
        isInline,
        isEval,
        isBlob,
        length: scriptSource.length,
        byteLength,
        executionContextId: params.executionContextId ?? null,
        startLine: params.startLine ?? 0,
        startColumn: params.startColumn ?? 0,
        endLine: params.endLine ?? 0,
        endColumn: params.endColumn ?? 0,
        sourceMapURL: params.sourceMapURL || '',
        obfuscationScore: obfuscation.score,
        obfuscationSignals: obfuscation.signals,
        timestamp: Date.now(),
      });

      await incrementSessionCounts(sessionId, { scripts: 1 });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Runtime.consoleAPICalled': {
      if (isPreSessionReplayedEvent(active, params?.timestamp)) break;
      const level = params?.type || 'log';
      const argsPreview = (params?.args || []).map((arg) => formatRemoteObject(arg));
      const text = truncateString(argsPreview.join(' '), 1000);
      const stackFrames = formatCallFrames(params?.stackTrace);

      await addEvent({
        sessionId,
        kind: 'console',
        level,
        targetSessionId: source.sessionId || null,
        timestamp: params?.timestamp ? Math.round(params.timestamp) : Date.now(),
        text,
        args: argsPreview,
        stackFrames,
      });

      const isErr = level === 'error' || level === 'assert';
      await incrementSessionCounts(sessionId, {
        consoleTotal: 1,
        consoleErrors: isErr ? 1 : 0,
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Runtime.exceptionThrown': {
      if (isPreSessionReplayedEvent(active, params?.timestamp)) break;
      const details = params?.exceptionDetails || {};
      const exc = details.exception || {};
      const text = truncateString(
        exc.description || details.text || formatRemoteObject(exc) || 'Uncaught exception',
        1000,
      );
      const stackFrames = formatCallFrames(details.stackTrace);
      if (stackFrames.length === 0 && (details.url || typeof details.lineNumber === 'number')) {
        stackFrames.push({
          functionName: '(top-level)',
          url: truncateString(details.url || '', 500),
          lineNumber: details.lineNumber ?? null,
          columnNumber: details.columnNumber ?? null,
        });
      }

      await addEvent({
        sessionId,
        kind: 'exception',
        level: 'error',
        targetSessionId: source.sessionId || null,
        timestamp: params?.timestamp ? Math.round(params.timestamp) : Date.now(),
        text,
        stackFrames,
      });

      await incrementSessionCounts(sessionId, {
        consoleTotal: 1,
        consoleErrors: 1,
      });
      onActivityLog?.({
        level: 'error',
        message: `Exception: ${truncateString(text, 140)}`,
        timestamp: Date.now(),
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Audits.issueAdded': {
      const rawCode = params?.issue?.code || 'Unknown';
      if (rawCode === 'PerformanceIssue' || rawCode === 'LowTextContrastIssue') break;
      const parsed = summarizeAuditIssue(params?.issue);
      let seen = sessionAuditDedupe.get(sessionId);
      if (!seen) {
        seen = new Set();
        sessionAuditDedupe.set(sessionId, seen);
      }
      if (seen.size >= MAX_AUDITS_PER_SESSION) break;
      const auditKey = `${parsed.code}\0${parsed.summary}`;
      if (seen.has(auditKey)) break;
      seen.add(auditKey);
      await addEvent({
        sessionId,
        kind: 'audit',
        targetSessionId: source.sessionId || null,
        timestamp: Date.now(),
        code: parsed.code,
        summary: parsed.summary,
        details: parsed.details,
      });
      await incrementSessionCounts(sessionId, { audits: 1 });
      onTelemetryChange?.(sessionId);
      break;
    }

    default:
      break;
  }
}

async function handleNetworkEvent(
  active,
  source,
  method,
  params,
  rawReqId,
  scopedReqId,
  onTelemetryChange,
  onActivityLog,
) {
  const { sessionId, options } = active;
  const debuggee = makeDebuggee(source);
  const maxBodyBytes = Math.max(1, Number(options?.maxBodyMb) || 3) * 1024 * 1024;
  const skipBinaryMedia = options?.skipBinaryMedia !== false;

  switch (method) {
    case 'Network.requestWillBeSent': {
      const isRedirect = Boolean(params.redirectResponse);
      let priorChain = [];
      if (isRedirect) {
        const existing = await getRequest(sessionId, scopedReqId);
        if (existing) {
          priorChain = [
            ...(Array.isArray(existing.redirectChain) ? existing.redirectChain : []),
            {
              url: existing.url || '',
              status: params.redirectResponse.status ?? null,
              location: params.request?.url || '',
              setCookie: Boolean(extractHeaderCaseInsensitive(params.redirectResponse.headers, 'set-cookie')),
            },
          ].slice(-20);
          const redirectKey = `${sessionId}:${scopedReqId}:redirect:${Date.now()}:${Math.random().toString(36).slice(2, 6)}`;
          await putRequest({
            ...existing,
            key: redirectKey,
            redirected: true,
            status: params.redirectResponse.status,
            statusText: params.redirectResponse.statusText || '',
            mimeType: params.redirectResponse.mimeType || existing.mimeType || '',
            responseHeaders: { ...(existing.responseHeaders || {}), ...(params.redirectResponse.headers || {}) },
            timing: params.redirectResponse.timing || existing.timing || null,
            encodedDataLength: params.redirectResponse.encodedDataLength ?? existing.encodedDataLength ?? 0,
            finishedTimestamp: params.timestamp || existing.timestamp,
          });
        } else {
          priorChain = [
            {
              url: params.redirectResponse.url || '',
              status: params.redirectResponse.status ?? null,
              location: params.request?.url || '',
              setCookie: Boolean(extractHeaderCaseInsensitive(params.redirectResponse.headers, 'set-cookie')),
            },
          ];
        }
      }

      const url = params.request?.url || '';
      const resourceType = params.type || 'Other';
      const thirdParty = isThirdParty(url, active.hostname);
      const initiator = flattenInitiator(params.initiator);
      const tags = classifyRequestTags({ url, mimeType: '', resourceType, isThirdParty: thirdParty });
      let postData = extractPostData(params.request);
      if (params.request?.hasPostData && !postData && !isRedirect) {
        try {
          const postRes = await sendCdp(debuggee, 'Network.getRequestPostData', { requestId: rawReqId });
          if (typeof postRes?.postData === 'string' && postRes.postData.length > 0) {
            postData = truncateString(postRes.postData, MAX_POST_DATA_CHARS);
          }
        } catch {
          // Request may no longer hold buffer
        }
      }

      await upsertRequest(sessionId, scopedReqId, (prev, key) => {
        // On redirect, start the new hop clean without inheriting previous leg status/headers/body
        const base = isRedirect ? null : prev;
        return {
          key,
          sessionId,
          requestId: scopedReqId,
          rawRequestId: rawReqId,
          targetSessionId: source.sessionId || null,
          frameId: params.frameId || null,
          documentURL: params.documentURL || '',
          url,
          method: params.request?.method || 'GET',
          resourceType,
          mimeType: base?.mimeType || '',
          status: base?.status ?? null,
          statusText: base?.statusText || '',
          protocol: base?.protocol || '',
          requestHeaders: { ...(params.request?.headers || {}), ...(base?.requestHeadersExtra || {}) },
          requestHeadersExtra: base?.requestHeadersExtra || {},
          hasPostData: Boolean(params.request?.hasPostData),
          postData,
          responseHeaders: base?.responseHeaders || {},
          responseHeadersExtra: base?.responseHeadersExtra || {},
          timestamp: params.timestamp || 0,
          wallTime: params.wallTime || Date.now() / 1000,
          finishedTimestamp: base?.finishedTimestamp || null,
          timing: base?.timing || null,
          encodedDataLength: base?.encodedDataLength ?? 0,
          remoteIPAddress: base?.remoteIPAddress || '',
          fromDiskCache: Boolean(base?.fromDiskCache),
          fromServiceWorker: Boolean(base?.fromServiceWorker),
          initiator,
          isThirdParty: thirdParty,
          isMainDocument:
            !source.sessionId &&
            resourceType === 'Document' &&
            (!active.mainFrameId || params.frameId === active.mainFrameId),
          tags,
          bodyHash: base?.bodyHash || null,
          bodySize: base?.bodySize ?? null,
          bodySkippedReason: base?.bodySkippedReason || null,
          failed: Boolean(base?.failed),
          errorText: base?.errorText || null,
          redirectChain: isRedirect ? priorChain : (base?.redirectChain || []),
          securityDetails: base?.securityDetails || null,
        };
      });

      await incrementSessionCounts(sessionId, {
        requests: 1,
        thirdPartyRequests: thirdParty ? 1 : 0,
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Network.requestWillBeSentExtraInfo': {
      await upsertRequest(sessionId, scopedReqId, (prev, key) => {
        const extra = params.headers || {};
        if (!prev) {
          return {
            key,
            sessionId,
            requestId: scopedReqId,
            rawRequestId: rawReqId,
            targetSessionId: source.sessionId || null,
            requestHeaders: extra,
            requestHeadersExtra: extra,
            responseHeaders: {},
            responseHeadersExtra: {},
          };
        }
        return {
          ...prev,
          requestHeadersExtra: { ...(prev.requestHeadersExtra || {}), ...extra },
          requestHeaders: { ...(prev.requestHeaders || {}), ...extra },
        };
      });
      break;
    }

    case 'Network.responseReceived': {
      const resp = params.response || {};
      await upsertRequest(sessionId, scopedReqId, (prev, key) => {
        const url = resp.url || prev?.url || '';
        const mimeType = resp.mimeType || prev?.mimeType || '';
        const resourceType = params.type || prev?.resourceType || 'Other';
        const thirdParty = prev?.isThirdParty ?? isThirdParty(url, active.hostname);
        const tags = classifyRequestTags({ url, mimeType, resourceType, isThirdParty: thirdParty });
        const isMainDoc =
          prev?.isMainDocument ||
          (!source.sessionId &&
            resourceType === 'Document' &&
            (!active.mainFrameId || params.frameId === active.mainFrameId));

        return {
          ...(prev || {
            key,
            sessionId,
            requestId: scopedReqId,
            rawRequestId: rawReqId,
            targetSessionId: source.sessionId || null,
          }),
          url,
          resourceType,
          mimeType,
          status: resp.status ?? prev?.status ?? null,
          statusText: resp.statusText || prev?.statusText || '',
          protocol: resp.protocol || prev?.protocol || '',
          responseHeaders: { ...(resp.headers || {}), ...(prev?.responseHeadersExtra || {}) },
          remoteIPAddress: resp.remoteIPAddress || prev?.remoteIPAddress || '',
          fromDiskCache: Boolean(resp.fromDiskCache),
          fromServiceWorker: Boolean(resp.fromServiceWorker),
          timing: resp.timing || prev?.timing || null,
          encodedDataLength: resp.encodedDataLength ?? prev?.encodedDataLength ?? 0,
          isThirdParty: thirdParty,
          isMainDocument: isMainDoc,
          tags,
          securityDetails: resp.securityDetails
            ? {
                protocol: resp.securityDetails.protocol || '',
                subjectName: resp.securityDetails.subjectName || '',
                issuer: resp.securityDetails.issuer || '',
                sanList: Array.isArray(resp.securityDetails.sanList)
                  ? resp.securityDetails.sanList.slice(0, 40)
                  : [],
              }
            : (prev?.securityDetails || null),
        };
      });
      break;
    }

    case 'Network.responseReceivedExtraInfo': {
      await upsertRequest(sessionId, scopedReqId, (prev, key) => {
        const extra = params.headers || {};
        if (!prev) {
          return {
            key,
            sessionId,
            requestId: scopedReqId,
            rawRequestId: rawReqId,
            targetSessionId: source.sessionId || null,
            requestHeaders: {},
            requestHeadersExtra: {},
            responseHeaders: extra,
            responseHeadersExtra: extra,
          };
        }
        return {
          ...prev,
          responseHeadersExtra: { ...(prev.responseHeadersExtra || {}), ...extra },
          responseHeaders: { ...(prev.responseHeaders || {}), ...extra },
        };
      });
      break;
    }

    case 'Network.loadingFinished': {
      const req = await getRequest(sessionId, scopedReqId);
      if (!req) return;

      if (
        (req.url || '').startsWith('data:') ||
        req.method === 'HEAD' ||
        req.method === 'OPTIONS' ||
        req.status === 204 ||
        req.status === 304
      ) {
        await upsertRequest(sessionId, scopedReqId, (prev) =>
          prev
            ? {
                ...prev,
                encodedDataLength: params.encodedDataLength ?? prev.encodedDataLength ?? 0,
                finishedTimestamp: params.timestamp || prev.finishedTimestamp,
                bodySkippedReason: 'no_body_status_or_method',
              }
            : null,
        );
        return;
      }

      const isFirstMainDoc = Boolean(req.isMainDocument && !active.hasInitialHtml);
      const allowCapture =
        isFirstMainDoc ||
        shouldCaptureBody({
          url: req.url,
          mimeType: req.mimeType,
          sizeBytes: params.encodedDataLength ?? req.encodedDataLength,
          maxBodyBytes,
          skipBinaryMedia,
        });

      if (!allowCapture) {
        await upsertRequest(sessionId, scopedReqId, (prev) =>
          prev
            ? {
                ...prev,
                encodedDataLength: params.encodedDataLength ?? prev.encodedDataLength ?? 0,
                finishedTimestamp: params.timestamp || prev.finishedTimestamp,
                bodySkippedReason: 'filtered_or_oversize',
              }
            : null,
        );
        return;
      }

      // Guardrail 2: Fetch response body immediately in loadingFinished before eviction
      let bodyResult;
      try {
        bodyResult = await sendCdp(debuggee, 'Network.getResponseBody', { requestId: rawReqId });
      } catch (err) {
        await upsertRequest(sessionId, scopedReqId, (prev) =>
          prev
            ? {
                ...prev,
                encodedDataLength: params.encodedDataLength ?? prev.encodedDataLength ?? 0,
                finishedTimestamp: params.timestamp || prev.finishedTimestamp,
                bodySkippedReason: truncateString(`getResponseBody_failed: ${err?.message || err}`, 180),
              }
            : null,
        );
        return;
      }

      const rawBody = bodyResult?.body || '';
      const isBase64 = Boolean(bodyResult?.base64Encoded);
      const bytes = isBase64 ? base64ToBytes(rawBody) : TEXT_ENCODER.encode(rawBody);
      const effectiveLimit = isFirstMainDoc ? Math.max(maxBodyBytes, 10 * 1024 * 1024) : maxBodyBytes;

      if (bytes.byteLength > effectiveLimit) {
        await upsertRequest(sessionId, scopedReqId, (prev) =>
          prev
            ? {
                ...prev,
                encodedDataLength: params.encodedDataLength ?? prev.encodedDataLength ?? 0,
                finishedTimestamp: params.timestamp || prev.finishedTimestamp,
                bodySkippedReason: `decoded_oversize_${bytes.byteLength}`,
              }
            : null,
        );
        return;
      }

      const hash = await sha256Hex(bytes);
      const isText = isTextMime(req.mimeType, req.url);
      const content = isText ? (isBase64 ? TEXT_DECODER.decode(bytes) : rawBody) : bytes;
      const ext = inferExtension(req.mimeType, req.url);

      await putBodyIfAbsent({
        hash,
        ext,
        mimeType: req.mimeType || '',
        isText,
        size: bytes.byteLength,
        content,
        createdAt: Date.now(),
      });

      if (isFirstMainDoc) {
        const htmlText = typeof content === 'string' ? content : TEXT_DECODER.decode(bytes);
        await addSnapshot({
          sessionId,
          kind: 'initial_html',
          url: req.url,
          capturedAt: Date.now(),
          html: htmlText,
        });
        await patchActiveSession(sessionId, (cur) => ({ ...cur, hasInitialHtml: true }));
      }

      await upsertRequest(sessionId, scopedReqId, (prev) =>
        prev
          ? {
              ...prev,
              encodedDataLength: params.encodedDataLength ?? prev.encodedDataLength ?? 0,
              finishedTimestamp: params.timestamp || prev.finishedTimestamp,
              bodyHash: hash,
              bodySize: bytes.byteLength,
              bodySkippedReason: null,
            }
          : null,
      );

      await incrementSessionCounts(sessionId, {
        bodies: 1,
        bodyBytes: bytes.byteLength,
      });

      if (Array.isArray(req.tags) && req.tags.includes('manifest')) {
        onActivityLog?.({
          level: 'info',
          message: `Manifest captured: ${truncateString(req.url, 120)}`,
          timestamp: Date.now(),
        });
      }

      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Network.loadingFailed': {
      await upsertRequest(sessionId, scopedReqId, (prev) => {
        if (!prev) return null;
        return {
          ...prev,
          failed: true,
          canceled: Boolean(params.canceled),
          errorText: truncateString(params.errorText || 'Failed', 300),
          blockedReason: params.blockedReason
            ? truncateString(String(params.blockedReason), 120)
            : (prev.blockedReason || null),
          finishedTimestamp: params.timestamp || prev.finishedTimestamp || null,
        };
      });
      break;
    }

    default:
      break;
  }
}
