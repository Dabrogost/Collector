import {
  sha256Hex,
  base64ToBytes,
  sanitizeHostname,
  truncateString,
  safeSerialize,
} from '../shared/util.js';
import {
  getHostname,
  isThirdParty,
  shouldCaptureBody,
  inferExtension,
  classifyRequestTags,
} from '../shared/classify.js';
import {
  createSession,
  updateSession,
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
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });

// Ephemeral queue to serialize concurrent CDP handlers per requestId without storing capture state.
const inFlightRequestOps = new Map();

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

export async function sendCdp(tabId, method, params = {}) {
  return chrome.debugger.sendCommand({ tabId }, method, params);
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

function flattenInitiator(initiator) {
  if (!initiator || typeof initiator !== 'object') {
    return { type: 'other', url: '', lineNumber: null, columnNumber: null, stack: [] };
  }
  const frames = [];
  let stack = initiator.stack;
  let depth = 0;
  while (stack && depth < 3) {
    for (const f of stack.callFrames || []) {
      frames.push({
        functionName: truncateString(f.functionName || '(anonymous)', 160),
        url: truncateString(f.url || '', 500),
        lineNumber: typeof f.lineNumber === 'number' ? f.lineNumber : null,
        columnNumber: typeof f.columnNumber === 'number' ? f.columnNumber : null,
      });
      if (frames.length >= 25) break;
    }
    if (frames.length >= 25) break;
    stack = stack.parent;
    depth += 1;
  }

  return {
    type: initiator.type || 'other',
    url: truncateString(initiator.url || frames[0]?.url || '', 500),
    lineNumber: typeof initiator.lineNumber === 'number' ? initiator.lineNumber : (frames[0]?.lineNumber ?? null),
    columnNumber: typeof initiator.columnNumber === 'number' ? initiator.columnNumber : (frames[0]?.columnNumber ?? null),
    stack: frames,
  };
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

export async function detachCapture(tabId) {
  if (typeof tabId !== 'number') return;
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Already detached or tab closed
  }
}

/**
 * Attach chrome.debugger to tab, enable CDP domains, neutralize anti-debugging pauses,
 * create IndexedDB session, and optionally reload the tab.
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

  try {
    await sendCdp(tabId, 'Network.enable', {
      maxTotalBufferSize: 100000000,
      maxResourceBufferSize: 10000000,
    });
    await sendCdp(tabId, 'Page.enable');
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
        }))()`,
        returnByValue: true,
      });
      if (evalRes?.result?.value) {
        envInfo = evalRes.result.value;
      }
    } catch {
      // ignore if page is mid-navigation
    }

    const hostname = sanitizeHostname(getHostname(tab.url) || 'unknown-host');
    const startedAt = Date.now();
    const sessionRecord = {
      id: sessionId,
      tabId,
      url: tab.url || '',
      title: tab.title || '',
      hostname,
      startedAt,
      endedAt: null,
      status: 'recording',
      detachReason: null,
      userAgent: envInfo.userAgent || '',
      viewport: envInfo.viewport || null,
      options: {
        mainHooks: Boolean(options?.mainHooks),
        maxBodyMb: Number(options?.maxBodyMb) || 3,
        skipBinaryMedia: options?.skipBinaryMedia !== false,
      },
      counts: {
        requests: 0,
        thirdPartyRequests: 0,
        bodies: 0,
        scripts: 0,
        consoleTotal: 0,
        consoleErrors: 0,
        snapshots: 0,
        mutations: 0,
      },
    };

    await createSession(sessionRecord);
    await setActiveSession({
      sessionId,
      tabId,
      hostname,
      url: tab.url || '',
      mainFrameId,
      hasInitialHtml: false,
      options: sessionRecord.options,
      startedAt,
    });

    if (sessionRecord.options.mainHooks) {
      try {
        const hookUrl = chrome.runtime.getURL('hooks/main-hooks.js');
        const response = await fetch(hookUrl);
        const source = await response.text();
        await sendCdp(tabId, 'Page.addScriptToEvaluateOnNewDocument', { source });
        if (!reload) {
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
    await detachCapture(tabId);
    throw err;
  }
}

/**
 * Handle an incoming CDP event for the active capture session.
 * Persists every item directly to IndexedDB (Guardrail 1).
 */
export async function handleCdpEvent(source, method, params, onTelemetryChange) {
  const active = await getActiveSession();
  if (!active || active.tabId !== source.tabId) return;

  const { sessionId, tabId, options } = active;
  const maxBodyBytes = Math.max(1, Number(options?.maxBodyMb) || 3) * 1024 * 1024;
  const skipBinaryMedia = options?.skipBinaryMedia !== false;

  switch (method) {
    case 'Page.frameNavigated': {
      const frame = params?.frame;
      if (frame && !frame.parentId && frame.url && !frame.url.startsWith('about:')) {
        const nextHost = sanitizeHostname(getHostname(frame.url) || active.hostname);
        await setActiveSession({
          ...active,
          mainFrameId: frame.id,
          url: frame.url,
          hostname: nextHost,
        });
        await updateSession(sessionId, (s) => (s ? { ...s, url: frame.url, hostname: nextHost } : null));
        onTelemetryChange?.(sessionId);
      }
      break;
    }

    case 'Network.requestWillBeSent': {
      const reqId = params?.requestId;
      if (!reqId) break;
      const opKey = `${sessionId}:${reqId}`;
      await enqueueRequestOp(opKey, async () => {
        const currentActive = (await getActiveSession()) || active;
        if (params.redirectResponse) {
          const existing = await getRequest(sessionId, reqId);
          if (existing) {
            const redirectKey = `${sessionId}:${reqId}:redirect:${Date.now()}:${Math.random().toString(36).slice(2, 6)}`;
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
          }
        }

        const url = params.request?.url || '';
        const resourceType = params.type || 'Other';
        const thirdParty = isThirdParty(url, currentActive.hostname);
        const initiator = flattenInitiator(params.initiator);
        const tags = classifyRequestTags({ url, mimeType: '', resourceType, isThirdParty: thirdParty });

        await upsertRequest(sessionId, reqId, (prev, key) => ({
          key,
          sessionId,
          requestId: reqId,
          frameId: params.frameId || null,
          documentURL: params.documentURL || '',
          url,
          method: params.request?.method || 'GET',
          resourceType,
          mimeType: prev?.mimeType || '',
          status: prev?.status ?? null,
          statusText: prev?.statusText || '',
          protocol: prev?.protocol || '',
          requestHeaders: { ...(params.request?.headers || {}), ...(prev?.requestHeadersExtra || {}) },
          requestHeadersExtra: prev?.requestHeadersExtra || {},
          postData: params.request?.hasPostData ? truncateString(params.request?.postData || '', 16000) : null,
          responseHeaders: prev?.responseHeaders || {},
          responseHeadersExtra: prev?.responseHeadersExtra || {},
          timestamp: params.timestamp || 0,
          wallTime: params.wallTime || Date.now() / 1000,
          finishedTimestamp: prev?.finishedTimestamp || null,
          timing: prev?.timing || null,
          encodedDataLength: prev?.encodedDataLength ?? 0,
          remoteIPAddress: prev?.remoteIPAddress || '',
          fromDiskCache: Boolean(prev?.fromDiskCache),
          fromServiceWorker: Boolean(prev?.fromServiceWorker),
          initiator,
          isThirdParty: thirdParty,
          isMainDocument:
            resourceType === 'Document' &&
            (!currentActive.mainFrameId || params.frameId === currentActive.mainFrameId),
          tags,
          bodyHash: prev?.bodyHash || null,
          bodySize: prev?.bodySize ?? null,
          bodySkippedReason: prev?.bodySkippedReason || null,
          failed: Boolean(prev?.failed),
          errorText: prev?.errorText || null,
        }));

        await incrementSessionCounts(sessionId, {
          requests: 1,
          thirdPartyRequests: thirdParty ? 1 : 0,
        });
        onTelemetryChange?.(sessionId);
      });
      break;
    }

    case 'Network.requestWillBeSentExtraInfo': {
      const reqId = params?.requestId;
      if (!reqId) break;
      const opKey = `${sessionId}:${reqId}`;
      await enqueueRequestOp(opKey, async () => {
        await upsertRequest(sessionId, reqId, (prev, key) => {
          const extra = params.headers || {};
          if (!prev) {
            return {
              key,
              sessionId,
              requestId: reqId,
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
      });
      break;
    }

    case 'Network.responseReceived': {
      const reqId = params?.requestId;
      if (!reqId) break;
      const opKey = `${sessionId}:${reqId}`;
      await enqueueRequestOp(opKey, async () => {
        const currentActive = (await getActiveSession()) || active;
        const resp = params.response || {};
        await upsertRequest(sessionId, reqId, (prev, key) => {
          const url = resp.url || prev?.url || '';
          const mimeType = resp.mimeType || prev?.mimeType || '';
          const resourceType = params.type || prev?.resourceType || 'Other';
          const thirdParty = prev?.isThirdParty ?? isThirdParty(url, currentActive.hostname);
          const tags = classifyRequestTags({ url, mimeType, resourceType, isThirdParty: thirdParty });
          const isMainDoc =
            prev?.isMainDocument ||
            (resourceType === 'Document' && (!currentActive.mainFrameId || params.frameId === currentActive.mainFrameId));

          return {
            ...(prev || { key, sessionId, requestId: reqId }),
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
          };
        });
      });
      break;
    }

    case 'Network.responseReceivedExtraInfo': {
      const reqId = params?.requestId;
      if (!reqId) break;
      const opKey = `${sessionId}:${reqId}`;
      await enqueueRequestOp(opKey, async () => {
        await upsertRequest(sessionId, reqId, (prev, key) => {
          const extra = params.headers || {};
          if (!prev) {
            return {
              key,
              sessionId,
              requestId: reqId,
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
      });
      break;
    }

    case 'Network.loadingFinished': {
      const reqId = params?.requestId;
      if (!reqId) break;
      const opKey = `${sessionId}:${reqId}`;
      await enqueueRequestOp(opKey, async () => {
        const currentActive = (await getActiveSession()) || active;
        const req = await getRequest(sessionId, reqId);
        if (!req) return;

        const isFirstMainDoc = Boolean(req.isMainDocument && !currentActive.hasInitialHtml);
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
          await upsertRequest(sessionId, reqId, (prev) =>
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
          bodyResult = await sendCdp(tabId, 'Network.getResponseBody', { requestId: reqId });
        } catch (err) {
          await upsertRequest(sessionId, reqId, (prev) =>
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
        const bytes = isBase64 ? base64ToBytes(rawBody) : new TextEncoder().encode(rawBody);
        const effectiveLimit = isFirstMainDoc ? Math.max(maxBodyBytes, 10 * 1024 * 1024) : maxBodyBytes;

        if (bytes.byteLength > effectiveLimit) {
          await upsertRequest(sessionId, reqId, (prev) =>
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
          await setActiveSession({ ...currentActive, hasInitialHtml: true });
        }

        await upsertRequest(sessionId, reqId, (prev) =>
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

        await incrementSessionCounts(sessionId, { bodies: 1 });
        onTelemetryChange?.(sessionId);
      });
      break;
    }

    case 'Network.loadingFailed': {
      const reqId = params?.requestId;
      if (!reqId) break;
      const opKey = `${sessionId}:${reqId}`;
      await enqueueRequestOp(opKey, async () => {
        await upsertRequest(sessionId, reqId, (prev, key) => ({
          ...(prev || { key, sessionId, requestId: reqId }),
          failed: true,
          canceled: Boolean(params.canceled),
          errorText: truncateString(params.errorText || 'Failed', 300),
          finishedTimestamp: params.timestamp || prev?.finishedTimestamp || null,
        }));
      });
      break;
    }

    case 'Debugger.scriptParsed': {
      const scriptId = params?.scriptId;
      const url = params?.url || '';
      if (!scriptId) break;
      if (
        url.startsWith('chrome-extension://') ||
        url.startsWith('chrome://') ||
        url.startsWith('devtools://') ||
        params.length === 0
      ) {
        break;
      }

      let sourceRes;
      try {
        sourceRes = await sendCdp(tabId, 'Debugger.getScriptSource', { scriptId });
      } catch {
        break;
      }

      const scriptSource = sourceRes?.scriptSource || '';
      if (!scriptSource || !scriptSource.trim()) break;

      const hash = await sha256Hex(scriptSource);
      const byteLength = new TextEncoder().encode(scriptSource).byteLength;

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

      await putScript({
        key: `${sessionId}:${scriptId}`,
        sessionId,
        scriptId,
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
        timestamp: Date.now(),
      });

      await incrementSessionCounts(sessionId, { scripts: 1 });
      onTelemetryChange?.(sessionId);
      break;
    }

    case 'Runtime.consoleAPICalled': {
      const level = params?.type || 'log';
      const argsPreview = (params?.args || []).map((arg) => formatRemoteObject(arg));
      const text = truncateString(argsPreview.join(' '), 1000);
      const stackFrames = formatCallFrames(params?.stackTrace);

      await addEvent({
        sessionId,
        kind: 'console',
        level,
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
        timestamp: params?.timestamp ? Math.round(params.timestamp) : Date.now(),
        text,
        stackFrames,
      });

      await incrementSessionCounts(sessionId, {
        consoleTotal: 1,
        consoleErrors: 1,
      });
      onTelemetryChange?.(sessionId);
      break;
    }

    default:
      break;
  }
}
