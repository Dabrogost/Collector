import { generateSessionId } from '../shared/util.js';
import {
  getSession,
  updateSession,
  listSessions,
  deleteSession,
  clearAllSessions,
  reconcileStaleRecordingSessions,
} from '../shared/db.js';
import {
  attachAndStartCapture,
  detachCapture,
  handleCdpEvent,
  getActiveSession,
  clearActiveSession,
} from './cdp-collector.js';
import { captureDomAndRuntimeSnapshot } from './dom-extractor.js';

const RECORDING_STATE_KEY = 'recordingState';
const PANEL_PORT_NAME = 're-collector-panel';

const connectedPorts = new Set();
let broadcastTimer = null;

async function getRecordingState() {
  const data = await chrome.storage.session.get(RECORDING_STATE_KEY);
  return data[RECORDING_STATE_KEY] || 'idle';
}

async function setRecordingState(state) {
  await chrome.storage.session.set({ [RECORDING_STATE_KEY]: state });
}

async function setBadge(active) {
  try {
    if (active) {
      await chrome.action.setBadgeText({ text: 'REC' });
      await chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
    } else {
      await chrome.action.setBadgeText({ text: '' });
    }
  } catch {
    // ignore badge errors
  }
}

function isCapturableUrl(url) {
  if (!url || typeof url !== 'string') return false;
  return url.startsWith('http://') || url.startsWith('https://') || url.startsWith('file://');
}

async function buildStatusPayload() {
  let state = await getRecordingState();
  let active = await getActiveSession();

  // Reconcile stale state if debugger detached while SW was suspended
  if (active && state === 'recording') {
    try {
      const targets = await chrome.debugger.getTargets();
      const attached = targets.some((t) => t.tabId === active.tabId && t.attached);
      if (!attached) {
        await updateSession(active.sessionId, (s) =>
          s ? { ...s, status: 'detached', detachReason: 'debugger_not_attached', endedAt: Date.now() } : null,
        );
        await clearActiveSession();
        await setRecordingState('idle');
        await setBadge(false);
        active = null;
        state = 'idle';
      }
    } catch {
      // ignore
    }
  }

  await reconcileStaleRecordingSessions(active?.sessionId || null).catch(() => {});

  const session = active ? await getSession(active.sessionId) : null;
  return {
    recordingState: state,
    activeSession: active,
    session,
  };
}

function broadcastStatusNow() {
  if (connectedPorts.size === 0) return;
  (async () => {
    try {
      const payload = await buildStatusPayload();
      for (const port of connectedPorts) {
        try {
          port.postMessage({ type: 'STATUS_UPDATE', ...payload });
        } catch {
          connectedPorts.delete(port);
        }
      }
    } catch {
      // ignore
    }
  })();
}

function scheduleBroadcast() {
  if (connectedPorts.size === 0) return;
  if (broadcastTimer !== null) return;
  broadcastTimer = setTimeout(() => {
    broadcastTimer = null;
    broadcastStatusNow();
  }, 200);
}

function emitActivityLog(entry) {
  if (connectedPorts.size === 0) return;
  for (const port of connectedPorts) {
    try {
      port.postMessage({ type: 'ACTIVITY_LOG', entry });
    } catch {
      connectedPorts.delete(port);
    }
  }
}

async function finalizeActiveSession({ status = 'completed', detachReason = null } = {}) {
  const active = await getActiveSession();
  if (!active) {
    await setRecordingState('idle');
    await setBadge(false);
    return null;
  }

  const updated = await updateSession(active.sessionId, (s) =>
    s
      ? {
          ...s,
          status: s.endedAt ? s.status : status,
          detachReason: detachReason ?? s.detachReason,
          endedAt: s.endedAt || Date.now(),
        }
      : null,
  );
  await clearActiveSession();
  await setRecordingState('idle');
  await setBadge(false);
  return updated;
}

// Top-level synchronous listener registrations (MV3 requirement)
chrome.runtime.onInstalled.addListener(async () => {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (err) {
    console.warn('setPanelBehavior failed onInstalled:', err);
  }
});

chrome.runtime.onStartup.addListener(async () => {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (err) {
    console.warn('setPanelBehavior failed onStartup:', err);
  }
  await clearActiveSession();
  await setRecordingState('idle');
  await setBadge(false);
  await reconcileStaleRecordingSessions(null).catch(() => {});
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== PANEL_PORT_NAME) return;
  connectedPorts.add(port);
  port.onDisconnect.addListener(() => {
    connectedPorts.delete(port);
  });
  broadcastStatusNow();
});

chrome.debugger.onEvent.addListener((source, method, params) => {
  handleCdpEvent(
    source,
    method,
    params,
    () => {
      scheduleBroadcast();
    },
    emitActivityLog,
  ).catch((err) => {
    console.warn(`CDP event error (${method}):`, err);
  });
});

chrome.debugger.onDetach.addListener(async (source, reason) => {
  const active = await getActiveSession();
  if (!active || active.tabId !== source.tabId) return;
  await finalizeActiveSession({ status: 'detached', detachReason: reason || 'detached' });
  emitActivityLog({
    level: 'warn',
    message: `Debugger detached (${reason || 'unknown'})`,
    timestamp: Date.now(),
  });
  broadcastStatusNow();
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
  if (!changeInfo?.title) return;
  const active = await getActiveSession();
  if (!active || active.tabId !== tabId) return;
  await updateSession(active.sessionId, (s) => (s ? { ...s, title: changeInfo.title } : null)).catch(() => {});
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const active = await getActiveSession();
  if (!active || active.tabId !== tabId) return;
  await finalizeActiveSession({ status: 'detached', detachReason: 'tab_closed' });
  emitActivityLog({
    level: 'warn',
    message: 'Target tab closed; recording finalized.',
    timestamp: Date.now(),
  });
  broadcastStatusNow();
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') return false;

  (async () => {
    try {
      switch (message.type) {
        case 'GET_STATUS': {
          const status = await buildStatusPayload();
          sendResponse({ ok: true, ...status });
          return;
        }

        case 'START_RECORDING': {
          const currentState = await getRecordingState();
          if (currentState !== 'idle') {
            sendResponse({ ok: false, error: `Cannot start while state is "${currentState}".` });
            return;
          }

          await setRecordingState('starting');
          try {
            let tab = null;
            if (typeof message.tabId === 'number') {
              tab = await chrome.tabs.get(message.tabId);
            } else {
              const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
              tab = tabs[0] || null;
            }
            if (!tab || typeof tab.id !== 'number') {
              throw new Error('No active tab found in current window.');
            }
            if (!isCapturableUrl(tab.url)) {
              throw new Error(`Cannot attach debugger to restricted URL: ${tab.url || 'unknown'}`);
            }

            const sessionId = generateSessionId();
            const session = await attachAndStartCapture({
              tab,
              sessionId,
              options: message.options || {},
              reload: Boolean(message.reload),
            });

            await setRecordingState('recording');
            await setBadge(true);
            emitActivityLog({
              level: 'info',
              message: `${message.reload ? 'Reload & Record' : 'Recording'} started on ${session.hostname}`,
              timestamp: Date.now(),
            });
            broadcastStatusNow();
            sendResponse({ ok: true, session });
          } catch (err) {
            await clearActiveSession();
            await setRecordingState('idle');
            await setBadge(false);
            broadcastStatusNow();
            sendResponse({ ok: false, error: err?.message || String(err) });
          }
          return;
        }

        case 'TAKE_SNAPSHOT': {
          const active = await getActiveSession();
          const currentState = await getRecordingState();
          if (!active || currentState !== 'recording') {
            sendResponse({ ok: false, error: 'No active recording session.' });
            return;
          }
          const result = await captureDomAndRuntimeSnapshot({
            tabId: active.tabId,
            sessionId: active.sessionId,
            trigger: 'manual',
            options: active.options || {},
          });
          emitActivityLog({
            level: 'info',
            message: `Captured DOM & runtime snapshot (${result.overlayCount ?? 0} overlays, ${result.globalCount ?? 0} globals)`,
            timestamp: Date.now(),
          });
          broadcastStatusNow();
          sendResponse({ ok: true, snapshot: result });
          return;
        }

        case 'STOP_RECORDING': {
          const currentState = await getRecordingState();
          const active = await getActiveSession();
          if (!active || currentState === 'idle') {
            await finalizeActiveSession({ status: 'completed' });
            sendResponse({ ok: true, session: null });
            return;
          }
          if (currentState === 'stopping') {
            sendResponse({ ok: false, error: 'Stop already in progress.' });
            return;
          }

          await setRecordingState('stopping');
          try {
            // Capture final DOM & runtime snapshot before detaching (SPEC requirement)
            try {
              await captureDomAndRuntimeSnapshot({
                tabId: active.tabId,
                sessionId: active.sessionId,
                trigger: 'auto_stop',
                options: active.options || {},
              });
            } catch (snapErr) {
              console.warn('Auto snapshot before stop failed:', snapErr);
            }

            await detachCapture(active.tabId);
            const session = await finalizeActiveSession({ status: 'completed' });
            emitActivityLog({
              level: 'info',
              message: `Recording stopped (${session?.counts?.requests ?? 0} requests, ${session?.counts?.scripts ?? 0} scripts)`,
              timestamp: Date.now(),
            });
            broadcastStatusNow();
            sendResponse({ ok: true, session });
          } catch (err) {
            await finalizeActiveSession({ status: 'completed', detachReason: 'stop_error' });
            broadcastStatusNow();
            sendResponse({ ok: false, error: err?.message || String(err) });
          }
          return;
        }

        case 'GET_SESSIONS': {
          const active = await getActiveSession();
          await reconcileStaleRecordingSessions(active?.sessionId || null).catch(() => {});
          const sessions = await listSessions();
          sendResponse({ ok: true, sessions });
          return;
        }

        case 'DELETE_SESSION': {
          const active = await getActiveSession();
          if (active && active.sessionId === message.sessionId) {
            sendResponse({ ok: false, error: 'Stop the active recording before deleting this session.' });
            return;
          }
          await deleteSession(message.sessionId);
          sendResponse({ ok: true });
          return;
        }

        case 'CLEAR_ALL_SESSIONS': {
          const active = await getActiveSession();
          if (active) {
            sendResponse({ ok: false, error: 'Stop the active recording before clearing sessions.' });
            return;
          }
          await clearAllSessions();
          sendResponse({ ok: true });
          return;
        }

        default:
          sendResponse({ ok: false, error: `Unknown message type: ${message.type}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || String(err) });
    }
  })();

  return true;
});
