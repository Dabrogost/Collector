import { formatBytes, formatDuration, formatSessionTimestamp } from '../shared/util.js';
import { getSetting, setSetting } from '../shared/db.js';
import {
  pickExportDirectory,
  getSavedExportDirectory,
  verifyDirectoryPermission,
  exportSessionToFolder,
  exportSessionToZip,
} from './exporter.js';

const UI_OPTIONS_KEY = 'uiOptions';
const UI_SPLIT_RATIO_KEY = 'uiSplitRatio';
const SPLIT_DEFAULT_RATIO = 50;
const SPLIT_MIN_RATIO = 15;
const SPLIT_MAX_RATIO = 85;
const SPLIT_MIN_PANEL_PX = 96;
const PANEL_PORT_NAME = 're-collector-panel';

const el = {
  statusBadge: document.getElementById('status-badge'),
  targetUrl: document.getElementById('target-url'),
  errorBanner: document.getElementById('error-banner'),
  errorText: document.getElementById('error-text'),
  btnDismissError: document.getElementById('btn-dismiss-error'),
  btnStart: document.getElementById('btn-start'),
  btnReloadStart: document.getElementById('btn-reload-start'),
  btnSnapshot: document.getElementById('btn-snapshot'),
  btnStop: document.getElementById('btn-stop'),
  statRequests: document.getElementById('stat-requests'),
  stat3p: document.getElementById('stat-3p'),
  statBodies: document.getElementById('stat-bodies'),
  statScripts: document.getElementById('stat-scripts'),
  statErrors: document.getElementById('stat-errors'),
  statSnapshots: document.getElementById('stat-snapshots'),
  optMainHooks: document.getElementById('opt-main-hooks'),
  optSkipBinary: document.getElementById('opt-skip-binary'),
  optCaptureScreenshot: document.getElementById('opt-capture-screenshot'),
  optAttachTargets: document.getElementById('opt-attach-targets'),
  optMaxBodyMb: document.getElementById('opt-max-body-mb'),
  optSanitizeExport: document.getElementById('opt-sanitize-export'),
  btnPickFolder: document.getElementById('btn-pick-folder'),
  exportFolderLabel: document.getElementById('export-folder-label'),
  bottomSplit: document.getElementById('bottom-split'),
  splitResizer: document.getElementById('split-resizer'),
  activityLog: document.getElementById('activity-log'),
  btnClearLog: document.getElementById('btn-clear-log'),
  sessionsCount: document.getElementById('sessions-count'),
  sessionsList: document.getElementById('sessions-list'),
  btnClearAll: document.getElementById('btn-clear-all'),
};

let panelPort = null;
let currentState = 'idle';
let currentActiveSessionId = null;
let clearAllConfirmUntil = 0;
let currentSplitRatio = SPLIT_DEFAULT_RATIO;

function applySplitRatio(ratio) {
  const numeric = Number(ratio);
  const clamped = Number.isFinite(numeric)
    ? Math.min(SPLIT_MAX_RATIO, Math.max(SPLIT_MIN_RATIO, numeric))
    : SPLIT_DEFAULT_RATIO;
  currentSplitRatio = clamped;
  if (el.bottomSplit) {
    el.bottomSplit.style.setProperty('--log-share', clamped.toFixed(2));
  }
  if (el.splitResizer) {
    el.splitResizer.setAttribute('aria-valuenow', String(Math.round(clamped)));
  }
}

async function saveSplitRatio() {
  await setSetting(UI_SPLIT_RATIO_KEY, currentSplitRatio);
}

function isCapturableUrl(url) {
  if (!url || typeof url !== 'string') return false;
  return url.startsWith('http://') || url.startsWith('https://') || url.startsWith('file://');
}

function showError(msg) {
  el.errorText.textContent = String(msg || 'Unknown error');
  el.errorBanner.hidden = false;
}

function hideError() {
  el.errorBanner.hidden = true;
  el.errorText.textContent = '';
}

function appendLog(message, level = 'info', timestamp = Date.now()) {
  const li = document.createElement('li');
  if (level === 'warn') li.className = 'log-warn';
  if (level === 'error') li.className = 'log-error';
  const timeStr = new Date(timestamp).toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  li.textContent = `[${timeStr}] ${message}`;
  el.activityLog.prepend(li);
  while (el.activityLog.children.length > 50) {
    el.activityLog.lastElementChild.remove();
  }
}

function readOptionsFromDom() {
  const parsed = Number.parseInt(el.optMaxBodyMb.value, 10);
  const clamped = Number.isFinite(parsed) ? Math.min(50, Math.max(1, parsed)) : 3;
  el.optMaxBodyMb.value = String(clamped);
  return {
    mainHooks: Boolean(el.optMainHooks.checked),
    skipBinaryMedia: Boolean(el.optSkipBinary.checked),
    captureScreenshot: Boolean(el.optCaptureScreenshot.checked),
    attachChildTargets: Boolean(el.optAttachTargets.checked),
    maxBodyMb: clamped,
    sanitizeExport: Boolean(el.optSanitizeExport.checked),
  };
}

async function saveOptionsToDb() {
  await setSetting(UI_OPTIONS_KEY, readOptionsFromDom());
}

async function loadOptionsFromDb() {
  const saved = await getSetting(UI_OPTIONS_KEY, null);
  if (saved && typeof saved === 'object') {
    el.optMainHooks.checked = Boolean(saved.mainHooks);
    el.optSkipBinary.checked = saved.skipBinaryMedia !== false;
    el.optCaptureScreenshot.checked = saved.captureScreenshot !== false;
    el.optAttachTargets.checked = saved.attachChildTargets !== false;
    const clamped = Math.min(50, Math.max(1, Number(saved.maxBodyMb) || 3));
    el.optMaxBodyMb.value = String(clamped);
    el.optSanitizeExport.checked = Boolean(saved.sanitizeExport);
  }
  const savedSplitRatio = await getSetting(UI_SPLIT_RATIO_KEY, SPLIT_DEFAULT_RATIO);
  applySplitRatio(savedSplitRatio);
}

async function refreshFolderLabel() {
  try {
    const handle = await getSavedExportDirectory();
    if (!handle) {
      el.exportFolderLabel.textContent = 'None selected (ZIP fallback ready)';
      return;
    }
    const granted = await verifyDirectoryPermission(handle, false);
    el.exportFolderLabel.textContent = granted
      ? `Folder: ${handle.name} (ready)`
      : `Folder: ${handle.name} (click Export to re-authorize)`;
  } catch {
    el.exportFolderLabel.textContent = 'None selected (ZIP fallback ready)';
  }
}

async function updateIdleTargetTabUrl() {
  if (currentState !== 'idle') return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = tab?.url || '';
    if (!url) {
      el.targetUrl.textContent = 'No active tab';
      el.targetUrl.title = '';
    } else if (!isCapturableUrl(url)) {
      el.targetUrl.textContent = `Restricted tab: ${url}`;
      el.targetUrl.title = url;
    } else {
      el.targetUrl.textContent = `Ready: ${url}`;
      el.targetUrl.title = url;
    }
  } catch {
    el.targetUrl.textContent = 'No active capture';
    el.targetUrl.title = '';
  }
}

function renderStatus({ recordingState, activeSession, session }) {
  currentState = recordingState || 'idle';
  currentActiveSessionId = activeSession?.sessionId || session?.id || null;
  const isRecording = currentState === 'recording';
  const isBusy = currentState === 'starting' || currentState === 'stopping';

  el.statusBadge.textContent = currentState.toUpperCase();
  el.statusBadge.className = `badge ${
    isRecording ? 'badge-recording' : isBusy ? 'badge-busy' : 'badge-idle'
  }`;

  el.btnStart.disabled = currentState !== 'idle';
  el.btnReloadStart.disabled = currentState !== 'idle';
  el.btnSnapshot.disabled = !isRecording;
  el.btnStop.disabled = !isRecording;

  el.optMainHooks.disabled = currentState !== 'idle';
  el.optSkipBinary.disabled = currentState !== 'idle';
  el.optCaptureScreenshot.disabled = currentState !== 'idle';
  el.optAttachTargets.disabled = currentState !== 'idle';
  el.optMaxBodyMb.disabled = currentState !== 'idle';

  const target = session?.url || activeSession?.url || '';
  if (target) {
    el.targetUrl.textContent = target;
    el.targetUrl.title = target;
  } else {
    updateIdleTargetTabUrl();
  }

  const counts = session?.counts || {};
  el.statRequests.textContent = String(counts.requests ?? 0);
  el.stat3p.textContent = String(counts.thirdPartyRequests ?? 0);
  el.statBodies.textContent = String(counts.bodies ?? 0);
  el.statScripts.textContent = String(counts.scripts ?? 0);
  el.statErrors.textContent = String(counts.consoleErrors ?? 0);
  el.statSnapshots.textContent = String(counts.snapshots ?? 0);
}

async function sendSwMessage(payload) {
  const res = await chrome.runtime.sendMessage(payload);
  if (!res || !res.ok) {
    throw new Error(res?.error || 'Background request failed');
  }
  return res;
}

async function refreshSessions() {
  try {
    const { sessions } = await sendSwMessage({ type: 'GET_SESSIONS' });
    el.sessionsCount.textContent = String(sessions.length);
    el.sessionsList.textContent = '';

    if (sessions.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No saved sessions yet.';
      el.sessionsList.appendChild(empty);
      return;
    }

    for (const sess of sessions) {
      const card = document.createElement('div');
      card.className = 'session-card';

      const top = document.createElement('div');
      top.className = 'session-top';

      const host = document.createElement('span');
      host.className = 'session-host';
      host.textContent = sess.hostname || 'unknown-host';
      host.title = sess.url || '';

      const time = document.createElement('span');
      time.className = 'session-time';
      time.textContent = formatSessionTimestamp(sess.startedAt || Date.now());

      top.append(host, time);

      const meta = document.createElement('div');
      meta.className = 'session-meta';
      const c = sess.counts || {};
      const dur = sess.endedAt && sess.startedAt ? formatDuration(sess.endedAt - sess.startedAt) : sess.status;
      const bodySizePart = c.bodyBytes > 0 ? ` (${formatBytes(c.bodyBytes)})` : '';
      meta.textContent = `${c.requests ?? 0} req (${c.thirdPartyRequests ?? 0} 3P) · ${c.bodies ?? 0} bodies${bodySizePart} · ${c.scripts ?? 0} js · ${dur}`;

      const actions = document.createElement('div');
      actions.className = 'session-actions';

      const btnFolder = document.createElement('button');
      btnFolder.type = 'button';
      btnFolder.className = 'btn btn-sm btn-accent';
      btnFolder.textContent = 'Folder';
      btnFolder.addEventListener('click', async () => {
        hideError();
        btnFolder.disabled = true;
        btnFolder.textContent = 'Preparing...';
        try {
          const sanitize = Boolean(el.optSanitizeExport.checked);
          const info = await exportSessionToFolder(sess.id, {
            sanitize,
            onProgress: ({ written, total }) => {
              btnFolder.textContent = `${written}/${total}`;
            },
          });
          await refreshFolderLabel();
          appendLog(
            `Exported ${info.fileCount} files${sanitize ? ' (sanitized)' : ''} to ${info.folderName}/${info.relativePath}`,
          );
        } catch (err) {
          showError(err.message);
          appendLog(`Folder export failed: ${err.message}`, 'error');
        } finally {
          await refreshFolderLabel();
          btnFolder.textContent = 'Folder';
          btnFolder.disabled = false;
        }
      });

      const btnZip = document.createElement('button');
      btnZip.type = 'button';
      btnZip.className = 'btn btn-sm';
      btnZip.textContent = 'ZIP';
      btnZip.addEventListener('click', async () => {
        hideError();
        btnZip.disabled = true;
        btnZip.textContent = 'Zipping...';
        try {
          const sanitize = Boolean(el.optSanitizeExport.checked);
          const info = await exportSessionToZip(sess.id, { sanitize });
          appendLog(`Downloaded ${info.filename} (${info.fileCount} files${sanitize ? ', sanitized' : ''})`);
        } catch (err) {
          showError(err.message);
          appendLog(`ZIP export failed: ${err.message}`, 'error');
        } finally {
          btnZip.textContent = 'ZIP';
          btnZip.disabled = false;
        }
      });

      const btnDel = document.createElement('button');
      btnDel.type = 'button';
      btnDel.className = 'btn btn-sm btn-danger-outline';
      btnDel.textContent = 'Delete';
      btnDel.disabled = Boolean(currentActiveSessionId && sess.id === currentActiveSessionId);
      btnDel.addEventListener('click', async () => {
        hideError();
        btnDel.disabled = true;
        try {
          await sendSwMessage({ type: 'DELETE_SESSION', sessionId: sess.id });
          await refreshSessions();
        } catch (err) {
          showError(err.message);
          btnDel.disabled = false;
        }
      });

      actions.append(btnFolder, btnZip, btnDel);
      card.append(top, meta, actions);
      el.sessionsList.appendChild(card);
    }
  } catch (err) {
    showError(err.message);
  }
}

function connectKeepAlivePort() {
  if (panelPort) return;
  panelPort = chrome.runtime.connect({ name: PANEL_PORT_NAME });
  panelPort.onMessage.addListener((msg) => {
    if (!msg) return;
    if (msg.type === 'STATUS_UPDATE') {
      const wasRecording = currentState === 'recording';
      renderStatus(msg);
      if (wasRecording && msg.recordingState === 'idle') {
        refreshSessions();
      }
    } else if (msg.type === 'ACTIVITY_LOG' && msg.entry) {
      appendLog(msg.entry.message, msg.entry.level, msg.entry.timestamp);
    }
  });
  panelPort.onDisconnect.addListener(() => {
    panelPort = null;
    setTimeout(connectKeepAlivePort, 1000);
  });
}

async function handleStart(reload) {
  hideError();
  try {
    const options = readOptionsFromDom();
    await saveOptionsToDb();
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await sendSwMessage({
      type: 'START_RECORDING',
      reload,
      options,
      tabId: typeof activeTab?.id === 'number' ? activeTab.id : undefined,
    });
    const status = await sendSwMessage({ type: 'GET_STATUS' });
    renderStatus(status);
    await refreshSessions();
  } catch (err) {
    showError(err.message);
    appendLog(err.message, 'error');
  }
}

el.btnStart.addEventListener('click', () => handleStart(false));
el.btnReloadStart.addEventListener('click', () => handleStart(true));

el.btnSnapshot.addEventListener('click', async () => {
  hideError();
  el.btnSnapshot.disabled = true;
  try {
    await sendSwMessage({ type: 'TAKE_SNAPSHOT' });
    const status = await sendSwMessage({ type: 'GET_STATUS' });
    renderStatus(status);
  } catch (err) {
    showError(err.message);
    appendLog(`Snapshot failed: ${err.message}`, 'error');
  } finally {
    if (currentState === 'recording') {
      el.btnSnapshot.disabled = false;
    }
  }
});

el.btnStop.addEventListener('click', async () => {
  hideError();
  el.btnStop.disabled = true;
  el.btnSnapshot.disabled = true;
  try {
    await sendSwMessage({ type: 'STOP_RECORDING' });
    const status = await sendSwMessage({ type: 'GET_STATUS' });
    renderStatus(status);
    await refreshSessions();
  } catch (err) {
    showError(err.message);
    appendLog(`Stop failed: ${err.message}`, 'error');
  }
});

el.btnDismissError.addEventListener('click', hideError);
el.btnClearLog.addEventListener('click', () => {
  el.activityLog.textContent = '';
});

el.optMainHooks.addEventListener('change', saveOptionsToDb);
el.optSkipBinary.addEventListener('change', saveOptionsToDb);
el.optCaptureScreenshot.addEventListener('change', saveOptionsToDb);
el.optAttachTargets.addEventListener('change', saveOptionsToDb);
el.optMaxBodyMb.addEventListener('change', saveOptionsToDb);
el.optSanitizeExport.addEventListener('change', saveOptionsToDb);

el.btnPickFolder.addEventListener('click', async () => {
  hideError();
  try {
    const handle = await pickExportDirectory();
    await refreshFolderLabel();
    appendLog(`Selected export folder: ${handle.name}`);
  } catch (err) {
    if (err?.name !== 'AbortError') {
      showError(err.message);
    }
  }
});

el.btnClearAll.addEventListener('click', async () => {
  hideError();
  const now = Date.now();
  if (now > clearAllConfirmUntil) {
    clearAllConfirmUntil = now + 4000;
    el.btnClearAll.textContent = 'Confirm Clear';
    setTimeout(() => {
      if (Date.now() >= clearAllConfirmUntil) {
        el.btnClearAll.textContent = 'Clear All';
      }
    }, 4100);
    return;
  }

  clearAllConfirmUntil = 0;
  el.btnClearAll.textContent = 'Clear All';
  try {
    await sendSwMessage({ type: 'CLEAR_ALL_SESSIONS' });
    await refreshSessions();
    appendLog('Cleared all saved sessions.');
  } catch (err) {
    showError(err.message);
  }
});

chrome.tabs.onActivated.addListener(() => {
  updateIdleTargetTabUrl();
});

chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (tab?.active && (changeInfo.url || changeInfo.status === 'complete')) {
    updateIdleTargetTabUrl();
  }
});

function setupSplitResizer() {
  const resizer = el.splitResizer;
  const container = el.bottomSplit;
  if (!resizer || !container) return;

  let isDragging = false;

  const updateFromClientY = (clientY) => {
    const containerRect = container.getBoundingClientRect();
    const resizerHeight = resizer.getBoundingClientRect().height;
    const available = containerRect.height - resizerHeight;
    if (available <= 0) return;

    const rawTop = clientY - containerRect.top - resizerHeight / 2;
    const minTop = Math.max((available * SPLIT_MIN_RATIO) / 100, SPLIT_MIN_PANEL_PX);
    const maxTop = Math.min((available * SPLIT_MAX_RATIO) / 100, available - SPLIT_MIN_PANEL_PX);
    const clampedTop = maxTop >= minTop
      ? Math.min(maxTop, Math.max(minTop, rawTop))
      : available / 2;

    applySplitRatio((clampedTop / available) * 100);
  };

  resizer.addEventListener('pointerdown', (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    isDragging = true;
    resizer.classList.add('is-dragging');
    document.body.style.userSelect = 'none';
    resizer.setPointerCapture(ev.pointerId);
  });

  resizer.addEventListener('pointermove', (ev) => {
    if (!isDragging) return;
    updateFromClientY(ev.clientY);
  });

  const endDrag = (ev) => {
    if (!isDragging) return;
    isDragging = false;
    resizer.classList.remove('is-dragging');
    document.body.style.userSelect = '';
    if (resizer.hasPointerCapture(ev.pointerId)) {
      resizer.releasePointerCapture(ev.pointerId);
    }
    saveSplitRatio().catch(() => {});
  };

  resizer.addEventListener('pointerup', endDrag);
  resizer.addEventListener('pointercancel', endDrag);

  resizer.addEventListener('dblclick', () => {
    applySplitRatio(SPLIT_DEFAULT_RATIO);
    saveSplitRatio().catch(() => {});
  });

  resizer.addEventListener('keydown', (ev) => {
    let nextRatio = null;
    if (ev.key === 'ArrowUp') nextRatio = currentSplitRatio - 5;
    else if (ev.key === 'ArrowDown') nextRatio = currentSplitRatio + 5;
    else if (ev.key === 'Home') nextRatio = SPLIT_MIN_RATIO;
    else if (ev.key === 'End') nextRatio = SPLIT_MAX_RATIO;
    else if (ev.key === 'Enter' || ev.key === '0') nextRatio = SPLIT_DEFAULT_RATIO;
    if (nextRatio === null) return;

    ev.preventDefault();
    applySplitRatio(nextRatio);
    saveSplitRatio().catch(() => {});
  });
}

setupSplitResizer();

async function init() {
  await loadOptionsFromDb();
  await refreshFolderLabel();
  connectKeepAlivePort();
  try {
    const status = await sendSwMessage({ type: 'GET_STATUS' });
    renderStatus(status);
  } catch (err) {
    showError(err.message);
  }
  await refreshSessions();
}

init();
