import { getHostname, getRegistrableDomain, isMediaOrManifestRequest } from './classify.js';
import { formatDuration, mergeChildTargetEvents, truncateString } from './util.js';
import { analyzePrivacyAndTracking } from './privacy-intel.js';
import { buildKillTree } from './kill-tree.js';
import { isActionableCosmeticCandidate } from './filter-gen.js';

function mdCell(val) {
  return String(val ?? '')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/\r?\n/g, ' ')
    .trim();
}

function isInternalCollectorUrl(url) {
  return String(url || '').startsWith('__devtools_re_collector_internal__');
}

function isWrapperInitiatorUrl(url) {
  const s = String(url || '');
  return !s || s.startsWith('chrome-extension://') || isInternalCollectorUrl(s);
}

function isBlockedByClient(req) {
  return Boolean(req?.failed) && /ERR_BLOCKED_BY_CLIENT/i.test(String(req?.errorText || ''));
}

function formatRequestStatusCell(req) {
  if (req?.status !== null && req?.status !== undefined) return String(req.status);
  if (req?.failed && req?.errorText) {
    return String(req.errorText).replace(/^net::/i, '');
  }
  return '-';
}

function pickBestInitiatorFrame(req) {
  const init = req?.initiator;
  if (!init) return null;
  const stack = Array.isArray(init.stack) ? init.stack : [];
  for (const frame of stack) {
    if (frame?.url && !isWrapperInitiatorUrl(frame.url)) {
      return frame;
    }
  }
  if (init.url && !isWrapperInitiatorUrl(init.url)) {
    return {
      url: init.url,
      lineNumber: init.lineNumber,
      columnNumber: init.columnNumber,
    };
  }
  // Fallback: prefer an external extension frame over our own internal MAIN-world hook wrapper
  for (const frame of stack) {
    if (frame?.url && !isInternalCollectorUrl(frame.url)) {
      return frame;
    }
  }
  if (init.url && !isInternalCollectorUrl(init.url)) {
    return {
      url: init.url,
      lineNumber: init.lineNumber,
      columnNumber: init.columnNumber,
    };
  }
  if (stack.length > 0 && stack[0]?.url) return stack[0];
  if (init.url) {
    return {
      url: init.url,
      lineNumber: init.lineNumber,
      columnNumber: init.columnNumber,
    };
  }
  return null;
}

function formatInitiatorLocation(req) {
  const init = req?.initiator;
  if (!init) return 'unknown';
  const best = pickBestInitiatorFrame(req);
  if (!best?.url) return init.type || 'other';
  const line = best.lineNumber;
  const col = best.columnNumber;
  const loc = line !== null && line !== undefined ? `:${line}${col !== null && col !== undefined ? `:${col}` : ''}` : '';
  return `${best.url}${loc}`;
}

function formatStackTop(frames) {
  if (!Array.isArray(frames) || frames.length === 0) return '(no stack)';
  const f = frames[0];
  const fn = f.functionName || '(anonymous)';
  const url = f.url || '<eval>';
  const line = f.lineNumber ?? '?';
  const col = f.columnNumber ?? '?';
  return `${fn} @ ${url}:${line}:${col}`;
}

function endpointSignature(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (!u.origin || u.origin === 'null') {
      return String(rawUrl || '').split('?')[0];
    }
    return `${u.origin}${u.pathname}`;
  } catch {
    return String(rawUrl || '').split('?')[0];
  }
}

function dedupeScriptsByHash(list) {
  const seen = new Set();
  const out = [];
  for (const sc of list) {
    const key = sc?.hash || sc?.scriptId || '';
    if (key && seen.has(key)) continue;
    if (key) seen.add(key);
    out.push(sc);
  }
  return out;
}

/**
 * Generate the RE & Ad-Block summary.md brief with all SPEC sections plus RE/ad-block leads.
 * @param {{ session: object, requests?: object[], scripts?: object[], events?: object[], latestSnapshot?: object | null }} params
 * @returns {string}
 */
export function generateSummaryMarkdown({
  session,
  requests = [],
  scripts = [],
  events = [],
  latestSnapshot = null,
  bodiesByHash = null,
  privacyIntel = null,
  killTree = null,
}) {
  const intel =
    privacyIntel ||
    analyzePrivacyAndTracking({ session, requests, scripts, events, latestSnapshot, bodiesByHash });
  const kt = killTree || buildKillTree({ session, requests, scripts, events, privacyIntel: intel });
  const lines = [];
  const totalRequests = requests.length;
  const thirdPartyCount = requests.filter((r) => r.isThirdParty).length;
  const firstPartyCount = totalRequests - thirdPartyCount;
  const blockedByClientReqs = requests.filter((r) => isBlockedByClient(r));
  const otherFailedCount = requests.filter((r) => r.failed && !isBlockedByClient(r)).length;
  const capturedBodiesCount = requests.filter((r) => Boolean(r.bodyHash)).length;
  const durationMs =
    session?.endedAt && session?.startedAt
      ? Math.max(0, session.endedAt - session.startedAt)
      : 0;
  const targetEvents = mergeChildTargetEvents(events);
  const wsSseEvents = events.filter((e) => e.kind === 'ws' || e.kind === 'sse');
  const wsFramesCount = wsSseEvents.filter(
    (e) => e.wsEvent === 'frame_sent' || e.wsEvent === 'frame_received' || e.wsEvent === 'sse_message',
  ).length;
  const storage = latestSnapshot?.storage || {};
  const idbList = Array.isArray(storage.indexedDB) ? storage.indexedDB : [];
  const cacheList = Array.isArray(storage.caches) ? storage.caches : [];
  const swList = Array.isArray(storage.serviceWorkers) ? storage.serviceWorkers : [];

  // 1. Capture Metadata
  const effectiveHost = session?.initialHostname || session?.hostname || 'unknown-host';
  lines.push(`# RE & Ad-Block Summary: ${effectiveHost}`);
  lines.push('');
  lines.push('## 1. Capture Metadata');
  lines.push('');
  lines.push(`- **URL:** \`${session?.url || 'N/A'}\``);
  lines.push(`- **Hostname:** \`${effectiveHost}\``);
  if (session?.label) {
    lines.push(`- **Run Label:** \`${mdCell(session.label)}\``);
  }
  if (Array.isArray(session?.topNavigations) && session.topNavigations.length > 0) {
    lines.push(
      `- **Cross-Origin Top-Frame Redirects (${session.topNavigations.length}):** ${session.topNavigations.slice(0, 5).map((n) => `\`${mdCell(n.fromHost)}\` -> \`${mdCell(truncateString(n.toUrl, 120))}\``).join('; ')}`,
    );
  }
  lines.push(`- **Session ID:** \`${session?.id || 'N/A'}\``);
  lines.push(`- **Started:** ${session?.startedAt ? new Date(session.startedAt).toISOString() : 'N/A'}`);
  lines.push(`- **Ended:** ${session?.endedAt ? new Date(session.endedAt).toISOString() : 'N/A'}`);
  lines.push(`- **Duration:** ${durationMs ? formatDuration(durationMs) : 'N/A'}`);
  lines.push(`- **Status:** ${session?.status || 'unknown'}${session?.detachReason ? ` (${session.detachReason})` : ''}`);
  if (session?.sanitized) {
    lines.push('- **Sanitized for Sharing:** Yes (cookies, auth headers, storage values, JWTs, emails, extension IDs, and screenshot redacted)');
  }
  const failureSummaryParts = [];
  if (blockedByClientReqs.length > 0) failureSummaryParts.push(`${blockedByClientReqs.length} blocked by client`);
  if (otherFailedCount > 0) failureSummaryParts.push(`${otherFailedCount} other failed`);
  lines.push(
    `- **Requests:** ${totalRequests} total (${firstPartyCount} first-party, ${thirdPartyCount} third-party${failureSummaryParts.length ? `, ${failureSummaryParts.join(', ')}` : ''})`,
  );
  lines.push(`- **Captured Bodies:** ${capturedBodiesCount}`);
  lines.push(`- **Captured Scripts:** ${scripts.length}`);
  lines.push(`- **Child Targets (OOPIFs / Workers):** ${targetEvents.length}`);
  lines.push(`- **WebSocket / SSE Frames:** ${wsFramesCount}`);
  lines.push(`- **Viewport Screenshot:** ${latestSnapshot?.screenshotHash ? `dom/screenshot.${latestSnapshot.screenshotExt || 'webp'}` : 'Not captured'}`);
  const hookModeLabel = session?.options?.mainHooks
    ? (session.options.deepHooks ? 'Enabled (Deep)' : 'Enabled (Light)')
    : 'Disabled';
  lines.push(`- **MAIN-world Hooks:** ${hookModeLabel}`);
  const adSlotAudit = latestSnapshot?.overlays?.adSlotAudit;
  if (adSlotAudit && typeof adSlotAudit === 'object') {
    lines.push(
      `- **Ad-Slot Visibility Audit:** ${adSlotAudit.visibleCount ?? 0} visible, ${adSlotAudit.collapsedCount ?? 0} collapsed (body visible: ${adSlotAudit.bodyVisible ? 'yes' : 'no'}, adopted stylesheets: ${adSlotAudit.adoptedStyleSheetCount ?? 0})`,
    );
  }
  lines.push(
    `- **Storage:** ${Array.isArray(storage.cookies) ? storage.cookies.length : 0} cookies, ${storage.localStorage?.count ?? 0} localStorage, ${storage.sessionStorage?.count ?? 0} sessionStorage, ${idbList.length} IndexedDB DBs${idbList.length ? ` (${idbList.slice(0, 6).map((d) => d.name).join(', ')})` : ''}, ${cacheList.length} caches, ${swList.length} service workers`,
  );
  lines.push('');

  // 2. Third-Party Domains Table
  lines.push('## 2. Third-Party Domains');
  lines.push('');
  const domainMap = new Map();
  for (const req of requests) {
    if (!req.isThirdParty) continue;
    const host = getHostname(req.url) || 'unknown';
    let entry = domainMap.get(host);
    if (!entry) {
      entry = { domain: host, count: 0, blockedCount: 0, resourceTypes: new Set(), tags: new Set() };
      domainMap.set(host, entry);
    }
    entry.count += 1;
    if (isBlockedByClient(req)) entry.blockedCount += 1;
    if (req.resourceType) entry.resourceTypes.add(req.resourceType);
    for (const tag of req.tags || []) {
      entry.tags.add(tag);
    }
  }
  const domainRows = Array.from(domainMap.values()).sort((a, b) => b.count - a.count);
  if (domainRows.length === 0) {
    lines.push('_No third-party requests captured._');
  } else {
    lines.push('| Domain | Requests | Blocked | Resource Types | Tags |');
    lines.push('| --- | ---: | ---: | --- | --- |');
    for (const row of domainRows.slice(0, 60)) {
      lines.push(
        `| \`${mdCell(row.domain)}\` | ${row.count} | ${row.blockedCount} | ${mdCell(Array.from(row.resourceTypes).join(', '))} | ${mdCell(Array.from(row.tags).join(', '))} |`,
      );
    }
  }
  lines.push('');

  // 3. Manifest & Media Endpoints (collapsed by method + status + origin/pathname + initiator)
  lines.push('## 3. Manifest & Media Endpoints');
  lines.push('');
  const mediaReqs = requests.filter((r) => isMediaOrManifestRequest(r));
  if (mediaReqs.length === 0) {
    lines.push('_No `.m3u8`, `.mpd`, or media API endpoints detected._');
  } else {
    const groupedMedia = new Map();
    for (const req of mediaReqs) {
      const method = req.method || 'GET';
      const status = formatRequestStatusCell(req);
      const initLoc = formatInitiatorLocation(req);
      const sig = endpointSignature(req.url);
      const groupKey = `${method}\0${status}\0${sig}\0${initLoc}`;
      const existing = groupedMedia.get(groupKey);
      if (existing) {
        existing.count += 1;
      } else {
        groupedMedia.set(groupKey, {
          count: 1,
          method,
          status,
          tagStr: (req.tags || []).join(', ') || req.mimeType || req.resourceType || '',
          sampleUrl: req.url,
          initLoc,
        });
      }
    }
    const mediaRows = Array.from(groupedMedia.values());
    lines.push('| Count | Method | Status | Type / Tags | Endpoint | Initiator |');
    lines.push('| ---: | --- | ---: | --- | --- | --- |');
    for (const row of mediaRows.slice(0, 50)) {
      lines.push(
        `| ${row.count} | ${mdCell(row.method)} | ${mdCell(row.status)} | ${mdCell(row.tagStr)} | \`${mdCell(truncateString(row.sampleUrl, 160))}\` | \`${mdCell(truncateString(row.initLoc, 130))}\` |`,
      );
    }
  }
  lines.push('');

  // 4. Top Script Initiators
  lines.push('## 4. Top Script Initiators');
  lines.push('');
  const initiatorMap = new Map();
  for (const req of requests) {
    const isXhrFetch =
      req.resourceType === 'XHR' ||
      req.resourceType === 'Fetch' ||
      (req.tags || []).includes('xhr/fetch');
    if (!req.isThirdParty && !isXhrFetch) continue;
    const initUrl = pickBestInitiatorFrame(req)?.url || '';
    if (!initUrl) continue;
    let stat = initiatorMap.get(initUrl);
    if (!stat) {
      stat = { url: initUrl, total: 0, thirdParty: 0, xhrFetch: 0 };
      initiatorMap.set(initUrl, stat);
    }
    stat.total += 1;
    if (req.isThirdParty) stat.thirdParty += 1;
    if (isXhrFetch) stat.xhrFetch += 1;
  }
  const topInitiators = Array.from(initiatorMap.values()).sort((a, b) => b.total - a.total);
  if (topInitiators.length === 0) {
    lines.push('_No script initiators recorded for third-party or XHR/fetch requests._');
  } else {
    lines.push('| Initiator Script | Total | 3P Requests | XHR/Fetch |');
    lines.push('| --- | ---: | ---: | ---: |');
    for (const item of topInitiators.slice(0, 25)) {
      lines.push(
        `| \`${mdCell(truncateString(item.url, 160))}\` | ${item.total} | ${item.thirdParty} | ${item.xhrFetch} |`,
      );
    }
  }
  lines.push('');

  // 5. Inline / Eval / Dynamic & Obfuscated Scripts
  lines.push('## 5. Inline / Eval / Dynamic Scripts');
  lines.push('');
  const dynamicScripts = dedupeScriptsByHash(
    scripts
      .filter((s) => s.isEval || s.isBlob || s.isInline || !s.url)
      .sort((a, b) => (b.length || 0) - (a.length || 0)),
  );
  if (dynamicScripts.length === 0) {
    lines.push('_No inline, eval, or blob scripts captured._');
  } else {
    lines.push('| Kind | Script ID | Length | Hash (12) | URL / Context |');
    lines.push('| --- | --- | ---: | --- | --- |');
    for (const sc of dynamicScripts.slice(0, 50)) {
      const kind = sc.isBlob ? 'blob' : sc.isEval ? 'eval/VM' : sc.isInline ? 'inline' : 'dynamic';
      lines.push(
        `| ${kind} | \`${mdCell(sc.scriptId)}\` | ${sc.length ?? 0} | \`${mdCell((sc.hash || '').slice(0, 12))}\` | \`${mdCell(truncateString(sc.url || '(anonymous eval)', 140))}\` |`,
      );
    }
    if (dynamicScripts.length > 50) {
      lines.push('');
      lines.push(`_Showing largest 50 of ${dynamicScripts.length} unique inline/eval/blob scripts (see \`scripts/index.json\` for all)._`);
    }
  }
  lines.push('');

  const obfuscatedScripts = dedupeScriptsByHash(
    scripts
      .filter((s) => (s.obfuscationScore || 0) >= 35)
      .sort((a, b) => (b.obfuscationScore || 0) - (a.obfuscationScore || 0)),
  );
  if (obfuscatedScripts.length > 0) {
    lines.push('### Flagged Obfuscated Scripts');
    lines.push('');
    lines.push('| Score | Signals | Length | Hash (12) | URL / Context |');
    lines.push('| ---: | --- | ---: | --- | --- |');
    for (const sc of obfuscatedScripts.slice(0, 25)) {
      lines.push(
        `| ${sc.obfuscationScore} | ${mdCell((sc.obfuscationSignals || []).join(', '))} | ${sc.length ?? 0} | \`${mdCell((sc.hash || '').slice(0, 12))}\` | \`${mdCell(truncateString(sc.url || '(anonymous eval)', 140))}\` |`,
      );
    }
    lines.push('');
  }

  // 6. Detected Overlays & Ad Candidates
  lines.push('## 6. Detected Overlays & Ad Candidates');
  lines.push('');
  const scrollLock = latestSnapshot?.overlays?.scrollLock;
  if (scrollLock) {
    lines.push(
      `- **Scroll-Lock Detected:** ${scrollLock.locked ? 'Yes' : 'No'} (\`html\` overflow: \`${scrollLock.html?.overflow || 'visible'}\`, \`body\` overflow: \`${scrollLock.body?.overflow || 'visible'}\`)`,
    );
    lines.push('');
  }
  const overlayCandidates = latestSnapshot?.overlays?.candidates || [];
  if (overlayCandidates.length === 0) {
    lines.push('_No overlay or ad element candidates detected in DOM snapshots._');
  } else {
    lines.push('| Tag | Reasons | Pos / Z-Index | Viewport % | Listeners | Selector |');
    lines.push('| --- | --- | --- | ---: | ---: | --- |');
    for (const cand of overlayCandidates.slice(0, 40)) {
      const posZ = `${cand.computed?.position || 'static'} / ${cand.computed?.zIndex ?? 'auto'}`;
      const pct = `${((cand.rect?.viewportCoverageRatio || 0) * 100).toFixed(1)}%`;
      const listenerCount = Array.isArray(cand.eventListeners) ? cand.eventListeners.length : 0;
      lines.push(
        `| \`${mdCell(cand.tag)}\` | ${mdCell((cand.reasons || []).join(', '))} | ${mdCell(posZ)} | ${pct} | ${listenerCount} | \`${mdCell(truncateString(cand.selector, 120))}\` |`,
      );
    }
  }
  lines.push('');

  // 7. Non-Native Window Globals
  lines.push('## 7. Non-Native Window Globals');
  lines.push('');
  const globalsList = latestSnapshot?.globals?.globals || [];
  if (globalsList.length === 0) {
    lines.push('_No non-native window globals recorded._');
  } else {
    const grouped = new Map();
    for (const g of globalsList) {
      const groupKey = g.type === 'function' ? 'Functions' : g.type === 'object' ? 'Objects / Instances' : 'Primitives & Other';
      if (!grouped.has(groupKey)) grouped.set(groupKey, []);
      grouped.get(groupKey).push(g);
    }
    for (const [groupName, items] of grouped.entries()) {
      lines.push(`### ${groupName} (${items.length})`);
      lines.push('');
      for (const item of items.slice(0, 40)) {
        const ctor = item.ctor ? ` (${item.ctor})` : '';
        const previewStr = item.preview === undefined ? 'undefined' : JSON.stringify(item.preview);
        lines.push(`- \`${item.key}\`${ctor}: \`${mdCell(truncateString(previewStr, 120))}\``);
      }
      if (items.length > 40) {
        lines.push(`- _...and ${items.length - 40} more_`);
      }
      lines.push('');
    }
  }

  // 8. Console Errors & Exceptions
  lines.push('## 8. Console Errors & Exceptions');
  lines.push('');
  const errorEvents = events.filter(
    (ev) => ev.kind === 'exception' || (ev.kind === 'console' && (ev.level === 'error' || ev.level === 'assert')),
  );
  if (errorEvents.length === 0) {
    lines.push('_No console errors or uncaught exceptions captured._');
  } else {
    const dedup = new Map();
    for (const ev of errorEvents) {
      const loc = formatStackTop(ev.stackFrames);
      const key = `${ev.text || ''}\0${loc}`;
      const existing = dedup.get(key);
      if (existing) {
        existing.count += 1;
      } else {
        dedup.set(key, {
          kind: ev.kind,
          text: ev.text || 'Error',
          location: loc,
          count: 1,
        });
      }
    }
    const sortedErrors = Array.from(dedup.values()).sort((a, b) => b.count - a.count);
    lines.push('| Count | Kind | Message | Stack Location |');
    lines.push('| ---: | --- | --- | --- |');
    for (const item of sortedErrors.slice(0, 30)) {
      lines.push(
        `| ${item.count} | ${mdCell(item.kind)} | ${mdCell(truncateString(item.text, 160))} | \`${mdCell(truncateString(item.location, 140))}\` |`,
      );
    }
  }
  lines.push('');

  // 9. Child Targets, WebSockets & SSE
  lines.push('## 9. Child Targets, WebSockets & SSE');
  lines.push('');
  if (targetEvents.length === 0) {
    lines.push('_No child targets (OOPIFs or workers) attached._');
  } else {
    lines.push('### Attached Child Targets');
    lines.push('');
    lines.push('| Type | Session ID | URL |');
    lines.push('| --- | --- | --- |');
    for (const t of targetEvents.slice(0, 30)) {
      lines.push(
        `| ${mdCell(t.targetType || 'other')} | \`${mdCell(t.childSessionId || '')}\` | \`${mdCell(truncateString(t.url || '(no url)', 160))}\` |`,
      );
    }
    lines.push('');
  }

  const wsSummaryMap = new Map();
  for (const ev of wsSseEvents) {
    const key = ev.requestId || 'unknown';
    let entry = wsSummaryMap.get(key);
    if (!entry) {
      entry = {
        kind: ev.kind,
        url: ev.url || '',
        sent: 0,
        received: 0,
        initiator: pickBestInitiatorFrame({ initiator: ev.initiator })?.url || '',
      };
      wsSummaryMap.set(key, entry);
    }
    if (ev.url) entry.url = ev.url;
    if (ev.initiator) entry.initiator = pickBestInitiatorFrame({ initiator: ev.initiator })?.url || entry.initiator;
    if (ev.wsEvent === 'frame_sent') entry.sent += 1;
    if (ev.wsEvent === 'frame_received' || ev.wsEvent === 'sse_message') entry.received += 1;
  }
  const wsEntries = Array.from(wsSummaryMap.values());
  if (wsEntries.length === 0) {
    lines.push('_No WebSocket or SSE streams captured._');
  } else {
    lines.push('### WebSocket & SSE Streams');
    lines.push('');
    lines.push('| Kind | Sent | Received | URL | Initiator |');
    lines.push('| --- | ---: | ---: | --- | --- |');
    for (const ws of wsEntries.slice(0, 30)) {
      lines.push(
        `| ${mdCell(ws.kind)} | ${ws.sent} | ${ws.received} | \`${mdCell(truncateString(ws.url || '(opened before capture)', 150))}\` | \`${mdCell(truncateString(ws.initiator || 'unknown', 120))}\` |`,
      );
    }
  }
  lines.push('');

  // 10. Ad-Block Filter & Scriptlet Leads
  lines.push('## 10. Ad-Block Filter & Scriptlet Leads');
  lines.push('');
  const pageDomain = getRegistrableDomain(effectiveHost) || effectiveHost || 'example.com';
  const unblockedAdDomains = Array.from(
    new Set(
      domainRows
        .filter((d) => d.tags.has('ad/tracker-keyword') && d.blockedCount < d.count)
        .map((d) => d.domain),
    ),
  );
  const unblockedAdEndpoints = new Map();
  for (const req of requests) {
    if (isBlockedByClient(req) || req.failed) continue;
    if (!(req.tags || []).includes('ad/tracker-keyword')) continue;
    if (!/^https?:\/\//i.test(req.url || '')) continue;
    if (req.isMainDocument || (req.resourceType === 'Document' && !req.isThirdParty)) continue;
    const sig = endpointSignature(req.url);
    if (!sig) continue;
    const existing = unblockedAdEndpoints.get(sig);
    if (existing) {
      existing.count += 1;
    } else {
      unblockedAdEndpoints.set(sig, {
        sig,
        status: req.status ?? '-',
        isThirdParty: Boolean(req.isThirdParty),
        count: 1,
      });
    }
  }
  const blockedEndpointMap = new Map();
  for (const req of blockedByClientReqs) {
    const sig = endpointSignature(req.url);
    if (!sig) continue;
    blockedEndpointMap.set(sig, (blockedEndpointMap.get(sig) || 0) + 1);
  }
  const cosmeticSelectors = Array.from(
    new Set(
      overlayCandidates
        .filter((c) => isActionableCosmeticCandidate(c))
        .map((c) => c.selector),
    ),
  ).slice(0, 10);
  const intervalHooks = events.filter((e) => e.kind === 'hook' && e.hookType === 'set_interval');
  const openHooks = events.filter((e) => e.kind === 'hook' && e.hookType === 'window_open');
  const globalClicks = Array.isArray(latestSnapshot?.overlays?.globalClickListeners)
    ? latestSnapshot.overlays.globalClickListeners
    : [];

  if (
    unblockedAdDomains.length === 0 &&
    unblockedAdEndpoints.size === 0 &&
    blockedEndpointMap.size === 0 &&
    cosmeticSelectors.length === 0 &&
    !scrollLock?.locked &&
    intervalHooks.length === 0 &&
    openHooks.length === 0 &&
    globalClicks.length === 0
  ) {
    lines.push('_No automated filter or scriptlet leads generated for this session._');
  } else {
    if (unblockedAdDomains.length > 0) {
      lines.push('**Network Domain Leads (unblocked, verify before adding):**');
      lines.push('```adblock');
      for (const dom of unblockedAdDomains.slice(0, 20)) {
        lines.push(`||${dom}^`);
      }
      lines.push('```');
      lines.push('');
    }

    if (unblockedAdEndpoints.size > 0 && blockedByClientReqs.length > 0) {
      lines.push('**Unblocked Ad/Tracker Endpoints (bypassed active ad-blocker):**');
      lines.push('');
      lines.push('| Count | Status | Scope | Endpoint |');
      lines.push('| ---: | ---: | --- | --- |');
      const unblockedList = Array.from(unblockedAdEndpoints.values()).sort((a, b) => b.count - a.count);
      for (const ep of unblockedList.slice(0, 25)) {
        lines.push(
          `| ${ep.count} | ${mdCell(ep.status)} | ${ep.isThirdParty ? '3P' : '1P'} | \`${mdCell(truncateString(ep.sig, 140))}\` |`,
        );
      }
      lines.push('');
    }

    if (blockedEndpointMap.size > 0) {
      const blockedList = Array.from(blockedEndpointMap.entries()).sort((a, b) => b[1] - a[1]);
      lines.push(`**Already Blocked by Client (\`ERR_BLOCKED_BY_CLIENT\` — ${blockedByClientReqs.length} requests):**`);
      lines.push('');
      lines.push('| Count | Blocked Endpoint |');
      lines.push('| ---: | --- |');
      for (const [sig, count] of blockedList.slice(0, 25)) {
        lines.push(`| ${count} | \`${mdCell(truncateString(sig, 140))}\` |`);
      }
      lines.push('');
    }

    if (cosmeticSelectors.length > 0 || scrollLock?.locked) {
      lines.push('**Cosmetic & Scroll-Lock Leads:**');
      lines.push('```adblock');
      if (scrollLock?.locked) {
        lines.push(`${pageDomain}##html,body:style(overflow: auto !important)`);
      }
      for (const sel of cosmeticSelectors) {
        lines.push(`${pageDomain}##${sel}`);
      }
      lines.push('```');
      lines.push('');
    }

    if (intervalHooks.length > 0 || openHooks.length > 0 || globalClicks.length > 0) {
      lines.push('**Scriptlet & Listener Leads:**');
      if (intervalHooks.length > 0) {
        lines.push(`- \`${pageDomain}##+js(no-setInterval-if, <pattern>)\` — ${intervalHooks.length} \`setInterval\` registration(s) logged in \`dom/mutations.jsonl\`.`);
      }
      if (openHooks.length > 0) {
        lines.push(`- \`${pageDomain}##+js(no-window-open-if, <pattern>)\` — ${openHooks.length} \`window.open\` call(s) logged in \`dom/mutations.jsonl\`.`);
      }
      if (globalClicks.length > 0) {
        const thirdPartyClickScripts = Array.from(
          new Set(globalClicks.map((l) => l.scriptUrl).filter(Boolean)),
        ).slice(0, 5);
        lines.push(
          `- ${globalClicks.length} global click/pointer/unload listener(s) detected on \`document\`/\`window\`${thirdPartyClickScripts.length ? ` (scripts: ${thirdPartyClickScripts.map((u) => `\`${truncateString(u, 100)}\``).join(', ')})` : ''}.`,
        );
      }
    }
  }
  lines.push('');

  // 11. Fingerprinting, Tracking & Privacy Intelligence
  lines.push('## 11. Fingerprinting, Tracking & Privacy Intelligence');
  lines.push('');

  const adtech = latestSnapshot?.adtech || null;
  const hasAdtech =
    adtech &&
    ((adtech.detectedTrackers && adtech.detectedTrackers.length > 0) ||
      adtech.prebid ||
      adtech.googletag ||
      adtech.apstag ||
      adtech.consent);

  const fpCallers = intel.fingerprinting?.callers || [];
  const baitProbes = intel.antiAdblockProbes || [];
  const cnameSuspects = intel.cnameAndInfra?.suspects || [];
  const dgaDomains = intel.dgaDomains || [];
  const firstPartyAdProxies = intel.firstPartyAdProxies || [];
  const ssaiManifests = intel.ssaiManifests || null;
  const unpackedPayloads = intel.unpackedPayloads || [];
  const exfiltrations = intel.idExfiltration || [];
  const redirectChains = intel.redirectChains || [];
  const setCookieAudit = intel.setCookieAudit || [];
  const trackingParams = intel.trackingParams || [];
  const psHeaders = intel.privacySandboxHeaders || [];
  const cookieWrites = intel.writeAttribution?.cookieWrites || [];
  const storageWrites = intel.writeAttribution?.storageWrites || [];
  const stealthBeacons = intel.writeAttribution?.beacons || [];
  const crossMsgs = intel.writeAttribution?.crossContextMessages || [];
  const domPixels = intel.domTracking?.pixels || [];
  const hiddenIframes = intel.domTracking?.hiddenIframes || [];
  const preconnects = intel.domTracking?.preconnects || [];
  const auditGroups = intel.audits || [];

  const anySection11 =
    hasAdtech ||
    fpCallers.length > 0 ||
    baitProbes.length > 0 ||
    cnameSuspects.length > 0 ||
    dgaDomains.length > 0 ||
    firstPartyAdProxies.length > 0 ||
    (ssaiManifests?.manifestsWithAdMarkers ?? 0) > 0 ||
    unpackedPayloads.length > 0 ||
    exfiltrations.length > 0 ||
    redirectChains.length > 0 ||
    setCookieAudit.length > 0 ||
    trackingParams.length > 0 ||
    psHeaders.length > 0 ||
    cookieWrites.length > 0 ||
    storageWrites.length > 0 ||
    stealthBeacons.length > 0 ||
    crossMsgs.length > 0 ||
    domPixels.length > 0 ||
    hiddenIframes.length > 0 ||
    preconnects.length > 0 ||
    auditGroups.length > 0;

  if (!anySection11) {
    lines.push('_No additional fingerprinting, CNAME cloaking, DGA domain, ID exfiltration, or tracking signals detected._');
    lines.push('');
  } else {

  if (hasAdtech) {
    lines.push('### Ad-Tech, Header-Bidding & Consent State');
    lines.push('');
    if (adtech.detectedTrackers?.length > 0) {
      lines.push(
        `- **Detected SDK Globals (${adtech.detectedTrackers.length}):** ${adtech.detectedTrackers.map((t) => `\`${mdCell(t.name)}\``).join(', ')}`,
      );
    }
    if (adtech.prebid) {
      const pb = adtech.prebid;
      const pbVer = pb.version ? ` v${mdCell(String(pb.version).replace(/^v/i, ''))}` : '';
      lines.push(
        `- **Prebid.js${pbVer}:** ${pb.adUnitCount ?? 0} ad units, ${pb.bidResponseCount ?? 0} bid responses${pb.bidders?.length ? `, bidders: ${pb.bidders.map((b) => `\`${mdCell(b)}\``).join(', ')}` : ''}${pb.userIds?.length ? `, EIDs/UserIDs: ${pb.userIds.map((u) => `\`${mdCell(u)}\``).join(', ')}` : ''}`,
      );
    }
    if (adtech.googletag) {
      lines.push(
        `- **Google Publisher Tag (GPT):** ${adtech.googletag.slotCount ?? 0} slots${adtech.googletag.pageTargetingKeys?.length ? `, page targeting keys: ${adtech.googletag.pageTargetingKeys.slice(0, 12).map((k) => `\`${mdCell(k)}\``).join(', ')}` : ''}`,
      );
    }
    if (adtech.consent) {
      const cmpParts = [];
      if (adtech.consent.tcf) {
        cmpParts.push(
          `TCF v2 (CMP #${adtech.consent.tcf.cmpId ?? '?'}, gdpr=${Boolean(adtech.consent.tcf.gdprApplies)}, vendors=${adtech.consent.tcf.vendorConsentCount ?? 0})`,
        );
      }
      if (adtech.consent.usp) cmpParts.push(`USP=${adtech.consent.usp.uspString || 'present'}`);
      if (adtech.consent.gpp) cmpParts.push(`GPP CMP #${adtech.consent.gpp.cmpId ?? '?'}`);
      if (cmpParts.length > 0) {
        lines.push(`- **Consent Frameworks:** ${cmpParts.join('; ')}`);
      }
    }
    lines.push('');
  }

  if (fpCallers.length > 0) {
    const iframeNote =
      intel.fingerprinting?.iframeCalls > 0 ? ` (incl. ${intel.fingerprinting.iframeCalls} in cross-origin iframes)` : '';
    lines.push(`### Browser Fingerprinting & Privacy Sandbox APIs${iframeNote}`);
    lines.push('');
    lines.push('| Script | Categories | APIs | Calls |');
    lines.push('| --- | --- | --- | ---: |');
    for (const c of fpCallers.slice(0, 25)) {
      lines.push(
        `| \`${mdCell(truncateString(c.script, 140))}\` | ${mdCell(c.categories.join(', '))} | ${mdCell(c.apis.join(', '))} | ${c.count} |`,
      );
    }
    lines.push('');
  }

  if (dgaDomains.length > 0) {
    lines.push('### Rotating / DGA Ad-Recovery Domains');
    lines.push('');
    lines.push('| Score | Host | Signals | Requests | Sample Path |');
    lines.push('| ---: | --- | --- | ---: | --- |');
    for (const d of dgaDomains.slice(0, 25)) {
      lines.push(
        `| ${d.score} | \`${mdCell(d.host)}\` | ${mdCell(d.signals.join(', '))} | ${d.requestCount} | \`${mdCell(truncateString(d.samplePath || '/', 100))}\` |`,
      );
    }
    lines.push('');
  }

  if (unpackedPayloads.length > 0) {
    lines.push('### Runtime Unpacked Payloads & Workers');
    lines.push('');
    lines.push('| API | Caller Script | Size | Preview |');
    lines.push('| --- | --- | ---: | --- |');
    for (const u of unpackedPayloads.slice(0, 25)) {
      lines.push(
        `| ${mdCell(u.api)} | \`${mdCell(truncateString(u.callerScript, 110))}\` | ${u.length ?? 0} | \`${mdCell(truncateString(u.preview || u.url || '', 120))}\` |`,
      );
    }
    lines.push('');
  }

  if (baitProbes.length > 0) {
    lines.push('### Anti-Adblock Bait Probes');
    lines.push('');
    lines.push('| Script | API / Probe | Target | Count |');
    lines.push('| --- | --- | --- | ---: |');
    for (const b of baitProbes.slice(0, 25)) {
      lines.push(
        `| \`${mdCell(truncateString(b.callerScript, 140))}\` | ${mdCell(b.api)} | \`${mdCell(truncateString(b.target, 80))}\` | ${b.count} |`,
      );
    }
    lines.push('');
  }

  if (cnameSuspects.length > 0) {
    lines.push('### CNAME Cloaking & Shared-IP Infrastructure Leads');
    lines.push('');
    lines.push('| 1P Host | Remote IP | TLS Subject | Reason / Related 3P |');
    lines.push('| --- | --- | --- | --- |');
    for (const s of cnameSuspects.slice(0, 25)) {
      const reasonText = [
        ...s.reasons,
        ...(s.relatedThirdParties?.length ? [`shared: ${s.relatedThirdParties.join(', ')}`] : []),
      ].join('; ');
      lines.push(
        `| \`${mdCell(s.host)}\` | \`${mdCell(s.remoteIPAddress || '-')}\` | \`${mdCell(s.tlsSubject || '-')}\` | ${mdCell(truncateString(reasonText, 140))} |`,
      );
    }
    lines.push('');
  }

  if (exfiltrations.length > 0) {
    lines.push('### Cross-Domain ID Exfiltration');
    lines.push('');
    lines.push('| Source | Key | Token | Leaked Domains | Unblocked |');
    lines.push('| --- | --- | --- | --- | ---: |');
    for (const ex of exfiltrations.slice(0, 25)) {
      lines.push(
        `| ${mdCell(ex.sourceType)} | \`${mdCell(truncateString(ex.sourceKey, 60))}\` | \`${mdCell(ex.tokenPreview)}\` | ${mdCell(truncateString(ex.domains.join(', '), 120))} | ${ex.unblockedCount} |`,
      );
    }
    lines.push('');
  }

  if (firstPartyAdProxies.length > 0) {
    lines.push('### First-Party Ad-Proxy & Bounce Endpoints');
    lines.push('');
    lines.push('| Host | Path Prefix | Requests | Signals | Redirect Target |');
    lines.push('| --- | --- | ---: | --- | --- |');
    for (const p of firstPartyAdProxies.slice(0, 25)) {
      lines.push(
        `| \`${mdCell(p.host)}\` | \`${mdCell(p.prefix)}\` | ${p.count} | ${mdCell(p.reasons.join(', '))} | ${mdCell(p.redirectTargets?.length ? p.redirectTargets.join(', ') : '-')} |`,
      );
    }
    lines.push('');
  }

  if ((ssaiManifests?.manifestsWithAdMarkers ?? 0) > 0) {
    lines.push('### HLS / DASH SSAI & MAF Ad Markers');
    lines.push('');
    lines.push(
      `- **Manifests scanned:** ${ssaiManifests.totalManifestsScanned} (${ssaiManifests.manifestsWithAdMarkers} with ad markers: ${ssaiManifests.stitchedAdCount} stitched video ads, ${ssaiManifests.mafDisplayAdCount} MAF/display ads, ${ssaiManifests.cueTriggerCount} trigger/cue tags)`,
    );
    lines.push('');
    if (ssaiManifests.markers?.length > 0) {
      lines.push('| Kind | Class / Tag | Host | Count | Sample Line |');
      lines.push('| --- | --- | --- | ---: | --- |');
      for (const m of ssaiManifests.markers.slice(0, 20)) {
        lines.push(
          `| ${mdCell(m.kind)} | \`${mdCell(m.className)}\` | \`${mdCell(m.manifestHost)}\` | ${m.count} | \`${mdCell(truncateString(m.sampleLine, 100))}\` |`,
        );
      }
      lines.push('');
    }
  }

  if (redirectChains.length > 0) {
    lines.push('### Multi-Hop Redirect / Bounce Chains');
    lines.push('');
    for (const rc of redirectChains.slice(0, 15)) {
      const hopStr = rc.chain.map((h) => `\`${mdCell(truncateString(h.url, 80))}\` (${h.status ?? '-'})`).join(' -> ');
      const tagParts = [];
      if (rc.crossDomain) tagParts.push('cross-domain');
      if ((rc.count || 1) > 1) tagParts.push(`${rc.count}x`);
      const tagSuffix = tagParts.length > 0 ? ` (${tagParts.join(', ')})` : '';
      lines.push(`- **${rc.hops} hops${tagSuffix}:** ${hopStr}${rc.errorText ? ` [${mdCell(rc.errorText)}]` : ''}`);
    }
    lines.push('');
  }

  if (setCookieAudit.length > 0 || trackingParams.length > 0 || psHeaders.length > 0) {
    lines.push('### Cookies, Tracking Parameters & Privacy Sandbox Headers');
    lines.push('');
    if (setCookieAudit.length > 0) {
      lines.push(
        `- **Notable Set-Cookie headers (${setCookieAudit.length}):** ${setCookieAudit.slice(0, 15).map((c) => `\`${mdCell(c.host)}\` \`${mdCell(c.name)}\` (${c.sameSite || 'unspecified'}, maxAge=${c.maxAgeDays !== null && c.maxAgeDays !== undefined ? `${c.maxAgeDays}d` : 'session'})`).join('; ')}`,
      );
    }
    if (trackingParams.length > 0) {
      lines.push(
        `- **Tracking Query Params (${trackingParams.length} host/param pairs):** ${trackingParams.slice(0, 15).map((p) => `\`${mdCell(p.param)}\` on \`${mdCell(p.host)}\` (${p.count}x)`).join('; ')}`,
      );
    }
    if (psHeaders.length > 0) {
      lines.push(
        `- **Chrome Privacy Sandbox Headers (${psHeaders.length}):** ${psHeaders.slice(0, 15).map((h) => `${h.direction} \`${mdCell(h.header)}\` on \`${mdCell(h.host)}\` (${h.count}x)`).join('; ')}`,
      );
    }
    lines.push('');
  }

  if (cookieWrites.length > 0 || storageWrites.length > 0 || stealthBeacons.length > 0 || crossMsgs.length > 0) {
    lines.push('### Write Attribution & Stealth Beacons');
    lines.push('');
    if (cookieWrites.length > 0) {
      lines.push(
        `- **JS Cookie Writes (${cookieWrites.length}):** ${cookieWrites.slice(0, 15).map((w) => `\`${mdCell(w.name)}\` by \`${mdCell(truncateString(w.callerScript, 80))}\` (${w.count}x)`).join('; ')}`,
      );
    }
    if (storageWrites.length > 0) {
      lines.push(
        `- **WebStorage Writes (${storageWrites.length}):** ${storageWrites.slice(0, 15).map((w) => `${w.area} \`${mdCell(truncateString(w.key, 50))}\` by \`${mdCell(truncateString(w.callerScript, 80))}\``).join('; ')}`,
      );
    }
    if (stealthBeacons.length > 0) {
      lines.push(
        `- **sendBeacon / Pixel Attribution (${stealthBeacons.length}):** ${stealthBeacons.slice(0, 15).map((b) => `${b.kind} \`${mdCell(truncateString(b.url, 90))}\` by \`${mdCell(truncateString(b.callerScript, 80))}\``).join('; ')}`,
      );
    }
    if (crossMsgs.length > 0) {
      lines.push(
        `- **postMessage / BroadcastChannel (${crossMsgs.length}):** ${crossMsgs.slice(0, 10).map((m) => `${m.kind} -> \`${mdCell(m.target)}\` by \`${mdCell(truncateString(m.callerScript, 80))}\``).join('; ')}`,
      );
    }
    lines.push('');
  }

  if (domPixels.length > 0 || hiddenIframes.length > 0 || preconnects.length > 0) {
    lines.push('### DOM Tracking Pixels, Hidden Iframes & Preconnects');
    lines.push('');
    if (domPixels.length > 0) {
      lines.push(`- **1x1 / 0x0 Tracking Pixels (${domPixels.length}):** ${domPixels.slice(0, 15).map((p) => `\`${mdCell(truncateString(p.src, 100))}\``).join(', ')}`);
    }
    if (hiddenIframes.length > 0) {
      lines.push(`- **Hidden / Tiny Iframes (${hiddenIframes.length}):** ${hiddenIframes.slice(0, 15).map((f) => `\`${mdCell(truncateString(f.src, 100))}\``).join(', ')}`);
    }
    if (preconnects.length > 0) {
      lines.push(`- **Preconnect / DNS-Prefetch Hints (${preconnects.length}):** ${preconnects.slice(0, 15).map((p) => `\`${mdCell(truncateString(p.href, 90))}\``).join(', ')}`);
    }
    lines.push('');
  }

  if (auditGroups.length > 0) {
    lines.push('### Chromium Audits Issues');
    lines.push('');
    lines.push('| Issue Code | Count | Sample |');
    lines.push('| --- | ---: | --- |');
    for (const a of auditGroups.slice(0, 20)) {
      lines.push(`| \`${mdCell(a.code)}\` | ${a.count} | ${mdCell(truncateString(a.samples[0] || '', 140))} |`);
    }
    lines.push('');
  }
  }

  // 12. Root-Cause Kill Tree & Generated Rules
  lines.push('## 12. Root-Cause Kill Tree & Generated Rules');
  lines.push('');
  const roots = kt.roots || [];
  if (roots.length === 0) {
    lines.push('_No multi-hop script loader chains detected. See `filters/suggested-rules.txt` for network/cosmetic rules._');
  } else {
    lines.push('| Hint | Downstream Reqs | Ad/Sync | 3P Domains | Root Script |');
    lines.push('| --- | ---: | ---: | ---: | --- |');
    for (const r of roots.slice(0, 15)) {
      const adSync = r.adOrBlockedRequests + r.redirectSyncChains;
      lines.push(
        `| ${mdCell(r.safeToBlockHint)} | ${r.totalDownstreamRequests} | ${adSync} | ${r.spawnedDomains?.length || 0} | \`${mdCell(truncateString(r.scriptUrl, 130))}\` |`,
      );
    }
    lines.push('');
    lines.push('_Full dependency graph exported in `network/kill-tree.json`; ready-to-test rules in `filters/suggested-rules.txt`._');
  }
  lines.push('');

  return lines.join('\n');
}
