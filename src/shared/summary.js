import { getHostname, isMediaOrManifestRequest } from './classify.js';
import { formatDuration, truncateString } from './util.js';

function mdCell(val) {
  return String(val ?? '')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/\r?\n/g, ' ')
    .trim();
}

function pickBestInitiatorFrame(req) {
  const init = req?.initiator;
  if (!init) return null;
  const stack = Array.isArray(init.stack) ? init.stack : [];
  for (const frame of stack) {
    if (frame?.url && !frame.url.startsWith('chrome-extension://')) {
      return frame;
    }
  }
  if (init.url && !init.url.startsWith('chrome-extension://')) {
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

/**
 * Generate the RE & Ad-Block summary.md brief with all 8 SPEC sections.
 * @param {{ session: object, requests?: object[], scripts?: object[], events?: object[], latestSnapshot?: object | null }} params
 * @returns {string}
 */
export function generateSummaryMarkdown({
  session,
  requests = [],
  scripts = [],
  events = [],
  latestSnapshot = null,
}) {
  const lines = [];
  const totalRequests = requests.length;
  const thirdPartyCount = requests.filter((r) => r.isThirdParty).length;
  const firstPartyCount = totalRequests - thirdPartyCount;
  const capturedBodiesCount = requests.filter((r) => Boolean(r.bodyHash)).length;
  const durationMs =
    session?.endedAt && session?.startedAt
      ? Math.max(0, session.endedAt - session.startedAt)
      : 0;

  // 1. Capture Metadata
  lines.push(`# RE & Ad-Block Summary: ${session?.hostname || 'unknown-host'}`);
  lines.push('');
  lines.push('## 1. Capture Metadata');
  lines.push('');
  lines.push(`- **URL:** \`${session?.url || 'N/A'}\``);
  lines.push(`- **Hostname:** \`${session?.hostname || 'unknown-host'}\``);
  lines.push(`- **Session ID:** \`${session?.id || 'N/A'}\``);
  lines.push(`- **Started:** ${session?.startedAt ? new Date(session.startedAt).toISOString() : 'N/A'}`);
  lines.push(`- **Ended:** ${session?.endedAt ? new Date(session.endedAt).toISOString() : 'N/A'}`);
  lines.push(`- **Duration:** ${durationMs ? formatDuration(durationMs) : 'N/A'}`);
  lines.push(`- **Status:** ${session?.status || 'unknown'}${session?.detachReason ? ` (${session.detachReason})` : ''}`);
  lines.push(`- **Requests:** ${totalRequests} total (${firstPartyCount} first-party, ${thirdPartyCount} third-party)`);
  lines.push(`- **Captured Bodies:** ${capturedBodiesCount}`);
  lines.push(`- **Captured Scripts:** ${scripts.length}`);
  lines.push(`- **MAIN-world Hooks:** ${session?.options?.mainHooks ? 'Enabled' : 'Disabled'}`);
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
      entry = { domain: host, count: 0, resourceTypes: new Set(), tags: new Set() };
      domainMap.set(host, entry);
    }
    entry.count += 1;
    if (req.resourceType) entry.resourceTypes.add(req.resourceType);
    for (const tag of req.tags || []) {
      entry.tags.add(tag);
    }
  }
  const domainRows = Array.from(domainMap.values()).sort((a, b) => b.count - a.count);
  if (domainRows.length === 0) {
    lines.push('_No third-party requests captured._');
  } else {
    lines.push('| Domain | Requests | Resource Types | Tags |');
    lines.push('| --- | ---: | --- | --- |');
    for (const row of domainRows.slice(0, 60)) {
      lines.push(
        `| \`${mdCell(row.domain)}\` | ${row.count} | ${mdCell(Array.from(row.resourceTypes).join(', '))} | ${mdCell(Array.from(row.tags).join(', '))} |`,
      );
    }
  }
  lines.push('');

  // 3. Manifest & Media Endpoints
  lines.push('## 3. Manifest & Media Endpoints');
  lines.push('');
  const mediaReqs = requests.filter((r) => isMediaOrManifestRequest(r));
  if (mediaReqs.length === 0) {
    lines.push('_No `.m3u8`, `.mpd`, or media API endpoints detected._');
  } else {
    lines.push('| Method | Status | Type / Tags | URL | Initiator |');
    lines.push('| --- | ---: | --- | --- | --- |');
    for (const req of mediaReqs.slice(0, 50)) {
      const tagStr = (req.tags || []).join(', ') || req.mimeType || req.resourceType || '';
      lines.push(
        `| ${mdCell(req.method || 'GET')} | ${req.status ?? '-'} | ${mdCell(tagStr)} | \`${mdCell(truncateString(req.url, 180))}\` | \`${mdCell(truncateString(formatInitiatorLocation(req), 140))}\` |`,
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

  // 5. Inline / Eval / Dynamic Scripts
  lines.push('## 5. Inline / Eval / Dynamic Scripts');
  lines.push('');
  const dynamicScripts = scripts.filter((s) => s.isEval || s.isBlob || s.isInline || !s.url);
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
  }
  lines.push('');

  // 6. Detected Overlays & Ad Candidates
  lines.push('## 6. Detected Overlays & Ad Candidates');
  lines.push('');
  const overlayCandidates = latestSnapshot?.overlays?.candidates || [];
  if (overlayCandidates.length === 0) {
    lines.push('_No overlay or ad element candidates detected in DOM snapshots._');
  } else {
    lines.push('| Tag | Reasons | Pos / Z-Index | Viewport % | Selector |');
    lines.push('| --- | --- | --- | ---: | --- |');
    for (const cand of overlayCandidates.slice(0, 40)) {
      const posZ = `${cand.computed?.position || 'static'} / ${cand.computed?.zIndex ?? 'auto'}`;
      const pct = `${((cand.rect?.viewportCoverageRatio || 0) * 100).toFixed(1)}%`;
      lines.push(
        `| \`${mdCell(cand.tag)}\` | ${mdCell((cand.reasons || []).join(', '))} | ${mdCell(posZ)} | ${pct} | \`${mdCell(truncateString(cand.selector, 120))}\` |`,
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

  return lines.join('\n');
}
