import { getHostname } from './classify.js';
import { analyzePrivacyAndTracking } from './privacy-intel.js';
import { sanitizeBundleInput } from './sanitizer.js';
import { truncateString } from './util.js';

const MAX_LIST_ITEMS = 50;

function isBlockedByClient(req) {
  return Boolean(req?.failed) && /ERR_BLOCKED_BY_CLIENT/i.test(String(req?.errorText || ''));
}

function mdCell(val) {
  return String(val ?? '')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/\r?\n/g, ' ')
    .trim();
}

function normalizeConsoleError(ev) {
  const raw =
    ev?.data?.text ||
    ev?.data?.message ||
    ev?.text ||
    ev?.message ||
    ev?.data?.exception?.description ||
    '';
  const collapsed = String(raw).replace(/\s+/g, ' ').trim();
  return truncateString(collapsed, 220);
}

function isConsoleErrorEvent(ev) {
  if (!ev) return false;
  if (ev.kind === 'exception') return true;
  if (ev.kind !== 'console') return false;
  const level = String(ev.level || ev.data?.level || ev.data?.type || '').toLowerCase();
  return level === 'error' || level === 'assert';
}

function aggregateByHost(requests = []) {
  const map = new Map();
  for (const req of requests) {
    const host = getHostname(req?.url || '');
    if (!host) continue;
    let entry = map.get(host);
    if (!entry) {
      entry = {
        host,
        total: 0,
        ok: 0,
        blocked: 0,
        otherFailed: 0,
        isThirdParty: Boolean(req?.isThirdParty),
        resourceTypes: new Set(),
        sampleUrl: truncateString(req?.url || '', 180),
      };
      map.set(host, entry);
    }
    entry.total += 1;
    if (req?.isThirdParty) entry.isThirdParty = true;
    if (req?.resourceType) entry.resourceTypes.add(String(req.resourceType));
    if (isBlockedByClient(req)) entry.blocked += 1;
    else if (req?.failed) entry.otherFailed += 1;
    else entry.ok += 1;
  }
  return map;
}

function scriptIdentity(sc) {
  if (!sc) return '';
  if (sc.url && !sc.isInline && !sc.isEval) return String(sc.url);
  const hash12 = String(sc.hash || '').slice(0, 12);
  if (sc.isEval) return `eval:${hash12 || sc.scriptId || 'unknown'}`;
  if (sc.isInline) return `inline:${hash12 || sc.scriptId || 'unknown'}`;
  return String(sc.url || hash12 || '');
}

function collectScripts(scripts = []) {
  const ids = new Map();
  let evalCount = 0;
  for (const sc of scripts) {
    if (sc?.isEval) evalCount += 1;
    const id = scriptIdentity(sc);
    if (!id || ids.has(id)) continue;
    ids.set(id, {
      id,
      url: truncateString(sc?.url || '', 220),
      length: Number(sc?.length || 0),
      isInline: Boolean(sc?.isInline),
      isEval: Boolean(sc?.isEval),
    });
  }
  return { ids, evalCount };
}

function collectConsoleErrors(events = []) {
  const counts = new Map();
  let total = 0;
  for (const ev of events) {
    if (!isConsoleErrorEvent(ev)) continue;
    total += 1;
    const msg = normalizeConsoleError(ev) || '(empty error)';
    counts.set(msg, (counts.get(msg) || 0) + 1);
  }
  return { counts, total };
}

function maybeSanitizeBundle(bundle, sanitize) {
  const safe = bundle || {};
  if (!sanitize) {
    return {
      session: safe.session || {},
      requests: Array.isArray(safe.requests) ? safe.requests : [],
      bodiesByHash: safe.bodiesByHash || new Map(),
      scripts: Array.isArray(safe.scripts) ? safe.scripts : [],
      events: Array.isArray(safe.events) ? safe.events : [],
      initialHtml: safe.initialHtml || null,
      latestSnapshot: safe.latestSnapshot || null,
    };
  }
  const rawPrivacyIntel = analyzePrivacyAndTracking({
    session: safe.session,
    requests: safe.requests || [],
    scripts: safe.scripts || [],
    events: safe.events || [],
    latestSnapshot: safe.latestSnapshot || null,
    bodiesByHash: safe.bodiesByHash || new Map(),
  });
  return sanitizeBundleInput({
    session: safe.session,
    requests: safe.requests || [],
    bodiesByHash: safe.bodiesByHash || new Map(),
    scripts: safe.scripts || [],
    events: safe.events || [],
    initialHtml: safe.initialHtml || null,
    latestSnapshot: safe.latestSnapshot || null,
    idExfiltration: rawPrivacyIntel.idExfiltration,
  });
}

function summarizeSide(bundle, errorTotal) {
  const s = bundle.session || {};
  const requests = bundle.requests || [];
  const thirdPartyRequests = requests.filter((r) => r?.isThirdParty).length;
  const blockedByClient = requests.filter((r) => isBlockedByClient(r)).length;
  const otherFailed = requests.filter((r) => r?.failed && !isBlockedByClient(r)).length;
  const renderedHtmlBytes = typeof bundle.latestSnapshot?.renderedHtml === 'string'
    ? bundle.latestSnapshot.renderedHtml.length
    : 0;
  const scrollLocked = Boolean(bundle.latestSnapshot?.overlays?.scrollLock?.locked);
  const adSlotAudit = bundle.latestSnapshot?.overlays?.adSlotAudit || null;

  return {
    id: s.id || '',
    label: s.label || s.options?.runLabel || '',
    hostname: s.initialHostname || s.hostname || 'unknown-host',
    startedAtIso: s.startedAt ? new Date(s.startedAt).toISOString() : null,
    requestsTotal: requests.length,
    thirdPartyRequests,
    blockedByClient,
    otherFailed,
    renderedHtmlBytes,
    consoleErrorCount: errorTotal,
    scrollLocked,
    adSlotAudit,
  };
}

function formatHostEntry(entry) {
  return {
    host: entry.host,
    total: entry.total,
    ok: entry.ok,
    blocked: entry.blocked,
    resourceTypes: Array.from(entry.resourceTypes).sort(),
    sampleUrl: entry.sampleUrl,
  };
}

/**
 * Compare two captured sessions (baseline vs. comparison) and return a structured diff.
 * Pure module with zero DOM or zip dependencies.
 * @param {{ baseline: object, comparison: object, sanitize?: boolean }} params
 */
export function buildSessionDiff({ baseline, comparison, sanitize = false }) {
  const baseData = maybeSanitizeBundle(baseline, sanitize);
  const compData = maybeSanitizeBundle(comparison, sanitize);

  const baseErrors = collectConsoleErrors(baseData.events);
  const compErrors = collectConsoleErrors(compData.events);

  const baseSummary = summarizeSide(baseData, baseErrors.total);
  const compSummary = summarizeSide(compData, compErrors.total);

  const baseHosts = aggregateByHost(baseData.requests);
  const compHosts = aggregateByHost(compData.requests);

  const onlyInComparison = [];
  const onlyInBaseline = [];
  const newlyBlocked = [];
  const stillActiveThirdParty = [];

  for (const [host, compEntry] of compHosts.entries()) {
    const baseEntry = baseHosts.get(host);
    if (!baseEntry) {
      onlyInComparison.push(formatHostEntry(compEntry));
    } else if (baseEntry.ok > 0 && baseEntry.blocked === 0 && compEntry.blocked > 0 && compEntry.ok === 0) {
      newlyBlocked.push({
        host,
        baselineOk: baseEntry.ok,
        comparisonBlocked: compEntry.blocked,
        resourceTypes: Array.from(compEntry.resourceTypes).sort(),
      });
    }
    if (compEntry.isThirdParty && compEntry.ok > 0) {
      stillActiveThirdParty.push(formatHostEntry(compEntry));
    }
  }

  for (const [host, baseEntry] of baseHosts.entries()) {
    if (!compHosts.has(host)) {
      onlyInBaseline.push(formatHostEntry(baseEntry));
    }
  }

  onlyInComparison.sort((a, b) => b.total - a.total || a.host.localeCompare(b.host));
  onlyInBaseline.sort((a, b) => b.total - a.total || a.host.localeCompare(b.host));
  newlyBlocked.sort((a, b) => b.comparisonBlocked - a.comparisonBlocked || a.host.localeCompare(b.host));
  stillActiveThirdParty.sort((a, b) => b.ok - a.ok || a.host.localeCompare(b.host));

  const baseScripts = collectScripts(baseData.scripts);
  const compScripts = collectScripts(compData.scripts);
  const scriptsOnlyInComparison = [];
  const scriptsOnlyInBaseline = [];

  for (const [id, info] of compScripts.ids.entries()) {
    if (!baseScripts.ids.has(id)) scriptsOnlyInComparison.push(info);
  }
  for (const [id, info] of baseScripts.ids.entries()) {
    if (!compScripts.ids.has(id)) scriptsOnlyInBaseline.push(info);
  }

  const newErrors = [];
  const resolvedErrors = [];
  for (const [message, count] of compErrors.counts.entries()) {
    if (!baseErrors.counts.has(message)) newErrors.push({ message, count });
  }
  for (const [message, count] of baseErrors.counts.entries()) {
    if (!compErrors.counts.has(message)) resolvedErrors.push({ message, count });
  }
  newErrors.sort((a, b) => b.count - a.count || a.message.localeCompare(b.message));
  resolvedErrors.sort((a, b) => b.count - a.count || a.message.localeCompare(b.message));

  return {
    schemaVersion: 1,
    sanitized: Boolean(sanitize),
    baseline: baseSummary,
    comparison: compSummary,
    domains: {
      onlyInComparison: onlyInComparison.slice(0, MAX_LIST_ITEMS),
      onlyInBaseline: onlyInBaseline.slice(0, MAX_LIST_ITEMS),
      newlyBlocked: newlyBlocked.slice(0, MAX_LIST_ITEMS),
      stillActiveThirdParty: stillActiveThirdParty.slice(0, MAX_LIST_ITEMS),
    },
    scripts: {
      baselineCount: baseScripts.ids.size,
      comparisonCount: compScripts.ids.size,
      evalCountBaseline: baseScripts.evalCount,
      evalCountComparison: compScripts.evalCount,
      onlyInComparison: scriptsOnlyInComparison.slice(0, MAX_LIST_ITEMS),
      onlyInBaseline: scriptsOnlyInBaseline.slice(0, MAX_LIST_ITEMS),
    },
    consoleErrors: {
      baselineTotal: baseErrors.total,
      comparisonTotal: compErrors.total,
      newErrors: newErrors.slice(0, MAX_LIST_ITEMS),
      resolvedErrors: resolvedErrors.slice(0, MAX_LIST_ITEMS),
    },
    dom: {
      renderedHtmlBytesBaseline: baseSummary.renderedHtmlBytes,
      renderedHtmlBytesComparison: compSummary.renderedHtmlBytes,
      renderedHtmlBytesDelta: compSummary.renderedHtmlBytes - baseSummary.renderedHtmlBytes,
      scrollLock: {
        baseline: baseSummary.scrollLocked,
        comparison: compSummary.scrollLocked,
      },
      adSlotAudit: {
        baseline: baseSummary.adSlotAudit,
        comparison: compSummary.adSlotAudit,
      },
    },
  };
}

function fmtSigned(n) {
  return n > 0 ? `+${n}` : String(n);
}

/**
 * Render a structured session diff as a readable Markdown report.
 * @param {object} diff
 * @returns {string}
 */
export function renderSessionDiffMarkdown(diff) {
  const b = diff.baseline;
  const c = diff.comparison;
  const lines = [];
  const baseTag = b.label ? `${b.label} (${b.id})` : (b.id || 'baseline');
  const compTag = c.label ? `${c.label} (${c.id})` : (c.id || 'comparison');

  lines.push(`# Session Diff: ${c.hostname || b.hostname || 'unknown-host'}`);
  lines.push('');
  lines.push(`- **Baseline:** \`${mdCell(baseTag)}\`${b.startedAtIso ? ` (${b.startedAtIso})` : ''}`);
  lines.push(`- **Comparison:** \`${mdCell(compTag)}\`${c.startedAtIso ? ` (${c.startedAtIso})` : ''}`);
  if (diff.sanitized) lines.push('- **Sanitized:** Yes');
  lines.push('');

  lines.push('## Overview Delta');
  lines.push('');
  lines.push('| Metric | Baseline | Comparison | Delta |');
  lines.push('| --- | ---: | ---: | ---: |');
  lines.push(`| Requests (total) | ${b.requestsTotal} | ${c.requestsTotal} | ${fmtSigned(c.requestsTotal - b.requestsTotal)} |`);
  lines.push(`| Third-party requests | ${b.thirdPartyRequests} | ${c.thirdPartyRequests} | ${fmtSigned(c.thirdPartyRequests - b.thirdPartyRequests)} |`);
  lines.push(`| Blocked by client | ${b.blockedByClient} | ${c.blockedByClient} | ${fmtSigned(c.blockedByClient - b.blockedByClient)} |`);
  lines.push(`| Other failed | ${b.otherFailed} | ${c.otherFailed} | ${fmtSigned(c.otherFailed - b.otherFailed)} |`);
  lines.push(`| Unique scripts | ${diff.scripts.baselineCount} | ${diff.scripts.comparisonCount} | ${fmtSigned(diff.scripts.comparisonCount - diff.scripts.baselineCount)} |`);
  lines.push(`| Eval scripts | ${diff.scripts.evalCountBaseline} | ${diff.scripts.evalCountComparison} | ${fmtSigned(diff.scripts.evalCountComparison - diff.scripts.evalCountBaseline)} |`);
  lines.push(`| Console errors | ${diff.consoleErrors.baselineTotal} | ${diff.consoleErrors.comparisonTotal} | ${fmtSigned(diff.consoleErrors.comparisonTotal - diff.consoleErrors.baselineTotal)} |`);
  lines.push(`| Rendered HTML (bytes) | ${diff.dom.renderedHtmlBytesBaseline} | ${diff.dom.renderedHtmlBytesComparison} | ${fmtSigned(diff.dom.renderedHtmlBytesDelta)} |`);
  lines.push('');

  lines.push('## New Hosts Only in Comparison (Fallback / Recovery Leads)');
  lines.push('');
  if (diff.domains.onlyInComparison.length === 0) {
    lines.push('_None._');
  } else {
    lines.push('| Host | Total | OK | Blocked | Types | Sample URL |');
    lines.push('| --- | ---: | ---: | ---: | --- | --- |');
    for (const h of diff.domains.onlyInComparison) {
      lines.push(`| \`${mdCell(h.host)}\` | ${h.total} | ${h.ok} | ${h.blocked} | ${mdCell(h.resourceTypes.join(', '))} | \`${mdCell(h.sampleUrl)}\` |`);
    }
  }
  lines.push('');

  lines.push('## Newly Blocked Hosts');
  lines.push('');
  if (diff.domains.newlyBlocked.length === 0) {
    lines.push('_None._');
  } else {
    lines.push('| Host | Baseline OK | Comparison Blocked | Types |');
    lines.push('| --- | ---: | ---: | --- |');
    for (const h of diff.domains.newlyBlocked) {
      lines.push(`| \`${mdCell(h.host)}\` | ${h.baselineOk} | ${h.comparisonBlocked} | ${mdCell(h.resourceTypes.join(', '))} |`);
    }
  }
  lines.push('');

  lines.push('## Still-Active Third-Party Hosts');
  lines.push('');
  if (diff.domains.stillActiveThirdParty.length === 0) {
    lines.push('_None._');
  } else {
    lines.push('| Host | OK | Blocked | Types |');
    lines.push('| --- | ---: | ---: | --- |');
    for (const h of diff.domains.stillActiveThirdParty) {
      lines.push(`| \`${mdCell(h.host)}\` | ${h.ok} | ${h.blocked} | ${mdCell(h.resourceTypes.join(', '))} |`);
    }
  }
  lines.push('');

  lines.push('## New Console Errors');
  lines.push('');
  if (diff.consoleErrors.newErrors.length === 0) {
    lines.push('_None._');
  } else {
    for (const e of diff.consoleErrors.newErrors) {
      lines.push(`- (${e.count}x) \`${mdCell(e.message)}\``);
    }
  }
  lines.push('');

  lines.push('## New Scripts in Comparison');
  lines.push('');
  if (diff.scripts.onlyInComparison.length === 0) {
    lines.push('_None._');
  } else {
    for (const sc of diff.scripts.onlyInComparison) {
      lines.push(`- \`${mdCell(sc.id)}\` (${sc.length} bytes)`);
    }
  }
  lines.push('');

  lines.push('## DOM / Ad-Slot Audit Delta');
  lines.push('');
  lines.push(`- **Scroll locked:** baseline \`${diff.dom.scrollLock.baseline}\` -> comparison \`${diff.dom.scrollLock.comparison}\``);
  const ba = diff.dom.adSlotAudit.baseline;
  const ca = diff.dom.adSlotAudit.comparison;
  if (ba || ca) {
    lines.push(
      `- **Ad slots visible / collapsed:** baseline \`${ba ? `${ba.visibleCount}/${ba.collapsedCount}` : 'n/a'}\` -> comparison \`${ca ? `${ca.visibleCount}/${ca.collapsedCount}` : 'n/a'}\``,
    );
    lines.push(
      `- **Body visible:** baseline \`${ba ? ba.bodyVisible : 'n/a'}\` -> comparison \`${ca ? ca.bodyVisible : 'n/a'}\``,
    );
  }
  lines.push('');

  return `${lines.join('\n')}\n`;
}
