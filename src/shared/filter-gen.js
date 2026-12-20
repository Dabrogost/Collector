import { getHostname, getRegistrableDomain } from './classify.js';

const SYNC_PATH_RE = /(?:sync|setuid|cksync|usersync|match|bounce|cm-notify|pixel|tap\.php|getuid)/i;
const PURE_TRACKING_PARAM_NAMES = new Set([
  'fbclid',
  'gclid',
  'dclid',
  'gbraid',
  'wbraid',
  'ttclid',
  'msclkid',
  'yclid',
  'mc_eid',
  'igshid',
  'twclid',
  'li_fat_id',
  'sccid',
  '_gl',
  'utm_source',
  'utm_medium',
  'utm_campaign',
]);

const ANTI_ADBLOCK_SCRIPTLETS = {
  __benjiAdShieldBfa: (dom) => `${dom}##+js(aopr, __benjiAdShieldBfa)`,
  __benjiAdblockTimings: (dom) => `${dom}##+js(aopr, __benjiAdblockTimings)`,
  admiral: (dom) => `${dom}##+js(aopr, admiral)`,
  adshield: (dom) => `${dom}##+js(aopr, adshield)`,
  blockAdBlock: (dom) => `${dom}##+js(set, blockAdBlock, noopFunc)`,
  fuckAdBlock: (dom) => `${dom}##+js(set, fuckAdBlock, noopFunc)`,
  adBlockDetected: (dom) => `${dom}##+js(set, adBlockDetected, false)`,
};

const GENERIC_WRAPPER_RE = /(?:video-player__default-player|celebration__overlay|chat-line__message--emote)/i;
const REAL_AD_OVERLAY_INDICATOR_RE =
  /(?:stream-display-ad|squeezeback|paywall|modal|consent|adunit|ad-slot|ad_slot)/i;
const EXT_COSMETIC_NOISE_RE = /(?:^|[#.\s>])(?:seventv|grammarly|lastpass|1password|bitwarden)/i;
const NON_AD_CHROME_SELECTOR_RE =
  /(?:^|[#.\s_-])(?:site-header|header-reveal|bottom-tabs|navbar|nav-bar|featured-info|snow|confetti|decor|lights)(?:[.\s:>]|$)/i;
const INLINE_TINY_TAGS = new Set(['button', 'img', 'span', 'a']);
const LANDMARK_TAGS = new Set(['header', 'nav', 'footer', 'aside']);

export function isValidCosmeticSelector(sel) {
  if (!sel || typeof sel !== 'string') return false;
  if (sel.includes('…') || sel.includes('...')) return false;
  if (EXT_COSMETIC_NOISE_RE.test(sel)) return false;
  if (GENERIC_WRAPPER_RE.test(sel) && !REAL_AD_OVERLAY_INDICATOR_RE.test(sel)) {
    return false;
  }
  return true;
}

export function isActionableCosmeticCandidate(candidate) {
  if (!candidate || !isValidCosmeticSelector(candidate.selector)) return false;
  const reasons = Array.isArray(candidate.reasons) ? candidate.reasons : [];
  const hasAdKeyword = reasons.includes('ad_overlay_keyword');
  const hasLarge = reasons.includes('large_viewport_overlay');
  const hasFixedZ = reasons.includes('fixed_high_z');
  if (!hasLarge && !hasFixedZ && !hasAdKeyword) return false;

  const tag = String(candidate.tag || '').toLowerCase();
  const ratio = candidate.rect?.viewportCoverageRatio;
  const hasRatio = typeof ratio === 'number';

  if (hasAdKeyword && !hasLarge && !hasFixedZ) {
    if (INLINE_TINY_TAGS.has(tag) && (ratio ?? 0) < 0.01) {
      return false;
    }
  }

  if (!hasAdKeyword) {
    if (LANDMARK_TAGS.has(tag)) return false;
    if (String(candidate.computed?.pointerEvents || '').toLowerCase() === 'none') {
      return false;
    }
    if (NON_AD_CHROME_SELECTOR_RE.test(candidate.selector)) return false;
    if (hasFixedZ && !hasLarge && hasRatio && ratio < 0.05 && !REAL_AD_OVERLAY_INDICATOR_RE.test(candidate.selector)) {
      return false;
    }
  }
  return true;
}

function isBlockedByClient(req) {
  return Boolean(req?.failed) && /ERR_BLOCKED_BY_CLIENT/i.test(String(req?.errorText || ''));
}

function getFirstTwoPathSegments(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split('/').filter(Boolean).slice(0, 2);
    return parts.length > 0 ? `/${parts.join('/')}` : '/';
  } catch {
    return '/';
  }
}

/**
 * Generate a ready-to-test tiered uBlock Origin / AdGuard filter list from captured
 * telemetry, DGA domains, ID exfiltration, redirect sync chains, Kill Tree roots,
 * tracking query params, and anti-adblock globals/bait probes.
 * @param {{ session?: object, requests?: object[], events?: object[], latestSnapshot?: object | null, privacyIntel?: object | null, killTree?: object | null }} params
 * @returns {string}
 */
export function generateSuggestedFilters({
  session = null,
  requests = [],
  events = [],
  latestSnapshot = null,
  privacyIntel = null,
  killTree = null,
} = {}) {
  const pageHost = (session?.initialHostname || session?.hostname || 'example.com').toLowerCase();
  const pageDomain = getRegistrableDomain(pageHost) || pageHost;
  const lines = [];
  const emittedRules = new Set();

  const addRule = (targetArr, rule) => {
    if (!rule || emittedRules.has(rule)) return false;
    emittedRules.add(rule);
    targetArr.push(rule);
    return true;
  };

  // Compute per-3P-host stats to distinguish dedicated trackers vs mixed-use CDNs
  const hostStats = new Map();
  for (const req of requests) {
    if (!req?.isThirdParty || !/^https?:\/\//i.test(req.url || '')) continue;
    const host = getHostname(req.url);
    if (!host) continue;
    let st = hostStats.get(host);
    if (!st) {
      st = { total: 0, adTagged: 0, blocked: 0 };
      hostStats.set(host, st);
    }
    st.total += 1;
    if ((req.tags || []).includes('ad/tracker-keyword')) st.adTagged += 1;
    if (isBlockedByClient(req)) st.blocked += 1;
  }
  const isMixedCdn = (host) => {
    const st = hostStats.get(host);
    return Boolean(st && st.blocked === 0 && st.total > 0 && st.adTagged / st.total < 0.5);
  };

  lines.push(`! Title: Suggested Filters for ${pageHost}`);
  lines.push(`! Generated: ${new Date(session?.endedAt || session?.startedAt || Date.now()).toISOString()}`);
  lines.push('! Review and test in uBlock Origin "My filters" before adding to production lists.');
  lines.push('');

  // Tier 1: High-Confidence 3P Trackers, Rotating/DGA Domains & Cross-Domain Sync Endpoints
  const tier1 = [];
  for (const dga of privacyIntel?.dgaDomains || []) {
    addRule(tier1, `||${dga.host}^$third-party`);
    if (dga.publisherPathPattern) {
      const pat = String(dga.publisherPathPattern);
      if (!pat.includes(';') && pat !== '/' && !/(?:…|%E2%80%A6)/i.test(pat)) {
        addRule(tier1, `*${pat}*$third-party`);
      }
    }
  }
  for (const ex of privacyIntel?.idExfiltration || []) {
    if (ex.unblockedCount <= 0) continue;
    for (const dom of ex.domains || []) {
      if (!isMixedCdn(dom)) {
        addRule(tier1, `||${dom}^$third-party`);
      }
    }
  }
  for (const rc of privacyIntel?.redirectChains || []) {
    if (!rc.crossDomain) continue;
    for (const hop of rc.chain || []) {
      const hHost = getHostname(hop.url);
      if (!hHost || getRegistrableDomain(hHost) === pageDomain) continue;
      if (SYNC_PATH_RE.test(hop.url)) {
        const segPath = getFirstTwoPathSegments(hop.url);
        addRule(tier1, `||${hHost}${segPath}$third-party`);
        if (tier1.length >= 40) break;
      }
    }
    if (tier1.length >= 40) break;
  }
  for (const proxy of privacyIntel?.firstPartyAdProxies || []) {
    if (tier1.length >= 45) break;
    if (!proxy?.host || !proxy?.prefix) continue;
    addRule(tier1, `||${proxy.host}${proxy.prefix}$domain=${pageDomain}`);
  }
  for (const req of requests) {
    if (tier1.length >= 50) break;
    if (!req?.isThirdParty || isBlockedByClient(req) || req.failed) continue;
    if (!/^https?:\/\//i.test(req.url || '')) continue;
    if (!(req.tags || []).includes('ad/tracker-keyword')) continue;
    const host = getHostname(req.url);
    if (!host) continue;
    if (!isMixedCdn(host)) {
      addRule(tier1, `||${host}^$third-party`);
    } else {
      try {
        const u = new URL(req.url);
        if (u.pathname && u.pathname !== '/') {
          addRule(tier1, `||${host}${u.pathname}$third-party,domain=${pageDomain}`);
        }
      } catch {}
    }
  }

  lines.push('! --- Tier 1: 3P Trackers, Sync & Rotating/DGA Domains ---');
  if (tier1.length === 0) {
    lines.push('! (none detected)');
  } else {
    lines.push(...tier1);
  }
  lines.push('');

  // Tier 2: Root-Cause Loader Rules (Kill Tree)
  const tier2 = [];
  let rootCount = 0;
  for (const root of killTree?.roots || []) {
    if (rootCount >= 10) break;
    if (root.safeToBlockHint === 'caution') continue;
    if (root.adOrBlockedRequests < 3 && root.redirectSyncChains < 1 && root.fingerprintingCalls < 1) {
      continue;
    }
    try {
      const rawScriptUrl = String(root.scriptUrl || '');
      const u = new URL(rawScriptUrl);
      const cleanPath = u.pathname.split(';')[0].replace(/:\d+(?::-?\d+)?$/, '');
      if (
        !cleanPath ||
        cleanPath === '/' ||
        /\.(?:html?|php|aspx?|css)$/i.test(cleanPath) ||
        /(?:…|%E2%80%A6)/i.test(cleanPath) ||
        (rawScriptUrl.endsWith('…') && !u.pathname.includes(';') && !u.search)
      ) {
        continue;
      }
      if (getRegistrableDomain(u.hostname) === pageDomain) {
        const adRatio = root.adOrBlockedRequests / Math.max(1, root.totalDownstreamRequests || 0);
        if (root.adOrBlockedRequests < 3 || adRatio < 0.5) {
          continue;
        }
      }
      const rule = `||${u.hostname}${cleanPath}$script,domain=${pageDomain}`;
      if (!emittedRules.has(rule)) {
        emittedRules.add(rule);
        tier2.push(
          `! Root loader: ${root.totalDownstreamRequests} downstream reqs, ${root.spawnedDomains.length} 3P domains, ${root.redirectSyncChains} sync chains`,
        );
        tier2.push(rule);
        rootCount += 1;
      }
    } catch {}
  }

  lines.push('! --- Tier 2: Root-Cause Loader Scripts (Kill Tree) ---');
  if (tier2.length === 0) {
    lines.push('! (no high-impact root loaders safe for automated suggestion)');
  } else {
    lines.push(...tier2);
  }
  lines.push('');

  // Tier 3: Tracking Query Parameter Stripping ($removeparam)
  const tier3 = [];
  const seenParams = new Set();
  for (const tp of privacyIntel?.trackingParams || []) {
    if (!PURE_TRACKING_PARAM_NAMES.has(tp.param) || seenParams.has(tp.param)) continue;
    seenParams.add(tp.param);
    addRule(tier3, `*$removeparam=${tp.param},domain=${pageDomain}`);
  }

  lines.push('! --- Tier 3: Tracking Parameter Stripping ---');
  if (tier3.length === 0) {
    lines.push('! (none detected)');
  } else {
    lines.push(...tier3);
  }
  lines.push('');

  // Tier 4: Cosmetic, Scroll-Lock & Anti-Adblock Scriptlets
  const tier4 = [];
  if (latestSnapshot?.overlays?.scrollLock?.locked) {
    addRule(tier4, `${pageDomain}##html,body:style(overflow: auto !important)`);
  }

  const detectedGlobals = (latestSnapshot?.adtech?.detectedTrackers || []).map((t) => t.name);
  for (const g of detectedGlobals) {
    const maker = ANTI_ADBLOCK_SCRIPTLETS[g];
    if (maker) {
      addRule(tier4, `! Verify anti-adblock global "${g}":`);
      addRule(tier4, maker(pageDomain));
    }
  }

  const baitTargets = Array.from(
    new Set(
      (privacyIntel?.antiAdblockProbes || [])
        .map((b) => b.target)
        .filter(Boolean),
    ),
  ).slice(0, 5);
  if (baitTargets.length > 0) {
    tier4.push(`! Anti-adblock bait targets probed (${baitTargets.join(', ')})`);
  }

  const intervalHooks = events.filter((e) => e.kind === 'hook' && e.hookType === 'set_interval');
  if (intervalHooks.length > 0) {
    addRule(tier4, `! ${pageDomain}##+js(no-setInterval-if, <pattern>)`);
  }
  const openHooks = events.filter((e) => e.kind === 'hook' && e.hookType === 'window_open');
  if (openHooks.length > 0) {
    addRule(tier4, `! ${pageDomain}##+js(no-window-open-if, <pattern>)`);
  }

  const candidates = latestSnapshot?.overlays?.candidates || [];
  const cosmeticSelectors = Array.from(
    new Set(
      candidates
        .filter((c) => isActionableCosmeticCandidate(c))
        .map((c) => c.selector),
    ),
  ).slice(0, 10);
  for (const sel of cosmeticSelectors) {
    addRule(tier4, `${pageDomain}##${sel}`);
  }

  lines.push('! --- Tier 4: Cosmetic, Scroll-Lock & Anti-Adblock Scriptlets ---');
  if (tier4.length === 0) {
    lines.push('! (none detected)');
  } else {
    lines.push(...tier4);
  }
  lines.push('');

  return lines.join('\n');
}
