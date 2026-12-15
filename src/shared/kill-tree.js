import { getHostname, getRegistrableDomain } from './classify.js';
import { mergeChildTargetEvents, truncateString } from './util.js';
import { extractCallerScriptFromStack, extractBounceTrackingDomains } from './privacy-intel.js';

const CORE_FIRST_PARTY_PATH_RE =
  /\/(?:_next\/static\/|_app\/immutable\/|ytmainappweb\/|js\/concat\b|player_es6|amazon-ivs-wasmworker|player-core)/i;

function isBlockedByClient(req) {
  return Boolean(req?.failed) && /ERR_BLOCKED_BY_CLIENT/i.test(String(req?.errorText || ''));
}

function normalizeScriptUrl(url) {
  return String(url || '').split('#')[0].split('?')[0];
}

function pickRealInitiatorUrl(req) {
  const stackUrl = extractCallerScriptFromStack(req?.initiator?.stack);
  if (stackUrl && /^https?:\/\//i.test(stackUrl)) return normalizeScriptUrl(stackUrl);
  const direct = String(req?.initiator?.url || '');
  if (
    direct &&
    /^https?:\/\//i.test(direct) &&
    !direct.startsWith('chrome-extension://') &&
    !direct.startsWith('__devtools_re_collector_internal__')
  ) {
    return normalizeScriptUrl(direct);
  }
  return '';
}

/**
 * Build the root-cause dependency Kill Tree from script initiators, spawned scripts,
 * child OOPIFs, downstream requests, redirect sync chains, and privacy hook callers.
 * @param {{ session?: object, requests?: object[], scripts?: object[], events?: object[], privacyIntel?: object | null }} params
 */
export function buildKillTree({
  session = null,
  requests = [],
  scripts = [],
  events = [],
  privacyIntel = null,
} = {}) {
  const pageHost = (session?.initialHostname || session?.hostname || '').toLowerCase();
  const pageReg = getRegistrableDomain(pageHost) || pageHost;
  const pageDocBase = normalizeScriptUrl(session?.initialUrl || session?.url || '');
  const dgaHostSet = new Set(
    (privacyIntel?.dgaDomains || []).map((d) => d?.host).filter(Boolean),
  );
  const bounceDomainSet = extractBounceTrackingDomains(events);
  const isAdOrBlocked = (req) => {
    if (isBlockedByClient(req) || (req?.tags || []).includes('ad/tracker-keyword')) {
      return true;
    }
    const rHost = getHostname(req?.url);
    if (!rHost) return false;
    if (dgaHostSet.has(rHost)) return true;
    const rReg = getRegistrableDomain(rHost) || rHost;
    return bounceDomainSet.has(rReg) || bounceDomainSet.has(rHost);
  };
  const pageOriginUrls = new Set(
    pageHost
      ? [
          `https://${pageHost}/`,
          `https://${pageHost}`,
          `http://${pageHost}/`,
          `http://${pageHost}`,
        ]
      : [],
  );
  const isPageDocumentUrl = (u) => {
    const clean = normalizeScriptUrl(u).toLowerCase();
    return Boolean(u) && (normalizeScriptUrl(u) === pageDocBase || pageOriginUrls.has(clean));
  };

  const scriptObfByUrl = new Map();
  for (const sc of scripts) {
    if (!sc?.url) continue;
    const key = normalizeScriptUrl(sc.url);
    const prev = scriptObfByUrl.get(key) || 0;
    if ((sc.obfuscationScore || 0) > prev) {
      scriptObfByUrl.set(key, sc.obfuscationScore || 0);
    }
  }

  const targetEvents = mergeChildTargetEvents(events);
  const targetUrlBySession = new Map();
  for (const t of targetEvents) {
    if (t.childSessionId && t.url) {
      targetUrlBySession.set(t.childSessionId, normalizeScriptUrl(t.url));
    }
  }

  const activeReqs = requests.filter((r) => !r?.redirected && /^https?:\/\//i.test(r?.url || ''));

  // Map iframe document URLs & targetSessionId back to whichever script loaded that iframe
  const iframeLoaderByUrl = new Map();
  const loaderByTargetSession = new Map();
  for (const req of activeReqs) {
    if (req.resourceType !== 'Document') continue;
    const docUrl = normalizeScriptUrl(req.url);
    if (!docUrl || isPageDocumentUrl(docUrl)) continue;
    const caller = pickRealInitiatorUrl(req);
    if (caller && !isPageDocumentUrl(caller) && caller !== docUrl && !iframeLoaderByUrl.has(docUrl)) {
      iframeLoaderByUrl.set(docUrl, caller);
    }
  }
  for (const [sid, tUrl] of targetUrlBySession.entries()) {
    if (iframeLoaderByUrl.has(tUrl)) {
      loaderByTargetSession.set(sid, iframeLoaderByUrl.get(tUrl));
    }
  }

  // Track script-to-script edges and direct requests initiated per script
  const directReqsByScript = new Map();
  const spawnedScriptsGraph = new Map(); // callerScript -> Set<childScript>
  const spawnedIframesGraph = new Map(); // callerScript -> Set<iframeUrl>
  const spawnedScriptSet = new Set();
  const pageLoadedScripts = new Set();
  const firstSeenOrder = new Map();
  let reqSeq = 0;

  const ensureDirectList = (scriptUrl) => {
    if (!firstSeenOrder.has(scriptUrl)) firstSeenOrder.set(scriptUrl, reqSeq++);
    if (!directReqsByScript.has(scriptUrl)) directReqsByScript.set(scriptUrl, []);
    return directReqsByScript.get(scriptUrl);
  };

  for (const req of activeReqs) {
    const reqUrl = normalizeScriptUrl(req.url);
    let caller = pickRealInitiatorUrl(req);
    if (req.targetSessionId) {
      const parentLoader = loaderByTargetSession.get(req.targetSessionId);
      const frameDoc = targetUrlBySession.get(req.targetSessionId);
      if (parentLoader && (!caller || caller === frameDoc)) {
        caller = parentLoader;
      }
    }
    const isScriptReq = req.resourceType === 'Script' || (req.tags || []).includes('script');
    if (isPageDocumentUrl(caller) && isScriptReq && reqUrl && !isPageDocumentUrl(reqUrl)) {
      pageLoadedScripts.add(reqUrl);
      if (!firstSeenOrder.has(reqUrl)) firstSeenOrder.set(reqUrl, reqSeq++);
    }
    if (!caller || isPageDocumentUrl(caller)) continue;

    ensureDirectList(caller).push(req);

    if (isScriptReq && reqUrl !== caller && !isPageDocumentUrl(reqUrl)) {
      const callerReg = getRegistrableDomain(getHostname(caller));
      const childReg = getRegistrableDomain(getHostname(reqUrl));
      const isCrossOrigin3pSpawn = Boolean(pageReg && callerReg === pageReg && childReg && childReg !== pageReg);
      if (!isCrossOrigin3pSpawn) {
        if (!firstSeenOrder.has(reqUrl)) firstSeenOrder.set(reqUrl, reqSeq++);
        if (!spawnedScriptsGraph.has(caller)) spawnedScriptsGraph.set(caller, new Set());
        spawnedScriptsGraph.get(caller).add(reqUrl);
        spawnedScriptSet.add(reqUrl);
      }
    }

    if (req.resourceType === 'Document' && reqUrl !== caller && !isPageDocumentUrl(reqUrl)) {
      if (!spawnedIframesGraph.has(caller)) spawnedIframesGraph.set(caller, new Set());
      spawnedIframesGraph.get(caller).add(reqUrl);
    }
  }

  // Index privacy intel metrics by caller script URL
  const fpCountByScript = new Map();
  for (const c of privacyIntel?.fingerprinting?.callers || []) {
    if (c?.script) {
      const k = normalizeScriptUrl(c.script);
      fpCountByScript.set(k, (fpCountByScript.get(k) || 0) + (c.count || 0));
    }
  }
  const cookieWritesByScript = new Map();
  for (const w of privacyIntel?.writeAttribution?.cookieWrites || []) {
    if (w?.callerScript) {
      const k = normalizeScriptUrl(w.callerScript);
      cookieWritesByScript.set(k, (cookieWritesByScript.get(k) || 0) + (w.count || 0));
    }
  }
  const storageWritesByScript = new Map();
  for (const w of privacyIntel?.writeAttribution?.storageWrites || []) {
    if (w?.callerScript) {
      const k = normalizeScriptUrl(w.callerScript);
      storageWritesByScript.set(k, (storageWritesByScript.get(k) || 0) + (w.count || 0));
    }
  }

  // Determine root loaders (scripts with direct requests that aren't themselves spawned by another script)
  const rootCandidates = Array.from(directReqsByScript.keys()).filter((s) => !spawnedScriptSet.has(s));

  // If cycles prevented any zero-indegree root for a component, add highest-degree remaining scripts
  const covered = new Set();
  const markReachable = (start) => {
    const queue = [start];
    while (queue.length > 0) {
      const cur = queue.shift();
      if (covered.has(cur)) continue;
      covered.add(cur);
      for (const next of spawnedScriptsGraph.get(cur) || []) {
        if (!covered.has(next)) queue.push(next);
      }
    }
  };
  for (const r of rootCandidates) markReachable(r);
  const remaining = Array.from(directReqsByScript.keys())
    .filter((s) => !covered.has(s))
    .sort((a, b) => {
      const aPage = Number(pageLoadedScripts.has(a));
      const bPage = Number(pageLoadedScripts.has(b));
      if (bPage !== aPage) return bPage - aPage;
      const aOrder = firstSeenOrder.get(a) ?? Number.MAX_SAFE_INTEGER;
      const bOrder = firstSeenOrder.get(b) ?? Number.MAX_SAFE_INTEGER;
      if (aOrder !== bOrder) return aOrder - bOrder;
      return (directReqsByScript.get(b)?.length || 0) - (directReqsByScript.get(a)?.length || 0);
    });
  for (const rem of remaining) {
    if (!covered.has(rem)) {
      rootCandidates.push(rem);
      markReachable(rem);
    }
  }

  const roots = [];
  for (const rootUrl of rootCandidates) {
    const visitedScripts = new Set([rootUrl]);
    const queue = [rootUrl];
    const spawnedScripts = [];
    const spawnedIframes = new Set();
    const downstreamReqs = [];

    while (queue.length > 0) {
      const cur = queue.shift();
      for (const r of directReqsByScript.get(cur) || []) {
        downstreamReqs.push(r);
      }
      for (const ifr of spawnedIframesGraph.get(cur) || []) {
        spawnedIframes.add(ifr);
      }
      for (const child of spawnedScriptsGraph.get(cur) || []) {
        if (!visitedScripts.has(child)) {
          visitedScripts.add(child);
          spawnedScripts.push(child);
          queue.push(child);
        }
      }
    }

    const host = getHostname(rootUrl);
    const rootReg = getRegistrableDomain(host) || host;
    const isThirdPartyRoot = Boolean(pageReg && rootReg && rootReg !== pageReg);

    let thirdPartyRequests = 0;
    let adOrBlockedRequests = 0;
    let unblockedAdRequests = 0;
    let redirectSyncChains = 0;
    const spawnedDomains = new Set();

    for (const r of downstreamReqs) {
      const rHost = getHostname(r.url);
      if (r.isThirdParty) {
        thirdPartyRequests += 1;
        if (rHost) spawnedDomains.add(rHost);
      }
      if (isAdOrBlocked(r)) {
        adOrBlockedRequests += 1;
        if (!isBlockedByClient(r) && !r.failed) unblockedAdRequests += 1;
      }
      if (Array.isArray(r.redirectChain) && r.redirectChain.length > 0) {
        redirectSyncChains += 1;
      }
    }

    let fingerprintingCalls = 0;
    let cookieWrites = 0;
    let storageWrites = 0;
    let maxObfScore = scriptObfByUrl.get(rootUrl) || 0;
    for (const sc of visitedScripts) {
      fingerprintingCalls += fpCountByScript.get(sc) || 0;
      cookieWrites += cookieWritesByScript.get(sc) || 0;
      storageWrites += storageWritesByScript.get(sc) || 0;
      const scScore = scriptObfByUrl.get(sc) || 0;
      if (scScore > maxObfScore) maxObfScore = scScore;
    }

    let safeToBlockHint = 'review';
    if (!isThirdPartyRoot && CORE_FIRST_PARTY_PATH_RE.test(rootUrl)) {
      safeToBlockHint = 'caution';
    } else if (isThirdPartyRoot && (adOrBlockedRequests > 0 || redirectSyncChains > 0 || fingerprintingCalls > 0)) {
      safeToBlockHint = 'high';
    }

    const impactScore =
      adOrBlockedRequests * 3 +
      thirdPartyRequests +
      redirectSyncChains * 5 +
      fingerprintingCalls * 4 +
      spawnedIframes.size * 2;

    roots.push({
      scriptUrl: rootUrl,
      host,
      isThirdParty: isThirdPartyRoot,
      obfuscationScore: maxObfScore,
      safeToBlockHint,
      directRequests: (directReqsByScript.get(rootUrl) || []).length,
      totalDownstreamRequests: downstreamReqs.length,
      thirdPartyRequests,
      adOrBlockedRequests,
      unblockedAdRequests,
      redirectSyncChains,
      fingerprintingCalls,
      cookieWrites,
      storageWrites,
      impactScore,
      spawnedScripts: spawnedScripts.slice(0, 25).map((u) => truncateString(u, 220)),
      spawnedDomains: Array.from(spawnedDomains).slice(0, 30),
      spawnedIframes: Array.from(spawnedIframes).slice(0, 20).map((u) => truncateString(u, 220)),
    });
  }

  roots.sort((a, b) => b.impactScore - a.impactScore || b.totalDownstreamRequests - a.totalDownstreamRequests);

  return {
    totalRequests: activeReqs.length,
    totalAdOrBlockedRequests: activeReqs.filter(isAdOrBlocked).length,
    roots: roots.slice(0, 25),
  };
}
