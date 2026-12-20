<div align="center">
  <img src="src/icons/icon-128.png" alt="DevTools RE & Ad-Block Collector logo" width="80" height="80">
  <h1>DevTools RE &amp; Ad-Block Collector</h1>
  <p>
    Chrome Manifest V3 extension that captures Chrome DevTools Protocol (CDP) network, script, child-target (OOPIF/worker), DOM/Shadow DOM, and runtime telemetry for the active tab and exports a structured per-site artifact bundle for reverse engineering and ad-block rule development.
  </p>
  <p>
    <a href="https://github.com/Dabrogost/Collector/actions/workflows/test.yml"><img src="https://img.shields.io/github/actions/workflow/status/Dabrogost/Collector/test.yml?branch=main&amp;label=CI&amp;style=flat" alt="CI Status"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/Dabrogost/Collector?style=flat" alt="License"></a>
    <a href="https://github.com/Dabrogost/Collector/commits/main"><img src="https://img.shields.io/github/last-commit/Dabrogost/Collector?style=flat" alt="Last Commit"></a>
    <img src="https://img.shields.io/badge/Chrome-Manifest%20V3-00B1D5?style=flat" alt="Chrome Manifest V3">
    <img src="https://img.shields.io/badge/Node.js-20%2B-339933?style=flat" alt="Node.js 20+">
  </p>
</div>

## What It Captures

- **Network, WebSockets, TLS & Redirect Chains:** CDP requests/headers/initiators, `Network.getRequestPostData` payloads, full redirect/bounce chains, TLS `securityDetails` (`subjectName`, `sanList`, `remoteIPAddress`) for CNAME cloaking detection, HAR 1.2, `requests.jsonl`, `websockets.jsonl` (WS/SSE frames), Chrome Privacy Sandbox headers, and immediate SHA-256 deduplicated body capture (skips binary/media segments by default while keeping `.m3u8`/`.mpd` manifests).
- **Scripts & Obfuscation Triage:** Parsed script sources via `Debugger.getScriptSource` (including inline, `eval`, and `blob:` scripts) across the main tab, cross-origin iframes (OOPIFs), and workers, with `Debugger.setSkipAllPauses({ skip: true })` to bypass `debugger;` loops and obfuscation scoring in `scripts/index.json`.
- **DOM, Overlays, Pixels, Listeners & Screenshots:** Initial document HTML, pierced CDP DOM tree, serialized rendered HTML with Shadow DOM/template/iframe markers, overlay/ad candidates with matched CSS rules, hidden `1x1` tracking pixels, hidden sync iframes, `<link rel="preconnect">`, `DOMDebugger.getEventListeners` click/popunder listeners, `html`/`body` scroll-lock status, and viewport screenshots (`dom/screenshot.webp`).
- **Runtime, Storage, Ad-Tech & Audits:** Console logs/exceptions, Chromium `Audits.issueAdded` warnings (3P cookies, bounce tracking, CSP), non-native `window` globals diff, cookies, `localStorage`, `sessionStorage`, `indexedDB` databases/stores, Cache Storage, Service Worker registrations, and live Prebid.js / GPT / `__tcfapi` / `__uspapi` / `__gpp` consent state (`runtime/adtech.json`).
- **Optional MAIN-World Hooks (off by default):** Non-enumerable `Symbol` ring buffer injected across the main tab and cross-origin OOPIF iframes logging dynamic DOM insertions, `JSON.parse` (>2 KB), `eval`/`Function`, `fetch`, `XMLHttpRequest.open`, `window.open`, `setInterval`/targeted `setTimeout`, `WebAssembly.instantiate`, browser fingerprinting (Canvas, WebGL, Audio, WebRTC, `userAgentData`, `getBattery`, `enumerateDevices`, `fonts.check`), Privacy Sandbox calls (`browsingTopics`, `runAdAuction`, `joinAdInterestGroup`), JS `document.cookie`/`Storage.setItem`/`sendBeacon`/`new Image().src`/`postMessage`/`BroadcastChannel` write attribution, anti-adblock bait probing (`getComputedStyle` on bait elements), and runtime unpacking (`atob`, `TextDecoder.decode`, `URL.createObjectURL` blobs, `Worker`/`SharedWorker`, `document.write`/`insertAdjacentHTML`).
- **RE, Ad-Block & Privacy Intelligence Brief:** Auto-generated `summary.md` (Sections 1-12), `runtime/privacy-intel.json`, `network/kill-tree.json`, and ready-to-test `filters/suggested-rules.txt` highlighting third-party domains, blocked vs. unblocked ad endpoints, CNAME cloaking & shared-IP suspects, rotating/DGA ad-recovery domains, cross-domain ID exfiltration, tracking query parameters, root-cause script Kill Tree, fingerprinting scripts, anti-adblock bait probes, and tiered uBlock Origin/AdGuard filter drafts.

## Build & Test

Requires Node.js 20+.

```sh
npm install
npm run build
npm test
npm run package   # builds, audits SW bundle, and writes release/collector-v<version>.zip + SHA256SUMS.txt
```

## Load in Chrome

### Option A: Download a Prebuilt Release

1. Download `collector-vX.Y.Z.zip` from [GitHub Releases](https://github.com/Dabrogost/Collector/releases) and unzip it into a folder.
2. Open `chrome://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select the unzipped folder.
4. Click the **Open RE Collector** toolbar icon to open the Side Panel.

### Option B: Build from Source

1. Run `npm install` and `npm run build` to generate `dist/`.
2. Open `chrome://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select `dist/`.
4. Click the **Open RE Collector** toolbar icon to open the Side Panel.

### Optional: Suppress the Debugger Banner

Relaunch Chrome (after closing all Chrome processes) with `--silent-debugger-extension-api`:

```powershell
# Windows (PowerShell)
& "C:\Program Files\Google\Chrome\Application\chrome.exe" --silent-debugger-extension-api
```

```sh
# macOS
open -a "Google Chrome" --args --silent-debugger-extension-api

# Linux
google-chrome --silent-debugger-extension-api
```

## Usage

- **Reload & Record:** Attaches CDP (and optional MAIN-world hooks) before reloading the active tab from byte 0.
- **Start Recording:** Attaches CDP to the already-loaded active tab.
- **Snapshot DOM:** Captures rendered DOM, CDP tree, overlays/listeners/CSS, screenshot, globals diff, extended storage, and hook events on demand.
- **Stop:** Takes a final snapshot, detaches the debugger, and persists the session in IndexedDB.
- **Export:** Click **Folder** to write directly to a chosen root directory (File System Access API) or **ZIP** to download an archive.
- **Sanitize / Redact for sharing:** Export-time toggle that leaves the raw IndexedDB session intact while redacting cookies, auth/session/token/IP headers, storage values, JWTs/JWEs, emails, extension IDs, sensitive query params, audit URLs, embedded body URLs, and omitting the viewport screenshot.

## Export Bundle Layout

```text
<hostname>/<YYYY-MM-DD_HH-mm-ss>/
├── README.md                 # points humans and AI agents straight to INDEX.json
├── INDEX.json                # machine-readable manifest, blockedRequests, and highlights
├── meta.json
├── summary.md
├── dom/
│   ├── initial.html
│   ├── rendered.html
│   ├── cdp-tree.json
│   ├── overlays.json
│   ├── screenshot.webp       # captured when screenshot option is enabled (omitted when sanitized)
│   └── mutations.jsonl       # included when MAIN-world hooks are enabled
├── filters/
│   └── suggested-rules.txt   # tiered uBlock Origin / AdGuard filter & scriptlet draft
├── network/
│   ├── kill-tree.json        # root-cause loader -> spawned scripts/iframes/sync chains
│   ├── requests.har
│   ├── requests.jsonl        # enriched with ts, bodyFile, gqlOps, and setCookies
│   ├── websockets.jsonl      # included when WebSocket or SSE frames are captured
│   └── bodies/<sha256-12>.<ext>
├── scripts/
│   ├── index.json
│   └── <sha256-12>_<name>.js
└── runtime/
    ├── adtech.json           # Prebid / GPT / consent CMP & tracker SDK state
    ├── audits.jsonl          # included when Chromium Audits issues are raised
    ├── console.jsonl
    ├── decoded-tokens.jsonl  # decoded JWTs and base64 JSON/XML payloads
    ├── globals.json
    ├── privacy-intel.json    # fingerprinting, CNAME/shared-IP, DGA, ID leaks & attribution
    ├── storage.json
    ├── targets.json          # included when OOPIFs or workers are attached
    ├── timeline.jsonl        # unified chronological event timeline
    ├── unpacked.jsonl        # included when atob/TextDecoder/Blob/Worker hooks fire
    └── unpacked-blobs/       # full runtime-unpacked payloads
```

## License

Licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE) for full terms.

