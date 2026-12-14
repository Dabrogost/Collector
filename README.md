# DevTools RE & Ad-Block Collector

Chrome Manifest V3 extension that captures Chrome DevTools Protocol (CDP) network, script, DOM/Shadow DOM, and runtime telemetry for the active tab and exports a structured per-site artifact bundle for reverse engineering and ad-block rule development.

## What It Captures

- **Network & Bodies:** CDP requests/headers/initiators, HAR 1.2, `requests.jsonl`, and immediate SHA-256 deduplicated body capture (skips binary/media segments by default while keeping `.m3u8`/`.mpd` manifests).
- **Scripts:** Parsed script sources via `Debugger.getScriptSource` (including inline, `eval`, and `blob:` scripts) with `Debugger.setSkipAllPauses({ skip: true })` to bypass `debugger;` loops.
- **DOM & Overlays:** Initial document HTML, pierced CDP DOM tree, serialized rendered HTML with Shadow DOM and iframe markers, and cosmetic/overlay element candidates.
- **Runtime & Storage:** Console logs/exceptions, non-native `window` globals diff, cookies, `localStorage`, and `sessionStorage`.
- **Optional MAIN-World Hooks (off by default):** Non-enumerable `Symbol` ring buffer logging dynamic DOM insertions, `JSON.parse` (>2 KB), `eval`/`Function`, `fetch`, and `XMLHttpRequest.open`.
- **RE Brief:** Auto-generated `summary.md` highlighting third-party domains, media/manifest endpoints, top script initiators, dynamic scripts, overlays, globals, and console errors.

## Build & Test

Requires Node.js 20+.

```sh
npm install
npm run build
npm test
```

## Load in Chrome

1. Run `npm run build` to generate `dist/`.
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
- **Snapshot DOM:** Captures rendered DOM, CDP tree, overlays, globals diff, storage, and hook events on demand.
- **Stop:** Takes a final snapshot, detaches the debugger, and persists the session in IndexedDB.
- **Export:** Click **Folder** to write directly to a chosen root directory (File System Access API) or **ZIP** to download an archive.

## Export Bundle Layout

```text
<hostname>/<YYYY-MM-DD_HH-mm-ss>/
├── meta.json
├── summary.md
├── dom/
│   ├── initial.html
│   ├── rendered.html
│   ├── cdp-tree.json
│   ├── overlays.json
│   └── mutations.jsonl       # included when MAIN-world hooks are enabled
├── network/
│   ├── requests.har
│   ├── requests.jsonl
│   └── bodies/<sha256-12>.<ext>
├── scripts/
│   ├── index.json
│   └── <sha256-12>_<name>.js
└── runtime/
    ├── console.jsonl
    ├── globals.json
    └── storage.json
```
