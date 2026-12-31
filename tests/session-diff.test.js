import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildSessionDiff, renderSessionDiffMarkdown } from '../src/shared/session-diff.js';
import { buildSessionDiffFiles } from '../src/sidepanel/exporter.js';

describe('session-diff.js & diff bundle export', () => {
  it('computes host, script, console error, and DOM/adSlotAudit deltas and renders Markdown', () => {
    const baseline = {
      session: {
        id: 'sess_base',
        hostname: 'news.example.com',
        initialHostname: 'news.example.com',
        label: 'baseline',
        startedAt: Date.UTC(2026, 4, 1, 12, 0, 0),
        options: { mainHooks: false },
      },
      requests: [
        { url: 'https://news.example.com/', resourceType: 'Document', isThirdParty: false, status: 200 },
        { url: 'https://ads.example.net/tag.js?token=secret123', resourceType: 'Script', isThirdParty: true, status: 200 },
        { url: 'https://cdn.example.com/app.js', resourceType: 'Script', isThirdParty: true, status: 200 },
      ],
      scripts: [
        { scriptId: '1', url: 'https://news.example.com/main.js', hash: 'aaaa1111bbbb2222', length: 500 },
        { scriptId: '2', url: '', isEval: true, hash: 'eeee1111ffff2222', length: 120 },
      ],
      events: [
        { kind: 'console', level: 'error', data: { text: 'Old warning error' } },
      ],
      latestSnapshot: {
        renderedHtml: '<html><body>' + 'x'.repeat(200) + '</body></html>',
        overlays: {
          scrollLock: { locked: true },
          adSlotAudit: { bodyVisible: true, adoptedStyleSheetCount: 0, visibleCount: 4, collapsedCount: 0 },
        },
      },
    };

    const comparison = {
      session: {
        id: 'sess_comp',
        hostname: 'news.example.com',
        initialHostname: 'news.example.com',
        label: 'filtered',
        startedAt: Date.UTC(2026, 4, 1, 12, 5, 0),
        options: { mainHooks: true },
      },
      requests: [
        { url: 'https://news.example.com/', resourceType: 'Document', isThirdParty: false, status: 200 },
        { url: 'https://ads.example.net/tag.js?token=secret123', resourceType: 'Script', isThirdParty: true, failed: true, errorText: 'net::ERR_BLOCKED_BY_CLIENT' },
        { url: 'https://cdn.example.com/app.js', resourceType: 'Script', isThirdParty: true, status: 200 },
        { url: 'https://fallback-proxy.example.org/session/1', resourceType: 'Script', isThirdParty: true, status: 200 },
      ],
      scripts: [
        { scriptId: '1', url: 'https://news.example.com/main.js', hash: 'aaaa1111bbbb2222', length: 500 },
        { scriptId: '3', url: 'https://fallback-proxy.example.org/session/1', hash: 'cccc3333dddd4444', length: 900 },
      ],
      events: [
        { kind: 'console', level: 'error', data: { text: 'New playback error' } },
      ],
      latestSnapshot: {
        renderedHtml: '<html><body>ok</body></html>',
        overlays: {
          scrollLock: { locked: false },
          adSlotAudit: { bodyVisible: true, adoptedStyleSheetCount: 2, visibleCount: 0, collapsedCount: 4 },
        },
      },
    };

    const diff = buildSessionDiff({ baseline, comparison, sanitize: true });
    assert.equal(diff.sanitized, true);
    assert.equal(diff.baseline.label, 'baseline');
    assert.equal(diff.comparison.label, 'filtered');
    assert.equal(diff.domains.onlyInComparison.length, 1);
    assert.equal(diff.domains.onlyInComparison[0].host, 'fallback-proxy.example.org');
    assert.equal(diff.domains.newlyBlocked.length, 1);
    assert.equal(diff.domains.newlyBlocked[0].host, 'ads.example.net');
    assert.equal(diff.domains.stillActiveThirdParty.some((h) => h.host === 'cdn.example.com'), true);
    assert.equal(diff.scripts.onlyInComparison[0].id, 'https://fallback-proxy.example.org/session/1');
    assert.equal(diff.scripts.evalCountBaseline, 1);
    assert.equal(diff.scripts.evalCountComparison, 0);
    assert.equal(diff.consoleErrors.newErrors[0].message, 'New playback error');
    assert.equal(diff.consoleErrors.resolvedErrors[0].message, 'Old warning error');
    assert.ok(diff.dom.renderedHtmlBytesDelta < 0);
    assert.equal(diff.dom.scrollLock.baseline, true);
    assert.equal(diff.dom.scrollLock.comparison, false);
    assert.equal(diff.dom.adSlotAudit.comparison.collapsedCount, 4);

    const md = renderSessionDiffMarkdown(diff);
    assert.match(md, /# Session Diff: news\.example\.com/);
    assert.match(md, /fallback-proxy\.example\.org/);
    assert.match(md, /ads\.example\.net/);
    assert.match(md, /New playback error/);
    assert.doesNotMatch(md, /secret123/);

    const bundle = buildSessionDiffFiles({ baseline, comparison, sanitize: true });
    assert.match(bundle.diffFolderName, /^diff_.*_baseline_vs_.*_filtered_sanitized$/);
    assert.ok(bundle.files.has('diff.json'));
    assert.ok(bundle.files.has('diff.md'));
    assert.doesNotMatch(bundle.files.get('diff.json'), /secret123/);
  });
});
