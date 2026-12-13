const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');

test('static/diagnostics.js has zero innerHTML and zero inline handlers in index.html', () => {
  const diagJs = fs.readFileSync(path.join(ROOT, 'static', 'diagnostics.js'), 'utf8');
  assert.equal(diagJs.includes('innerHTML'), false, 'diagnostics.js must never use innerHTML');
  assert.equal(diagJs.includes('insertAdjacentHTML'), false);
  assert.equal(diagJs.includes('outerHTML'), false);

  const html = fs.readFileSync(path.join(ROOT, 'static', 'index.html'), 'utf8');
  assert.ok(html.includes('<script src="/diagnostics.js" defer></script>'));
  assert.ok(html.indexOf('/diagnostics.js') < html.indexOf('/addon-bridge.js'));
  assert.ok(html.indexOf('/diagnostics.js') < html.indexOf('/debian.js'));
  assert.ok(html.indexOf('/diagnostics.js') < html.indexOf('/app.js'));
  assert.ok(html.includes('id="export-diagnostics-btn"'));
  assert.ok(html.includes('id="diagnostics-dialog"'));
  assert.equal(/\bon[a-z]+\s*=/i.test(html), false, 'index.html must contain zero inline event handlers');
});

test('GoldDiagnostics exports, switches platform reveal label, and handles expired 404 reveal', async () => {
  const elements = {};
  function makeEl(id) {
    return {
      id,
      hidden: false,
      disabled: false,
      open: false,
      textContent: '',
      listeners: {},
      addEventListener(evt, fn) { this.listeners[evt] = fn; },
      showModal() { this.open = true; },
      close() { this.open = false; },
      setAttribute() {},
      removeAttribute() {},
    };
  }
  for (const id of [
    'export-diagnostics-btn', 'diagnostics-dialog', 'diagnostics-status', 'diagnostics-result',
    'diagnostics-error', 'diagnostics-reveal-btn', 'diagnostics-path', 'diagnostics-meta',
    'diagnostics-fallback-note', 'diagnostics-export-desktop-btn', 'diagnostics-private-btn',
    'diagnostics-close-btn', 'diagnostics-close-icon', 'addon-export-diag-btn',
  ]) {
    elements[id] = makeEl(id);
  }

  const calls = [];
  const winListeners = {};
  const sandbox = {
    window: null,
    document: {
      readyState: 'complete',
      getElementById: (id) => elements[id] || null,
      addEventListener: () => {},
    },
    sessionStorage: {
      getItem: (k) => (k === 'gold-vm-manager-token' ? 'tok-test-123' : null),
    },
    fetch: async (url, opts) => {
      calls.push({ url, opts });
      if (url === '/api/diagnostics/export') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            export_id: 'a'.repeat(32),
            filename: 'GoldVMManager-Diagnostics-20261208-000000-ab12.zip',
            saved_location: 'desktop',
            display_path: '~/Desktop/GoldVMManager-Diagnostics-20261208-000000-ab12.zip',
            platform: 'windows',
            size_bytes: 12345,
            entry_count: 4,
            truncated: false,
            redacted: true,
            revealed: true,
            recent_error_count: 1,
          }),
        };
      }
      if (url === '/api/diagnostics/reveal') {
        return {
          ok: false,
          status: 404,
          json: async () => ({ ok: false, code: 'export_not_found', error: 'expired' }),
        };
      }
      throw new Error(`unexpected fetch ${url}`);
    },
  };
  sandbox.window = sandbox;
  sandbox.addEventListener = (evt, fn) => { winListeners[evt] = fn; };

  const code = fs.readFileSync(path.join(ROOT, 'static', 'diagnostics.js'), 'utf8');
  vm.runInNewContext(code, sandbox);

  assert.ok(sandbox.GoldDiagnostics);
  const res = await sandbox.GoldDiagnostics.exportNow();
  assert.equal(res.ok, true);
  assert.equal(elements['diagnostics-dialog'].open, true);
  assert.equal(elements['diagnostics-reveal-btn'].textContent, '在资源管理器中显示');
  assert.equal(elements['diagnostics-path'].textContent, '~/Desktop/GoldVMManager-Diagnostics-20261208-000000-ab12.zip');
  assert.equal(calls[0].opts.headers.Authorization, 'Bearer tok-test-123');

  // Expired reveal 404 shows helpful prompt to re-export
  await sandbox.GoldDiagnostics.revealLastExport();
  assert.equal(elements['diagnostics-error'].hidden, false);
  assert.ok(elements['diagnostics-error'].textContent.includes('重新导出'));
});

test('T-005-6 (M-6): #diag-include-runtime-logs exists unchecked, honoured by export buttons, and sidebar/addon open dialog', async () => {
  const html = fs.readFileSync(path.join(ROOT, 'static', 'index.html'), 'utf8');
  assert.match(html, /<input[^>]+id="diag-include-runtime-logs"[^>]+type="checkbox"/);
  assert.doesNotMatch(html, /id="diag-include-runtime-logs"[^>]*checked/);

  const elements = {};
  function makeEl(id) {
    return {
      id,
      hidden: false,
      disabled: false,
      open: false,
      checked: false,
      textContent: '',
      listeners: {},
      addEventListener(evt, fn) { this.listeners[evt] = fn; },
      showModal() { this.open = true; },
      close() { this.open = false; },
      setAttribute() {},
      removeAttribute() {},
    };
  }
  for (const id of [
    'export-diagnostics-btn', 'diagnostics-dialog', 'diagnostics-status', 'diagnostics-result',
    'diagnostics-error', 'diagnostics-reveal-btn', 'diagnostics-path', 'diagnostics-meta',
    'diagnostics-fallback-note', 'diagnostics-export-desktop-btn', 'diagnostics-private-btn',
    'diagnostics-close-btn', 'diagnostics-close-icon', 'addon-export-diag-btn', 'diag-include-runtime-logs',
  ]) {
    elements[id] = makeEl(id);
  }

  const exportPayloads = [];
  const sandbox = {
    window: null,
    document: {
      readyState: 'complete',
      getElementById: (id) => elements[id] || null,
      addEventListener: () => {},
    },
    sessionStorage: { getItem: () => 'tok-test-123' },
    fetch: async (_url, opts) => {
      exportPayloads.push(JSON.parse(opts.body));
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          export_id: 'b'.repeat(32),
          filename: 'diag.zip',
          saved_location: 'desktop',
          display_path: '~/Desktop/diag.zip',
          platform: 'macos',
          size_bytes: 100,
          entry_count: 1,
        }),
      };
    },
  };
  sandbox.window = sandbox;
  sandbox.addEventListener = () => {};

  const code = fs.readFileSync(path.join(ROOT, 'static', 'diagnostics.js'), 'utf8');
  vm.runInNewContext(code, sandbox);

  // 1. Sidebar & addon buttons open dialog and reset checkbox WITHOUT firing export
  elements['diag-include-runtime-logs'].checked = true;
  elements['export-diagnostics-btn'].listeners.click();
  assert.equal(elements['diagnostics-dialog'].open, true);
  assert.equal(elements['diag-include-runtime-logs'].checked, false);
  assert.equal(exportPayloads.length, 0);

  elements['diagnostics-dialog'].close();
  elements['diag-include-runtime-logs'].checked = true;
  elements['addon-export-diag-btn'].listeners.click();
  assert.equal(elements['diagnostics-dialog'].open, true);
  assert.equal(elements['diag-include-runtime-logs'].checked, false);
  assert.equal(exportPayloads.length, 0);

  // 2. Toggling checkbox is honoured by desktop and private export buttons
  elements['diag-include-runtime-logs'].checked = true;
  await elements['diagnostics-export-desktop-btn'].listeners.click();
  assert.deepEqual(exportPayloads[0], { destination: 'desktop', reveal: true, include_runtime_logs: true });

  elements['diag-include-runtime-logs'].checked = false;
  await elements['diagnostics-private-btn'].listeners.click();
  assert.deepEqual(exportPayloads[1], { destination: 'private', reveal: true, include_runtime_logs: false });
});

test('G12: GoldDiagnostics fetches redacted summary and copies to clipboard without innerHTML', async () => {
  const elements = {};
  function makeEl(id) {
    return {
      id,
      hidden: false,
      disabled: false,
      open: false,
      textContent: '',
      listeners: {},
      addEventListener(evt, fn) { this.listeners[evt] = fn; },
      showModal() { this.open = true; },
      close() { this.open = false; },
      setAttribute() {},
      removeAttribute() {},
    };
  }
  for (const id of [
    'export-diagnostics-btn', 'diagnostics-dialog', 'diagnostics-status', 'diagnostics-result',
    'diagnostics-error', 'diagnostics-reveal-btn', 'diagnostics-path', 'diagnostics-meta',
    'diagnostics-fallback-note', 'diagnostics-export-desktop-btn', 'diagnostics-private-btn',
    'diagnostics-close-btn', 'diagnostics-close-icon', 'addon-export-diag-btn',
    'diagnostics-summary-text', 'diagnostics-summary-note', 'diagnostics-summary-refresh-btn',
    'diagnostics-copy-summary-btn',
  ]) {
    elements[id] = makeEl(id);
  }
  const copied = [];
  const fetchUrls = [];
  const sandbox = {
    window: null,
    navigator: {
      clipboard: {
        writeText: async (txt) => { copied.push(txt); },
      },
    },
    document: {
      readyState: 'complete',
      getElementById: (id) => elements[id] || null,
      addEventListener: () => {},
    },
    sessionStorage: { getItem: () => 'tok-test-123' },
    fetch: async (url) => {
      fetchUrls.push(url);
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, copy_text: 'GoldVM v1.7.17 (macOS arm64)\nRecentErrors: none' }),
      };
    },
  };
  sandbox.window = sandbox;
  sandbox.addEventListener = () => {};

  const code = fs.readFileSync(path.join(ROOT, 'static', 'diagnostics.js'), 'utf8');
  vm.runInNewContext(code, sandbox);

  await elements['diagnostics-summary-refresh-btn'].listeners.click();
  assert.deepEqual(fetchUrls, ['/api/diagnostics/summary']);
  assert.equal(elements['diagnostics-summary-text'].textContent, 'GoldVM v1.7.17 (macOS arm64)\nRecentErrors: none');

  await elements['diagnostics-copy-summary-btn'].listeners.click();
  assert.deepEqual(copied, ['GoldVM v1.7.17 (macOS arm64)\nRecentErrors: none']);
  assert.equal(elements['diagnostics-summary-note'].hidden, false);
});

test('L1 & L2: summary section has zero inline styles and copy refuses error text when fetch failed', async () => {
  const html = fs.readFileSync(path.join(ROOT, 'static', 'index.html'), 'utf8');
  const start = html.indexOf('id="diagnostics-summary-section"');
  const end = html.indexOf('id="diag-include-runtime-logs"', start);
  assert.equal(html.slice(start, end).includes('style='), false, 'diagnostics summary HTML must contain zero inline style= (CSP style-src self)');

  const elements = {};
  const makeEl = (id) => ({
    id, hidden: false, disabled: false, value: '', textContent: '', checked: false, listeners: {},
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    showModal() {}, close() {}, setAttribute() {}, removeAttribute() {},
  });
  for (const id of [
    'export-diagnostics-btn', 'diagnostics-dialog', 'diagnostics-status', 'diagnostics-result',
    'diagnostics-error', 'diagnostics-reveal-btn', 'diagnostics-path', 'diagnostics-meta',
    'diagnostics-fallback-note', 'diagnostics-export-desktop-btn', 'diagnostics-private-btn',
    'diagnostics-close-btn', 'diagnostics-close-icon', 'addon-export-diag-btn',
    'diagnostics-summary-text', 'diagnostics-summary-note', 'diagnostics-summary-refresh-btn',
    'diagnostics-copy-summary-btn',
  ]) elements[id] = makeEl(id);
  const copied = [];
  const sandbox = {
    window: null,
    navigator: { clipboard: { writeText: async (t) => { copied.push(t); } } },
    document: { readyState: 'complete', getElementById: (id) => elements[id] || null, addEventListener: () => {} },
    sessionStorage: { getItem: () => 'tok' },
    fetch: async () => ({ ok: false, status: 500, json: async () => ({ ok: false, error: 'backend_err_secret' }) }),
  };
  sandbox.window = sandbox; sandbox.addEventListener = () => {};
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'static', 'diagnostics.js'), 'utf8'), sandbox);

  await elements['diagnostics-summary-refresh-btn'].listeners.click();
  await elements['diagnostics-copy-summary-btn'].listeners.click();
  assert.deepEqual(copied, [], 'copySummary must never copy error text when summary fetch failed');
  assert.match(elements['diagnostics-summary-note'].textContent, /尚无有效脱敏摘要/);
});
