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
