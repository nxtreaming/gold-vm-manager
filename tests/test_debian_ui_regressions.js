const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const STATIC_DIR = path.join(ROOT, 'static');
const DEBIAN_JS = fs.readFileSync(path.join(STATIC_DIR, 'debian.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(STATIC_DIR, 'index.html'), 'utf8');

test('static audit: zero hostLabel references, zero inline handlers in index.html, and no undefined template calls', () => {
  const jsFiles = fs.readdirSync(STATIC_DIR).filter((f) => f.endsWith('.js')).sort();
  assert.ok(jsFiles.length >= 5);
  for (const fname of jsFiles) {
    const src = fs.readFileSync(path.join(STATIC_DIR, fname), 'utf8');
    assert.doesNotMatch(src, /\bhostLabel\b/, `Undefined hostLabel found in static/${fname}`);

    // Collect declared identifiers in file
    const defs = new Set();
    for (const m of src.matchAll(/\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g)) defs.add(m[1]);
    for (const m of src.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/g)) defs.add(m[1]);
    for (const m of src.matchAll(/\b(?:const|let|var)\s*\{([^}]+)\}\s*=/g)) {
      for (const part of m[1].split(',')) {
        const nm = part.split(':').pop().split('=')[0].trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(nm)) defs.add(nm);
      }
    }
    const allowedGlobals = new Set([
      'String', 'Number', 'Boolean', 'Math', 'Date', 'JSON', 'Array', 'Object', 'Set', 'Map',
      'RegExp', 'Error', 'Promise', 'URL', 'URLSearchParams', 'AbortController',
      'encodeURIComponent', 'decodeURIComponent', 'parseInt', 'parseFloat', 'isNaN', 'isFinite',
      'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'requestAnimationFrame',
      'fetch', 'confirm', 'alert', 'structuredClone', 'atob', 'btoa',
    ]);
    for (const m of src.matchAll(/\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g)) {
      const fn = m[1];
      assert.ok(defs.has(fn) || allowedGlobals.has(fn), `Undefined template call \${${fn}()} in static/${fname}`);
    }
  }
  assert.doesNotMatch(INDEX_HTML, /\bon[a-z]+\s*=/i, 'index.html must not contain inline on*= handlers');
});

function createFakeDomHarness({ hostPlatform = null, enginePlatform = 'macos', buildStatus = null, templateFeatures = null, staleHelperBinary = false, goldenOperation = null, vms = null, extraFetch = null } = {}) {
  class FakeClassList {
    constructor(el) { this.el = el; this.set = new Set(); }
    add(...xs) { xs.forEach((x) => x && this.set.add(x)); this.el.className = [...this.set].join(' '); }
    remove(...xs) { xs.forEach((x) => this.set.delete(x)); this.el.className = [...this.set].join(' '); }
    toggle(x, force) {
      const on = force === undefined ? !this.set.has(x) : Boolean(force);
      if (on) this.set.add(x); else this.set.delete(x);
      this.el.className = [...this.set].join(' ');
    }
    contains(x) { return this.set.has(x); }
  }

  class FakeElement {
    constructor(tag) {
      this.tagName = String(tag || 'div').toUpperCase();
      this.children = [];
      this.parentNode = null;
      this.attributes = {};
      this.dataset = {};
      this.listeners = {};
      this.style = {};
      this.className = '';
      this.classList = new FakeClassList(this);
      this.hidden = false;
      this.disabled = false;
      this.open = false;
      this.value = '';
      this.checked = false;
      this.type = '';
      this.name = '';
      this._textContent = '';
    }
    get childElementCount() { return this.children.length; }
    get textContent() {
      if (this.children.length === 0) return this._textContent;
      return this._textContent + this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join(' ');
    }
    set textContent(v) { this._textContent = String(v ?? ''); this.children = []; }
    append(...nodes) {
      for (const n of nodes) {
        if (n === null || n === undefined) continue;
        if (typeof n === 'string') {
          const span = new FakeElement('text');
          span._textContent = n;
          this.children.push(span);
        } else {
          n.parentNode = this;
          this.children.push(n);
        }
      }
    }
    appendChild(n) { this.append(n); return n; }
    prepend(...nodes) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const n = nodes[i];
        if (!n) continue;
        n.parentNode = this;
        this.children.unshift(n);
      }
    }
    replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
    remove() {
      if (this.parentNode) {
        const idx = this.parentNode.children.indexOf(this);
        if (idx >= 0) this.parentNode.children.splice(idx, 1);
      }
    }
    setAttribute(k, v) { this.attributes[k] = String(v); if (k === 'id') this.id = String(v); }
    getAttribute(k) { return Object.hasOwn(this.attributes, k) ? this.attributes[k] : null; }
    removeAttribute(k) { delete this.attributes[k]; }
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
    removeEventListener(ev, fn) {
      if (!this.listeners[ev]) return;
      this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn);
    }
    click() {
      for (const fn of (this.listeners.click || [])) fn({ preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this });
    }
    focus() {}
    scrollIntoView() {}
    showModal() { this.open = true; }
    close() { this.open = false; }
    contains(node) {
      if (node === this) return true;
      return this.children.some((c) => (c instanceof FakeElement) && c.contains(node));
    }
    querySelectorAll(sel) {
      const out = [];
      const visit = (node) => {
        for (const ch of node.children) {
          if (matches(ch, sel)) out.push(ch);
          visit(ch);
        }
      };
      visit(this);
      return out;
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    closest() { return null; }
  }

  function matches(el, sel) {
    if (!(el instanceof FakeElement)) return false;
    if (sel.startsWith('#')) return el.id === sel.slice(1);
    if (sel.startsWith('.')) return el.className.split(/\s+/).includes(sel.slice(1));
    if (sel === 'button') return el.tagName === 'BUTTON';
    return el.tagName === sel.toUpperCase();
  }

  const byId = new Map();
  const body = new FakeElement('body');
  const reg = (id, tag = 'div') => {
    const el = new FakeElement(tag);
    el.id = id;
    byId.set(id, el);
    body.append(el);
    return el;
  };
  for (const id of [
    'debian-section', 'debian-engine-bar', 'debian-vm-list', 'debian-topbar-menu', 'debian-new-top',
    'debian-navigation', 'debian-total', 'debian-section-title',
    'toast', 'app-version', 'tart-group', 'vm-navigation', 'vm-total', 'running-count',
    'build-job', 'initialization-job', 'token-input',
  ]) reg(id);
  byId.get('app-version').textContent = '1.7.14';

  const document = {
    body,
    activeElement: null,
    createElement: (tag) => new FakeElement(tag),
    getElementById: (id) => byId.get(id) || null,
    querySelector: (sel) => body.querySelector(sel),
    querySelectorAll: (sel) => body.querySelectorAll(sel),
    addEventListener: () => {},
    removeEventListener: () => {},
  };

  const statePayload = {
    ok: true,
    capabilities: hostPlatform ? { host_platform: hostPlatform } : {},
  };
  const debianStatePayload = {
    ok: true,
    engine: {
      platform: enginePlatform,
      golden_ready: !buildStatus,
      helper_ready: true,
      gvproxy_ready: true,
      mihomo_ready: true,
      debian_version: '13',
      mihomo_version: '1.19.34',
      template: templateFeatures ? { features: templateFeatures } : { features: { apt_mirror: 'official' } },
    },
    golden_operation: goldenOperation,
    golden_build: buildStatus,
    vms: Array.isArray(vms) ? vms : [{
      id: 'vm_test_1',
      name: 'demo-deb',
      state: 'stopped',
      cpus: 4,
      memory_gib: 4,
      vnc_port: 5910,
      network_mode: 'offline',
      clipboard_enabled: true,
      stale_helper_binary: staleHelperBinary,
      shares: [],
    }],
  };

  const storage = new Map([['gold-vm-manager-token', 'test-token-123']]);
  const requests = [];
  const winListeners = {};
  const windowObj = {
    document,
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    sessionStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    addEventListener: (ev, fn) => { (winListeners[ev] ||= []).push(fn); },
    removeEventListener: () => {},
    matchMedia: () => ({ matches: false }),
    location: { origin: 'http://127.0.0.1:18765', href: 'http://127.0.0.1:18765/' },
    GoldDiagnostics: { exportNow: () => {}, isExporting: () => false },
    fetch: async (url, init = {}) => {
      const u = String(url);
      requests.push({ url: u, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
      if (typeof extraFetch === 'function') {
        const custom = await extraFetch(u, init);
        if (custom) return custom;
      }
      let bodyObj = { ok: true };
      if (u.endsWith('/api/state')) bodyObj = statePayload;
      else if (u.endsWith('/api/debian/state')) bodyObj = debianStatePayload;
      else if (u.endsWith('/api/preinstall/vpn/validate')) {
        bodyObj = {
          ok: true,
          configuration_id: 'a'.repeat(32),
          configuration_stored_privately: true,
          vpn_connected: false,
          expires_in_seconds: 3600,
          summary: { node_count: 1, endpoint_count: 1, protocols: ['anytls'], warnings: [], normalization_required: false },
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => bodyObj,
        text: async () => JSON.stringify(bodyObj),
      };
    },
  };

  const sandbox = {
    window: windowObj,
    document,
    localStorage: windowObj.localStorage,
    sessionStorage: windowObj.sessionStorage,
    fetch: windowObj.fetch,
    console: { log() {}, warn() {}, error() {} },
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    requestAnimationFrame: (fn) => fn(),
    MutationObserver: class MutationObserver { constructor() {} observe() {} disconnect() {} },
    URL,
    URLSearchParams,
    AbortController,
    CustomEvent: class CustomEvent { constructor(t, d) { this.type = t; this.detail = d?.detail; } },
    Event: class Event { constructor(t) { this.type = t; } },
    HTMLElement: FakeElement,
  };
  vm.createContext(sandbox);
  vm.runInContext(DEBIAN_JS, sandbox, { filename: 'static/debian.js' });
  for (const fn of (winListeners.DOMContentLoaded || [])) fn();
  return { sandbox, document, body, byId, requests };
}

async function flushMicrotasks(n = 8) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

test('dynamic UI: clicking Prepare Debian & Delete Debian modals work without ReferenceError on macOS, Windows, engine.platform, and unknown platform', async () => {
  const cases = [
    { label: 'macOS via capabilities', hostPlatform: 'macos', enginePlatform: 'macos', expectedHost: 'Mac' },
    { label: 'Windows via capabilities', hostPlatform: 'windows', enginePlatform: 'windows', expectedHost: 'Windows 电脑' },
    { label: 'Windows via engine.platform fallback', hostPlatform: null, enginePlatform: 'windows', expectedHost: 'Windows 电脑' },
    { label: 'Unknown platform defaults to Mac', hostPlatform: null, enginePlatform: '', expectedHost: 'Mac' },
  ];

  for (const c of cases) {
    // 1. Trigger Prepare Debian modal from real button ("重新准备运行环境" in advanced menu)
    const h = createFakeDomHarness({ hostPlatform: c.hostPlatform, enginePlatform: c.enginePlatform });
    await flushMicrotasks(12);
    const allButtons = h.body.querySelectorAll('button');
    const prepBtn = allButtons.find((b) => b.textContent.includes('重新准备运行环境') || b.textContent.includes('开始准备'));
    assert.ok(prepBtn, `${c.label}: expected Prepare Debian button to be rendered`);
    assert.doesNotThrow(() => prepBtn.click(), `${c.label}: clicking Prepare button must not throw`);
    const prepModal = h.body.querySelector('.debian-modal');
    assert.ok(prepModal, `${c.label}: Prepare modal must open`);
    assert.ok(prepModal.textContent.includes(c.expectedHost), `${c.label}: expected "${c.expectedHost}" in prepare modal, got: ${prepModal.textContent}`);

    // Close modal and trigger Delete Debian VM modal from real VM card delete button
    const h2 = createFakeDomHarness({ hostPlatform: c.hostPlatform, enginePlatform: c.enginePlatform });
    await flushMicrotasks(12);
    const delBtn = h2.body.querySelectorAll('button').find((b) => b.textContent.trim() === '删除');
    assert.ok(delBtn, `${c.label}: expected Delete VM button to be rendered`);
    assert.doesNotThrow(() => delBtn.click(), `${c.label}: clicking Delete VM button must not throw`);
    const delModal = h2.body.querySelector('.debian-modal');
    assert.ok(delModal, `${c.label}: Delete modal must open`);
    assert.ok(delModal.textContent.includes(`共享进去的 ${c.expectedHost} 文件夹不会被删除`), `${c.label}: expected host label in delete modal`);
  }
});

test('dynamic UI (R-11): apt_mirror_effective notice renders only on inactive/fallback and stays silent when missing or active', async () => {
  // Missing apt_mirror_effective (legacy template.json) -> NO false warning
  const hLegacy = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    templateFeatures: { apt_mirror: 'nju' },
  });
  await flushMicrotasks(12);
  assert.doesNotMatch(hLegacy.body.textContent, /所选国内镜像未生效/);

  // Active domestic mirror -> NO warning
  const hActive = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    templateFeatures: { apt_mirror: 'nju', apt_mirror_effective: 'active' },
  });
  await flushMicrotasks(12);
  assert.doesNotMatch(hActive.body.textContent, /所选国内镜像未生效/);

  // Inactive domestic mirror -> shows gentle notice
  const hInactive = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    templateFeatures: { apt_mirror: 'nju', apt_mirror_effective: 'inactive' },
  });
  await flushMicrotasks(12);
  assert.match(hInactive.body.textContent, /上次构建所选国内镜像未生效，已自动回退官方源完成/);

  // Fallback domestic mirror during active build -> shows in-progress notice (L-1)
  const hFallbackBuild = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    buildStatus: {
      active: true,
      phase: 'installing_desktop_claude',
      progress: 60,
      message: '正在安装桌面和 Chromium',
      apt_mirror: 'ustc',
      apt_mirror_effective: 'fallback',
    },
  });
  await flushMicrotasks(12);
  assert.match(hFallbackBuild.body.textContent, /所选国内镜像未生效或已回退，当前改用 Debian 官方源继续构建/);

  // Stale helper binary fallback -> shows card notice (M-4 #2)
  const hStale = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    staleHelperBinary: true,
  });
  await flushMicrotasks(12);
  assert.match(hStale.body.textContent, /当前以旧版辅助引擎运行/);
});

test('T-005-2 & T-005-3: build_timeout_seconds selector, 900000ms prepare timeouts, and golden_operation polling', async () => {
  // 1. handleBuildGolden exposes build_timeout_seconds (default 3600) and submits chosen value
  const hBuild = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    buildStatus: { active: false, phase: 'failed', message: 'timeout' },
  });
  await flushMicrotasks(12);
  const startBtn = hBuild.body.querySelectorAll('button').find((b) => b.textContent.includes('准备运行环境') || b.textContent.includes('重新准备') || b.textContent.includes('开始准备'));
  assert.ok(startBtn);
  startBtn.click();
  await flushMicrotasks(6);

  const selects = hBuild.body.querySelectorAll('select');
  const tmoSelect = selects.find((s) => s.children.some((o) => o.value === '5400'));
  assert.ok(tmoSelect, 'build_timeout_seconds selector must exist with 5400 option');
  assert.equal(tmoSelect.value, '3600');
  tmoSelect.value = '5400';

  const modal = hBuild.body.querySelector('.debian-modal');
  const form = modal?.children?.[0];
  assert.ok(form && Array.isArray(form.listeners?.submit));
  await form.listeners.submit[0]({ preventDefault() {} });
  await flushMicrotasks(8);
  const buildReq = hBuild.requests.find((r) => r.url === '/api/debian/golden/build');
  assert.ok(buildReq);
  assert.equal(buildReq.body.build_timeout_seconds, 5400);

  // 2. prepare tools & import use timeoutMs: 900000 and golden_operation disables actions
  const debianSrc = fs.readFileSync(path.join(__dirname, '..', 'static', 'debian.js'), 'utf8');
  assert.match(debianSrc, /mode:\s*'ensure-tools'[\s\S]{0,600}timeoutMs:\s*900000/);
  assert.match(debianSrc, /mode:\s*'import'[\s\S]{0,160}timeoutMs:\s*900000/);

  const hBusyOp = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    goldenOperation: 'prepare-ensure-tools',
  });
  await flushMicrotasks(12);
  assert.match(hBusyOp.body.textContent, /正在准备并校验运行组件/);
  const advBtns = hBusyOp.byId.get('debian-topbar-menu').querySelectorAll('.debian-menu-item');
  assert.ok(advBtns.length >= 3);
  for (const b of advBtns) {
    assert.equal(b.disabled, true, `advanced menu item ${b.textContent} must be disabled when golden_operation is active`);
  }
});

test('PLAN_006 T-16: debian VPN modal supports AnyTLS protocol selection, visibility, and validate payload without tls/network', async () => {
  const h = createFakeDomHarness({ hostPlatform: 'macos', enginePlatform: 'macos' });
  await flushMicrotasks(12);

  // Open the real "配置代理" / "设置代理节点" modal on the rendered Debian VM card.
  const vpnBtn = h.body.querySelectorAll('button').find((b) => /配置代理|设置代理|更换代理/.test(b.textContent));
  assert.ok(vpnBtn, 'Debian VM card must expose VPN configuration button');
  vpnBtn.click();
  await flushMicrotasks(6);

  const modal = h.body.querySelector('.debian-modal');
  assert.ok(modal, 'VPN modal must be mounted');
  assert.match(modal.textContent, /anytls/, 'YAML hint must mention anytls');

  // Switch to the manual fields tab.
  const fieldsTab = modal.querySelectorAll('button').find((b) => b.textContent.includes('手动填写节点'));
  assert.ok(fieldsTab, 'Manual fields tab must exist');
  fieldsTab.click();
  await flushMicrotasks(4);

  const selects = modal.querySelectorAll('select');
  const protoSelect = selects.find((s) => s.children.some((o) => o.value === 'vless'));
  assert.ok(protoSelect, 'Protocol select must exist');
  const anytlsOpt = protoSelect.children.find((o) => o.value === 'anytls');
  assert.ok(anytlsOpt, 'Protocol select must include anytls');
  assert.equal(anytlsOpt.textContent, 'AnyTLS');

  const fpSelect = selects.find((s) => s.children.some((o) => o.value === 'chrome'));
  const cipherSelect = selects.find((s) => s.children.some((o) => o.value === 'aes-256-gcm'));
  const vlessSecSelect = selects.find((s) => s.children.some((o) => o.value === 'reality'));
  const tuicCcSelect = selects.find((s) => s.children.some((o) => o.value === 'bbr'));
  const hy2ObfsSelect = selects.find((s) => s.children.some((o) => o.value === 'salamander'));
  assert.ok(fpSelect && cipherSelect && vlessSecSelect && tuicCcSelect && hy2ObfsSelect);

  // Select anytls and trigger change listener.
  protoSelect.value = 'anytls';
  for (const fn of protoSelect.listeners.change || []) fn({ target: protoSelect });
  await flushMicrotasks(4);

  const byName = (nm) => modal.querySelectorAll('input').find((i) => String(i.id || '').startsWith(`debian-f-${nm}-`));
  const serverInput = byName('vpn-server');
  const portInput = byName('vpn-port');
  const uuidInput = byName('vpn-uuid');
  const passInput = byName('vpn-password');
  const sniInput = byName('vpn-sni');
  assert.ok(serverInput && portInput && uuidInput && passInput && sniInput);

  // Check visibility: password, sni, fingerprint visible; uuid, cipher, vless/tuic/hy2 rows hidden.
  assert.equal(passInput.parentNode.hidden, false);
  assert.equal(sniInput.parentNode.hidden, false);
  assert.equal(fpSelect.parentNode.hidden, false);
  assert.equal(uuidInput.parentNode.hidden, true);
  assert.equal(cipherSelect.parentNode.hidden, true);
  assert.equal(vlessSecSelect.parentNode.parentNode.hidden, true);
  assert.equal(tuicCcSelect.parentNode.parentNode.hidden, true);
  assert.equal(hy2ObfsSelect.parentNode.parentNode.hidden, true);

  // Fill fields and submit form.
  serverInput.value = '8.8.8.8';
  portInput.value = '443';
  passInput.value = 'dummy-anytls-pw';
  sniInput.value = 'any.example.com';
  fpSelect.value = 'chrome';

  const form = modal.children[0];
  assert.ok(form && Array.isArray(form.listeners?.submit));
  await form.listeners.submit[0]({ preventDefault() {} });
  await flushMicrotasks(8);

  const validateReq = h.requests.find((r) => r.url.endsWith('/api/preinstall/vpn/validate'));
  assert.ok(validateReq, 'Form submit must POST to /api/preinstall/vpn/validate');
  assert.equal(validateReq.body.submission.input_mode, 'fields');
  assert.equal(validateReq.body.submission.nodes.length, 1);
  const submitted = validateReq.body.submission.nodes[0];
  assert.deepEqual(submitted, {
    type: 'anytls',
    server: '8.8.8.8',
    port: 443,
    udp: true,
    password: 'dummy-anytls-pw',
    'skip-cert-verify': false,
    sni: 'any.example.com',
    'client-fingerprint': 'chrome',
  });
  assert.equal('tls' in submitted, false);
  assert.equal('network' in submitted, false);
});

test('G07: Headless background VM UI displays honest copy, hides desktop/password actions, and labels clipboard non-applicable', async () => {
  const vmStopped = {
    name: 'dev-hl', state: 'stopped', cpu: 2, memory_gib: 4, disk_gib: 16, allocated_mib: 512,
    vpn_configured: false, clipboard_enabled: true, clipboard_applicable: true,
    headless_effective: false, network: { mode: 'offline', runtime_mode: null }, shares: [],
  };
  const h = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    vms: [vmStopped],
  });
  await flushMicrotasks(10);

  // Stopped menu offers headless launch opening confirmation modal with non-interactive wording.
  const menuItems = h.body.querySelectorAll('.debian-menu-item');
  const hlBtn = menuItems.find((b) => b.textContent.includes('无桌面后台启动'));
  assert.ok(hlBtn, 'Stopped VM menu must offer headless background launch');
  hlBtn.click();
  await flushMicrotasks(6);

  const modal = h.body.querySelector('.debian-modal');
  assert.ok(modal, 'Headless confirm modal must appear');
  assert.match(modal.textContent, /不启动桌面|无法交互输入命令/);
  assert.match(modal.textContent, /\/home\/golduser\/\.config\/gold-headless\/autostart/);
  const submitBtn = modal.querySelectorAll('button').find((b) => b.textContent.includes('离线无桌面启动'));
  assert.ok(submitBtn);
  const modalForm = modal.children[0];
  await modalForm.listeners.submit[0]({ preventDefault() {} });
  await flushMicrotasks(8);

  const startReq = h.requests.find((r) => r.url.endsWith('/api/debian/vms/dev-hl/action'));
  assert.ok(startReq, 'Must POST /action on headless start confirm');
  assert.deepEqual(startReq.body, { action: 'start', network_mode: 'offline', headless: true });

  // Running headless VM shows headless chip, non-applicable clipboard text, no password line, and no 打开桌面 button.
  const hRun = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    vms: [{
      name: 'dev-hl', state: 'running', cpu: 2, memory_gib: 4, disk_gib: 16, allocated_mib: 512,
      vpn_configured: true, headless_effective: true, headless_ready: true, vnc_ready: false,
      clipboard_enabled: false, clipboard_applicable: false, clipboard_effective: null, clipboard_guest_enforced: null,
      network: { mode: 'protected', runtime_mode: 'protected' }, shares: [],
    }],
  });
  await flushMicrotasks(10);
  const cardText = hRun.body.textContent;
  assert.match(cardText, /运行中 · 无桌面后台（不可交互）/);
  assert.match(cardText, /剪贴板：无桌面后台模式未启用/);
  assert.equal(cardText.includes('客机侧强制状态未知'), false);
  const allBtns = hRun.body.querySelectorAll('button');
  assert.equal(allBtns.some((b) => b.textContent === '打开桌面'), false);
  assert.equal(allBtns.some((b) => b.textContent === '显示密码'), false);
});

test('G06: Advanced menu exposes clear download cache action and calls cache preview + clear endpoints', async () => {
  const h = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    goldenReady: true,
    vms: [],
  });
  const origFetch = h.requests;
  await flushMicrotasks(10);

  const advBtn = h.body.querySelectorAll('.debian-menu-item').find((b) => b.textContent.includes('清理下载缓存'));
  assert.ok(advBtn, 'Advanced menu must expose 清理下载缓存 action');
  advBtn.click();
  await flushMicrotasks(8);

  const previewReq = origFetch.find((r) => r.url.endsWith('/api/debian/cache') && r.method === 'GET');
  assert.ok(previewReq, 'Must GET /api/debian/cache before confirming clear');

  const modal = h.body.querySelector('.debian-modal');
  assert.ok(modal, 'Clear cache modal must open');
  assert.match(modal.textContent, /清理下载缓存/);
  const form = modal.children[0];
  await form.listeners.submit[0]({ preventDefault() {} });
  await flushMicrotasks(8);

  const clearReq = origFetch.find((r) => r.url.endsWith('/api/debian/cache/clear') && r.method === 'POST');
  assert.ok(clearReq, 'Confirming modal must POST /api/debian/cache/clear');
  assert.deepEqual(clearReq.body, { dry_run: false });
});

test('G01: debian bind VPN modal inspects YAML, renders multi-issue table, and completes >16 subset validation', async () => {
  const vmStopped = {
    name: 'dev-vpn', state: 'stopped', cpu: 2, memory_gib: 4, disk_gib: 16, allocated_mib: 512,
    vpn_configured: false, clipboard_enabled: true, clipboard_applicable: true,
    headless_effective: false, network: { mode: 'offline', runtime_mode: null }, shares: [],
  };
  const inspectNodes = Array.from({ length: 18 }, (_, i) => ({
    index: i + 1,
    display_label: `节点 ${String(i + 1).padStart(2, '0')}`,
    protocol: i === 17 ? 'socks5' : 'anytls',
    dialer_proxy_index: null,
    chain_exit_only: i === 17,
    selectable: true,
    yaml_line: i + 3,
    issue_codes: i === 1 ? ['invalid_port'] : [],
  }));
  const h = createFakeDomHarness({
    hostPlatform: 'macos',
    enginePlatform: 'macos',
    goldenReady: true,
    vms: [vmStopped],
    extraFetch: async (url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      if (url.endsWith('/api/preinstall/vpn/inspect')) {
        if (Array.isArray(body.selected_indices)) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true, valid: true, total_nodes: 18, max_selectable_nodes: 16, requires_subset_selection: true,
              selected_indices: body.selected_indices, inspect_token: 'deb.tok', issues: [], nodes: inspectNodes,
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true, valid: false, total_nodes: 18, max_selectable_nodes: 16, requires_subset_selection: true,
            issues: [
              { severity: 'error', code: 'too_many_nodes', node_index: null, keypath: 'proxies', yaml_line: null, message: 'SECRET' },
              { severity: 'error', code: 'invalid_port', node_index: 2, keypath: 'port', yaml_line: 14, message: 'BAD' },
            ],
            nodes: inspectNodes,
          }),
        };
      }
      if (url.endsWith('/api/preinstall/vpn/validate')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true, configuration_id: 'f'.repeat(32), summary: { node_count: 15, endpoint_count: 15, protocols: ['anytls'], warnings: [], normalization_required: false },
          }),
        };
      }
      if (url.endsWith('/api/debian/vms/dev-vpn/vpn')) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      return null;
    },
  });
  await flushMicrotasks(10);

  const menuBtn = h.body.querySelectorAll('.debian-menu-item').find((b) => b.textContent.includes('设置代理节点'));
  assert.ok(menuBtn);
  menuBtn.click();
  await flushMicrotasks(6);

  const modal = h.body.querySelector('.debian-modal');
  assert.ok(modal);
  const pathInput = modal.querySelectorAll('input').find((inp) => String(inp.id || '').startsWith('debian-f-path-'));
  assert.ok(pathInput);
  pathInput.value = '/Users/op/sub.yaml';

  const inspectBtn = modal.querySelectorAll('button').find((b) => b.textContent === '体检配置');
  assert.ok(inspectBtn);
  inspectBtn.click();
  await flushMicrotasks(10);

  const diagBox = modal.querySelector('.debian-vpn-diagnostics');
  assert.equal(diagBox.hidden, false);
  assert.match(diagBox.textContent, /节点 02 · 第 14 行 · 字段 port.*1–65535/);

  const subsetBox = modal.querySelector('.debian-vpn-subset');
  assert.equal(subsetBox.hidden, false);
  assert.match(subsetBox.textContent, /仅作链式出口（不可作上游）/);

  const form = modal.children[0];
  await form.listeners.submit[0]({ preventDefault() {} });
  await flushMicrotasks(10);

  const valReq = h.requests.find((r) => r.url.endsWith('/api/preinstall/vpn/validate'));
  assert.ok(valReq);
  assert.ok(Array.isArray(valReq.body.selected_indices) && valReq.body.selected_indices.length <= 16);
  assert.equal(valReq.body.inspect_token, 'deb.tok');

  // M4: all 18 checkboxes remain in subsetBox after pre-inspect so user can toggle unselected node 17 in.
  const allRows = subsetBox.querySelectorAll('label');
  assert.equal(allRows.length, 18);
  const firstCb = allRows[0].children[0];
  const row17Cb = allRows[16].children[0];
  assert.equal(firstCb.checked, true);
  assert.equal(row17Cb.checked, false);
  firstCb.checked = false;
  for (const fn of firstCb.listeners.change || []) fn({ target: firstCb });
  row17Cb.checked = true;
  for (const fn of row17Cb.listeners.change || []) fn({ target: row17Cb });
  assert.equal(row17Cb.checked, true);
});
