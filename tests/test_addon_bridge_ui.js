'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mount } = require('../static/addon-bridge.js');

function fixture({ apiHandler, nativeHandlers = {} }) {
  const nodes = new Map();
  const toasts = [];
  const scheduled = new Map();
  let nextTimer = 0;

  function makeEl(tag = 'div') {
    return {
      tagName: tag.toUpperCase(),
      hidden: false,
      open: false,
      disabled: false,
      checked: false,
      value: '',
      className: '',
      textContent: '',
      _text: '',
      dataset: {},
      attributes: {},
      _children: [],
      get children() {
        // Mimic real browser read-only HTMLCollection (Array.isArray === false).
        const arr = this._children;
        return {
          get length() { return arr.length; },
          0: arr[0],
          1: arr[1],
          2: arr[2],
          [Symbol.iterator]: () => arr[Symbol.iterator](),
          find: (fn) => arr.find(fn),
        };
      },
      set textContent(v) {
        this._text = String(v);
        if (v === '') this._children.length = 0;
      },
      get textContent() { return this._text || ''; },
      listeners: {},
      setAttribute(k, v) { this.attributes[k] = String(v); },
      appendChild(child) {
        child._parent = this;
        this._children.push(child);
        return child;
      },
      remove() {
        if (this._parent && Array.isArray(this._parent._children)) {
          const idx = this._parent._children.indexOf(this);
          if (idx >= 0) this._parent._children.splice(idx, 1);
          this._parent = null;
        }
      },
      querySelectorAll() { return []; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      async trigger(ev, e = {}) { return this.listeners[ev]?.(e); },
      showModal() { this.open = true; },
      close() { this.open = false; },
    };
  }

  function n(name) {
    if (!nodes.has(name)) nodes.set(name, makeEl());
    return nodes.get(name);
  }

  const document = {
    getElementById(id) {
      return n(id.replace(/^addon-/, ''));
    },
    createElement(tag) {
      return makeEl(tag);
    },
  };

  const browser = {
    webkit: { messageHandlers: nativeHandlers },
    navigator: { clipboard: { writeText: async () => {} } },
  };

  const ctrl = mount({
    document,
    api: apiHandler,
    toast: (msg) => toasts.push(msg),
    browser,
    timers: {
      setTimeout(fn, ms) { scheduled.set(++nextTimer, { fn, ms }); return nextTimer; },
      clearTimeout(id) { scheduled.delete(id); },
    },
  });

  async function tick() {
    assert.equal(scheduled.size, 1);
    const [id, item] = scheduled.entries().next().value;
    scheduled.delete(id);
    await item.fn();
  }

  return { n, ctrl, toasts, scheduled, tick };
}

test('M-13: polling transition from not-installed -> installed populates VM dropdown automatically', async () => {
  let pollStep = 0;
  const calls = [];
  const f = fixture({
    apiHandler: async (route) => {
      calls.push(route);
      if (route === '/api/addon/status') {
        pollStep += 1;
        if (pollStep === 1) {
          return { ok: true, installed: false, hidden: false, flow: { flow_id: 'f1', status: 'installing', step: 'verifying' } };
        }
        return { ok: true, installed: true, version: '1.0.1', hidden: false, skills: [], checklist: [], flow: { flow_id: 'f1', status: 'installed', version: '1.0.1' } };
      }
      if (route === '/api/debian/state') return { ok: true, vms: [{ name: 'dev-box', state: 'stopped' }] };
      if (route === '/api/state') return { ok: true, vms: [] };
      return { ok: true };
    },
  });
  await Promise.resolve();
  await Promise.resolve();
  // Poll timer scheduled for installing state -> fire it -> installed flips false -> true -> VM dropdown populates!
  await f.tick();
  assert.ok(calls.includes('/api/debian/state'));
  assert.equal(f.n('vm-select').children.length, 1);
  assert.match(f.n('vm-select').children[0].textContent, /dev-box/);
});

test('M-12: switching VM clears conflict box and prevents applying conflict resolution to another VM', async () => {
  const bindCalls = [];
  const f = fixture({
    apiHandler: async (route, opts) => {
      if (route === '/api/addon/status') {
        return { ok: true, installed: true, version: '1.0.1', hidden: false, skills: [], checklist: [], flow: null };
      }
      if (route === '/api/debian/state') {
        return { ok: true, vms: [{ name: 'vm-a', state: 'stopped' }, { name: 'vm-b', state: 'stopped' }] };
      }
      if (route === '/api/state') return { ok: true, vms: [] };
      if (route === '/api/addon/bind-vm') {
        bindCalls.push(opts.body);
        const err = new Error('conflict');
        err.code = 'share_conflict';
        err.details = { reason: 'different_mailbox_path', existing_in_path: '/a', target_in_path: '/b', conflict_token: 'tok-a' };
        throw err;
      }
      return { ok: true };
    },
  });
  await f.n('upgrade-btn').trigger('click');
  f.n('bind-ack').checked = true;
  f.n('vm-select').value = '0';
  await f.n('bind-btn').trigger('click');
  assert.equal(f.n('conflict-box').hidden, false);

  // Switch VM dropdown to vm-b -> conflict box MUST clear and clicking replace must NOT bind vm-b!
  f.n('vm-select').value = '1';
  await f.n('vm-select').trigger('change');
  assert.equal(f.n('conflict-box').hidden, true);
  await f.n('conflict-replace-btn').trigger('click');
  assert.equal(bindCalls.length, 1);
});

test('L-18 & M-10: check-update requires explicit confirmation before apply-update; local pick sends pick_id only', async () => {
  const calls = [];
  const f = fixture({
    nativeHandlers: {
      pickLicenseFile: { postMessage: async () => 'opaque-pick-id-1234567890' },
    },
    apiHandler: async (route, opts) => {
      calls.push({ route, body: opts?.body });
      if (route === '/api/addon/status') {
        return { ok: true, installed: true, version: '1.0.1', hidden: false, skills: [], checklist: [], flow: null };
      }
      if (route === '/api/debian/state' || route === '/api/state') return { ok: true, vms: [] };
      if (route === '/api/addon/check-update') {
        return { ok: true, installed_version: '1.0.1', latest_version: '1.1.0', update_available: true, within_update_window: true };
      }
      return { ok: true };
    },
  });

  // Check update MUST NOT auto-call apply-update!
  await f.n('check-update-btn').trigger('click');
  assert.equal(f.n('update-confirm-box').hidden, false);
  assert.equal(calls.filter((c) => c.route === '/api/addon/apply-update').length, 0);

  // Confirming calls apply-update with explicit target_version
  await f.n('apply-update-btn').trigger('click');
  const applyCall = calls.find((c) => c.route === '/api/addon/apply-update');
  assert.deepEqual(applyCall.body, { target_version: '1.1.0' });

  // Local license picker sends ONLY pick_id, never a filesystem path
  await f.n('pick-lic-btn').trigger('click');
  const localCall = calls.find((c) => c.route === '/api/addon/install-local');
  assert.deepEqual(localCall.body, { pick_id: 'opaque-pick-id-1234567890' });
});

test('T-005-1 (f): orphan release UI, 2-step force confirmations, and slot_still_occupied non-released wording', async () => {
  const calls = [];
  let unbindMode = 'inflight';
  let orphanMode = 'still_occupied';
  const f = fixture({
    apiHandler: async (route, opts) => {
      calls.push({ route, body: opts?.body });
      if (route === '/api/addon/status') {
        return { ok: true, installed: true, version: '1.0.5', hidden: false, skills: [], checklist: [], flow: null };
      }
      if (route === '/api/debian/state') return { ok: true, vms: [{ name: 'linux-1', state: 'stopped' }] };
      if (route === '/api/state') return { ok: true, vms: [] };
      if (route === '/api/addon/bind-vm') {
        const err = new Error('槽位已满');
        err.code = 'guest_limit_exceeded';
        err.details = { orphaned_guests: ['OldOrphan'], occupied_guests: ['OldOrphan'] };
        throw err;
      }
      if (route === '/api/addon/unbind-alias') {
        if (unbindMode === 'inflight' && !opts.body.force) {
          const err = new Error('有进行中任务');
          err.code = 'guest_has_inflight';
          throw err;
        }
        return { ok: true, unbound: true, alias: 'linux-1', still_occupies_slot: true, warning_code: 'slot_still_occupied' };
      }
      if (route === '/api/addon/release-orphan') {
        if (orphanMode === 'still_occupied' && !opts.body.force) {
          const err = new Error('仍有未收卷任务');
          err.code = 'guest_still_occupied';
          throw err;
        }
        return { ok: true, alias: opts.body.alias, still_occupies_slot: false, occupied_count: 0, max_enabled_guests: 2 };
      }
      return { ok: true };
    },
  });

  await f.n('upgrade-btn').trigger('click');
  f.n('bind-ack').checked = true;
  f.n('vm-select').value = '0';

  // 1. guest_limit_exceeded renders orphaned_guests with "释放此占用" button
  await f.n('bind-btn').trigger('click');
  assert.equal(f.n('orphan-box').hidden, false);
  const orphanRow = f.n('orphan-list').children[0];
  assert.ok(orphanRow);
  const orphanBtn = orphanRow.children.find((c) => c.textContent === '释放此占用');
  assert.ok(orphanBtn);

  // 2. Clicking "释放此占用" triggers 2-step force confirmation when guest_still_occupied
  await orphanBtn.trigger('click');
  assert.equal(f.n('unbind-force-box').hidden, false);
  assert.match(f.n('unbind-force-text').textContent, /停用该客机以释放槽位；.*未收卷结果仍保留在宿主机，之后仍可收卷；绝不删除宿主目录或文件/);
  await f.n('unbind-force-confirm-btn').trigger('click');
  const orphForceCall = calls.find((c) => c.route === '/api/addon/release-orphan' && c.body.force === true);
  assert.deepEqual(orphForceCall.body, { alias: 'OldOrphan', force: true });
  assert.equal(f.n('orphan-list').children.length, 0);
  assert.equal(f.n('orphan-box').hidden, true);

  // 3. Unbind with guest_has_inflight -> 2-step force confirm -> force:true -> slot_still_occupied never says "released/已释放"
  await f.n('unbind-btn').trigger('click');
  assert.equal(f.n('unbind-force-box').hidden, false);
  assert.match(f.n('unbind-force-text').textContent, /停用该客机以释放槽位；未收卷结果仍保留在宿主机，之后仍可收卷；绝不删除宿主目录或文件/);
  await f.n('unbind-force-confirm-btn').trigger('click');
  const unbindForceCall = calls.find((c) => c.route === '/api/addon/unbind-alias' && c.body.force === true);
  assert.deepEqual(unbindForceCall.body, { vm_type: 'debian', vm_name: 'linux-1', force: true });
  const lastToast = f.toasts[f.toasts.length - 1];
  assert.doesNotMatch(lastToast, /已释放|released/i);
  assert.match(lastToast, /槽位将在任务完成后释放/);
});
