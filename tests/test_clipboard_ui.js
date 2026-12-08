const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const DEBIAN_JS = fs.readFileSync(path.join(ROOT, 'static', 'debian.js'), 'utf8');
const APP_JS = fs.readFileSync(path.join(ROOT, 'static', 'app.js'), 'utf8');

test('debian.js handles clipboard toggle, unknown effective state, restart pending, unenforced warning, and H2 risk hint', () => {
  assert.match(DEBIAN_JS, /function handleToggleClipboard\(vm\)/);
  assert.match(DEBIAN_JS, /\/api\/debian\/vms\/\$\{encodeURIComponent\(vm\.name\)\}\/clipboard/);
  assert.match(DEBIAN_JS, /关闭剪贴板同步/);
  assert.match(DEBIAN_JS, /开启剪贴板同步/);
  assert.match(DEBIAN_JS, /本次启动状态未知，重启后生效/);
  assert.match(DEBIAN_JS, /客机侧未能强制，仅宿主机查看器拦截/);
  assert.match(DEBIAN_JS, /剪贴板：已开启（客机可读写宿主机剪贴板）/);
  assert.match(DEBIAN_JS, /vm\.clipboard_guest_enforced/);
  // No innerHTML introduced in clipboard rendering
  assert.doesNotMatch(DEBIAN_JS, /clipText[\s\S]{0,200}innerHTML/);
});

test('app.js renders Tart clipboard status chip, H2 risk hint, corrupt repair, and stopped-only toggle API', () => {
  assert.match(APP_JS, /async function toggleTartClipboard\(id, enabled\)/);
  assert.match(APP_JS, /\/api\/vms\/\$\{encodeURIComponent\(id\)\}\/clipboard/);
  assert.match(APP_JS, /剪贴板已开启（客机可读写宿主机剪贴板）/);
  assert.match(APP_JS, /剪贴板记录异常 · 已按关闭处理/);
  assert.match(APP_JS, /隔离剪贴板配置冲突/);
  assert.match(APP_JS, /修复剪贴板记录/);
  assert.match(APP_JS, /修复：关闭剪贴板/);
  assert.doesNotMatch(APP_JS, /toggleTartClipboard[\s\S]{0,400}innerHTML/);
});
