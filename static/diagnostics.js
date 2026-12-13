(() => {
  'use strict';

  const TOKEN_KEY = 'gold-vm-manager-token';
  let token = '';
  let exporting = false;
  let lastExport = null;
  let hostPlatform = '';
  let lastSummaryText = '';

  function readStoredToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY) || '';
    } catch {
      return '';
    }
  }

  function currentToken() {
    const stored = readStoredToken();
    if (stored) token = stored;
    return token;
  }

  window.addEventListener('gold-token-updated', (ev) => {
    const next = ev?.detail?.token;
    if (typeof next === 'string') token = next;
    else token = readStoredToken();
  });

  function $(id) {
    return document.getElementById(id);
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function isWindowsPlatform(plat) {
    return (plat || hostPlatform || '').toLowerCase() === 'windows';
  }

  function revealLabel(plat) {
    return isWindowsPlatform(plat) ? '在资源管理器中显示' : '在访达中显示';
  }

  async function apiGet(path) {
    const t = currentToken();
    if (!t) {
      const err = new Error('尚未连接到本机服务，请先完成连接。');
      err.code = 'unauthorized';
      throw err;
    }
    const resp = await window.fetch(path, {
      method: 'GET',
      headers: { Authorization: `Bearer ${t}` },
    });
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
    if (!resp.ok || !data || data.ok === false) {
      const err = new Error((data && typeof data.error === 'string' && data.error) || `请求失败（HTTP ${resp.status}）`);
      err.status = resp.status;
      err.code = (data && data.code) || 'request_failed';
      throw err;
    }
    return data;
  }

  async function refreshSummary() {
    const textEl = $('diagnostics-summary-text');
    const noteEl = $('diagnostics-summary-note');
    if (!textEl) return null;
    if (noteEl) { noteEl.textContent = ''; noteEl.hidden = true; }
    textEl.textContent = '正在生成脱敏摘要…';
    try {
      const data = await apiGet('/api/diagnostics/summary');
      lastSummaryText = typeof data.copy_text === 'string' ? data.copy_text : '';
      textEl.textContent = lastSummaryText || '暂无可展示摘要';
      return data;
    } catch (err) {
      lastSummaryText = '';
      textEl.textContent = err?.message || '摘要读取失败';
      return null;
    }
  }

  async function copySummary() {
    const noteEl = $('diagnostics-summary-note');
    const text = typeof lastSummaryText === 'string' ? lastSummaryText : '';
    if (!text) {
      if (noteEl) {
        noteEl.textContent = '尚无有效脱敏摘要，请先点击「刷新摘要」';
        noteEl.hidden = false;
      }
      return false;
    }
    try {
      if (navigator?.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        if (noteEl) {
          noteEl.textContent = '已复制脱敏故障摘要到剪贴板';
          noteEl.hidden = false;
        }
        return true;
      }
    } catch {
      // Fallback note below when clipboard permission is unavailable.
    }
    if (noteEl) {
      noteEl.textContent = '浏览器禁止直接写入剪贴板，请手动选中上方摘要文本复制。';
      noteEl.hidden = false;
    }
    return false;
  }

  async function apiPost(path, body) {
    const t = currentToken();
    if (!t) {
      const err = new Error('尚未连接到本机服务，请先完成连接后再导出诊断日志。');
      err.code = 'unauthorized';
      throw err;
    }
    const resp = await window.fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${t}`,
      },
      body: JSON.stringify(body || {}),
    });
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
    if (!resp.ok || !data || data.ok === false) {
      const msg = (data && typeof data.error === 'string' && data.error)
        ? data.error
        : (resp.status === 401 ? '访问令牌已失效，请重新连接本机服务。' : `请求失败（HTTP ${resp.status}）`);
      const err = new Error(msg);
      err.status = resp.status;
      err.code = (data && data.code) || 'request_failed';
      throw err;
    }
    return data;
  }

  function setBusyUI(busy) {
    exporting = busy;
    const sidebarBtn = $('export-diagnostics-btn');
    if (sidebarBtn) {
      sidebarBtn.disabled = busy;
      sidebarBtn.textContent = busy ? '正在导出诊断日志…' : '导出诊断日志';
    }
    for (const id of ['diagnostics-export-desktop-btn', 'diagnostics-private-btn', 'diagnostics-reveal-btn']) {
      const el = $(id);
      if (el) el.disabled = busy;
    }
  }

  function renderDialogState(info, errMessage) {
    const statusEl = $('diagnostics-status');
    const resultEl = $('diagnostics-result');
    const errorEl = $('diagnostics-error');
    const revealBtn = $('diagnostics-reveal-btn');
    const pathEl = $('diagnostics-path');
    const metaEl = $('diagnostics-meta');
    const noteEl = $('diagnostics-fallback-note');

    if (errorEl) {
      if (errMessage) {
        errorEl.textContent = errMessage;
        errorEl.hidden = false;
      } else {
        errorEl.textContent = '';
        errorEl.hidden = true;
      }
    }

    if (info) {
      if (info.platform) hostPlatform = info.platform;
      if (statusEl) {
        statusEl.textContent = '已生成脱敏诊断压缩包，请只发送这一个 ZIP 文件，不要发送整个文件夹。';
      }
      if (pathEl) pathEl.textContent = info.display_path || info.filename || '';
      if (metaEl) {
        const parts = [
          `大小：${formatBytes(info.size_bytes)}`,
          `包含 ${info.entry_count ?? '—'} 个脱敏文件`,
        ];
        if (typeof info.recent_error_count === 'number' && info.recent_error_count > 0) {
          parts.push(`最近下载/预检异常 ${info.recent_error_count} 条`);
        }
        if (info.truncated) parts.push('部分大日志已自动截断');
        metaEl.textContent = parts.join(' · ');
      }
      if (noteEl) {
        if (info.saved_location === 'private' && info.fallback_reason) {
          noteEl.textContent = '桌面不可写或未授权，已自动保存到独立私有诊断目录（与访问令牌、代理配置完全隔离）。';
          noteEl.hidden = false;
        } else if (info.saved_location === 'desktop') {
          noteEl.textContent = '提示：若您的桌面开启了 iCloud / OneDrive 同步，该 ZIP 会随桌面同步，发送后可直接删除；也可点下方按钮改存私有目录。';
          noteEl.hidden = false;
        } else {
          noteEl.textContent = '已保存到独立私有诊断目录（不会同步到桌面云盘）。';
          noteEl.hidden = false;
        }
      }
      if (resultEl) resultEl.hidden = false;
      if (revealBtn) {
        revealBtn.textContent = revealLabel(info.platform);
        revealBtn.hidden = false;
        revealBtn.disabled = exporting;
      }
    } else if (resultEl) {
      resultEl.hidden = true;
      if (revealBtn) revealBtn.hidden = true;
      if (statusEl && !errMessage) {
        statusEl.textContent = '点击下方按钮生成脱敏诊断 ZIP（如首次保存到桌面弹出系统权限提示，请点允许；也可直接保存到私有目录）。';
      }
    }
  }

  function openDialog(options = {}) {
    const dlg = $('diagnostics-dialog');
    if (!dlg) return;
    if (options.resetCheckbox !== false) {
      const cb = $('diag-include-runtime-logs');
      if (cb) cb.checked = false;
    }
    if (!dlg.open) {
      if (typeof dlg.showModal === 'function') dlg.showModal();
      else dlg.setAttribute('open', '');
    }
    if ($('diagnostics-summary-text') && currentToken()) {
      refreshSummary();
    }
  }

  function closeDialog() {
    const dlg = $('diagnostics-dialog');
    if (!dlg) return;
    if (typeof dlg.close === 'function') dlg.close();
    else dlg.removeAttribute('open');
  }

  async function exportNow(options = {}) {
    if (exporting) return lastExport;
    const destination = options.destination === 'private' ? 'private' : 'desktop';
    const reveal = options.reveal !== false;
    const cb = $('diag-include-runtime-logs');
    const includeRuntimeLogs = typeof options.includeRuntimeLogs === 'boolean'
      ? options.includeRuntimeLogs
      : Boolean(cb?.checked === true);

    openDialog({ resetCheckbox: false });
    setBusyUI(true);
    const statusEl = $('diagnostics-status');
    if (statusEl) {
      statusEl.textContent = destination === 'desktop'
        ? '正在收集并脱敏诊断日志（若弹出桌面访问权限提示，请点「允许」）…'
        : '正在收集并脱敏诊断日志到私有目录…';
    }
    const errEl = $('diagnostics-error');
    if (errEl) { errEl.textContent = ''; errEl.hidden = true; }

    try {
      const info = await apiPost('/api/diagnostics/export', {
        destination,
        reveal,
        include_runtime_logs: includeRuntimeLogs,
      });
      lastExport = info;
      renderDialogState(info, '');
      return info;
    } catch (err) {
      renderDialogState(lastExport, err?.message || '导出诊断日志失败，请稍后重试。');
      return null;
    } finally {
      setBusyUI(false);
    }
  }

  async function revealLastExport() {
    if (exporting || !lastExport || !lastExport.export_id) return;
    setBusyUI(true);
    const errEl = $('diagnostics-error');
    if (errEl) { errEl.textContent = ''; errEl.hidden = true; }
    try {
      await apiPost('/api/diagnostics/reveal', { export_id: lastExport.export_id });
    } catch (err) {
      const msg = err?.status === 404
        ? '该诊断包记录已过期或文件已移动（例如服务重启后），请点击下方按钮重新导出。'
        : (err?.message || '无法在文件管理器中显示，请重新导出。');
      renderDialogState(lastExport, msg);
    } finally {
      setBusyUI(false);
    }
  }

  function bindUI() {
    const sidebarBtn = $('export-diagnostics-btn');
    if (sidebarBtn) {
      sidebarBtn.addEventListener('click', () => { openDialog({ resetCheckbox: true }); });
    }
    const desktopBtn = $('diagnostics-export-desktop-btn');
    if (desktopBtn) {
      desktopBtn.addEventListener('click', () => exportNow({
        destination: 'desktop',
        reveal: true,
        includeRuntimeLogs: $('diag-include-runtime-logs')?.checked === true,
      }));
    }
    const privateBtn = $('diagnostics-private-btn');
    if (privateBtn) {
      privateBtn.addEventListener('click', () => exportNow({
        destination: 'private',
        reveal: true,
        includeRuntimeLogs: $('diag-include-runtime-logs')?.checked === true,
      }));
    }
    const revealBtn = $('diagnostics-reveal-btn');
    if (revealBtn) {
      revealBtn.addEventListener('click', () => { revealLastExport(); });
    }
    const closeBtn = $('diagnostics-close-btn');
    if (closeBtn) {
      closeBtn.addEventListener('click', closeDialog);
    }
    const sumRefreshBtn = $('diagnostics-summary-refresh-btn');
    if (sumRefreshBtn) {
      sumRefreshBtn.addEventListener('click', () => refreshSummary());
    }
    const copySumBtn = $('diagnostics-copy-summary-btn');
    if (copySumBtn) {
      copySumBtn.addEventListener('click', () => copySummary());
    }
    const closeIcon = $('diagnostics-close-icon');
    if (closeIcon) {
      closeIcon.addEventListener('click', closeDialog);
    }
    const addonErrBtn = $('addon-export-diag-btn');
    if (addonErrBtn) {
      addonErrBtn.addEventListener('click', () => { openDialog({ resetCheckbox: true }); });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindUI);
  } else {
    bindUI();
  }

  window.GoldDiagnostics = Object.freeze({
    exportNow,
    revealLastExport,
    openDialog,
    isExporting: () => exporting,
  });
})();
