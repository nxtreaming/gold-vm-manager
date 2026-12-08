/* Optional Mailbox Add-on Upgrade & VM Binding Controller.
 * Talks ONLY to authenticated local /api/addon/* routes and native bridge
 * openExternalCheckout({ flow_id }) / pickLicenseFile({}).
 */
(function (root, factory) {
  const feature = factory();
  if (typeof module === 'object' && module.exports) module.exports = feature;
  else root.GoldAddonBridge = feature;
})(typeof window === 'undefined' ? globalThis : window, function () {
  'use strict';

  function mount({ document, api, toast, browser = window, timers = window, onBound = null }) {
    const $ = (name) => document.getElementById('addon-' + name);
    const wrap = $('sidebar-wrap');
    const triggerBtn = $('upgrade-btn');
    const hideBtn = $('hide-btn');
    const restoreBtn = $('restore-btn');
    const dialog = $('upgrade-dialog');
    if (!triggerBtn || !dialog) return { refresh() {} };

    let lastStatus = null;
    let pollTimer = null;
    let activeTab = 'online';
    let lastConflict = null;
    let vmChoices = [];

    const flowMessages = {
      waiting_payment: '正在等待支付确认（每 3 秒自动检测；付款完成后将自动验签升级）…',
      downloading: '已检测到付款完成！正在下载官方签名安装包…',
      verifying: '正在校验双公钥 Ed25519 签名与抗回滚检查…',
      installing: '正在落盘并原子切换扩展版本…',
    };

    const errorMessages = {
      paid_missing_license: '订单已付款但暂未收到许可证，请稍候点「凭订单号找回」。',
      license_revoked: '该许可证已被退款作废，无法安装。',
      license_test_edition: '测试版许可证不可用于正式安装。',
      order_refunded: '该订单已退款。',
      poll_timeout: '等待支付已超时。如已完成付款，请点下方「我已付款，立即找回」。',
      signature_verify_failed: 'Ed25519 发布包签名校验失败，已拒绝安装。',
      rollback_rejected: '检测到历史降级版本，已按抗回滚策略拒绝安装。',
      install_in_progress: '另一个安装进程正在运行，请稍后重试。',
      checkout_unavailable: '暂时无法连接收银台，请稍后重试或直接前往 goldvmmanager.com 购买。',
    };

    function stopPoll() {
      if (pollTimer !== null) {
        timers.clearTimeout(pollTimer);
        pollTimer = null;
      }
    }

    function schedulePoll(ms = 2500) {
      stopPoll();
      pollTimer = timers.setTimeout(() => refreshStatus(true), ms);
    }

    function selectTab(tab) {
      activeTab = tab;
      $('tab-online').setAttribute('aria-selected', String(tab === 'online'));
      $('tab-local').setAttribute('aria-selected', String(tab === 'local'));
      $('panel-online').hidden = tab !== 'online';
      $('panel-local').hidden = tab !== 'local';
    }

    function renderSidebar(st) {
      const hidden = Boolean(st.hidden);
      if (wrap) wrap.hidden = hidden;
      if (restoreBtn) restoreBtn.hidden = !hidden;
      triggerBtn.dataset.installed = String(Boolean(st.installed));
      if (st.flow && st.flow.status === 'awaiting_payment') {
        triggerBtn.textContent = '◷ 等待支付升级…';
      } else if (st.flow && st.flow.status === 'installing') {
        triggerBtn.textContent = '⟳ 正在验签升级…';
      } else if (st.installed) {
        triggerBtn.textContent = `✓ 信箱版 v${st.version || '1.0'}`;
      } else {
        triggerBtn.textContent = '✨ 升级信箱版';
      }
    }

    function renderStatus(st) {
      lastStatus = st;
      renderSidebar(st);

      // Pending order recovery banner (survives modal close / app restart)
      const pendingBox = $('pending-banner');
      if (st.pending_order && !st.installed && (!st.flow || !['awaiting_payment', 'installing'].includes(st.flow.status))) {
        pendingBox.hidden = false;
        $('pending-text').textContent = `检测到未完成升级订单 ${st.pending_order.order_id}（${st.pending_order.email}），如已完成付款可一键找回并安装。`;
      } else {
        pendingBox.hidden = true;
      }

      // Live flow progress banner
      const flowBox = $('flow-box');
      const flow = st.flow;
      if (flow && flow.status !== 'cancelled') {
        flowBox.hidden = false;
        if (flow.status === 'awaiting_payment') {
          $('flow-text').textContent = `订单号：${flow.order_id} · ${flowMessages.waiting_payment}`;
          $('flow-cancel-btn').hidden = false;
          $('flow-reopen-btn').hidden = false;
          $('flow-recover-btn').hidden = true;
          schedulePoll(2500);
        } else if (flow.status === 'installing') {
          $('flow-text').textContent = flowMessages[flow.step] || '正在安全安装中…';
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = true;
          schedulePoll(1200);
        } else if (flow.status === 'installed' || flow.status === 'installed_with_warnings') {
          $('flow-text').textContent = `✓ 已成功安装信箱版 v${flow.version || st.version}！请在下方勾选要接入的 AI 总控 Skill，并为虚拟机绑定信箱目录。`;
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = true;
          stopPoll();
        } else if (flow.status === 'expired_recoverable') {
          $('flow-text').textContent = errorMessages[flow.error_code] || '等待支付超时；如已完成付款请点下方找回。';
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = false;
          stopPoll();
        } else {
          $('flow-text').textContent = errorMessages[flow.error_code] || `操作未完成（${flow.error_code || flow.status}）`;
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = Boolean(!st.pending_order);
          stopPoll();
        }
      } else {
        flowBox.hidden = true;
        stopPoll();
      }

      // Installed vs Not-Installed sections
      const installedSec = $('installed-section');
      const upgradeSec = $('upgrade-section');
      installedSec.hidden = !st.installed;
      upgradeSec.hidden = Boolean(st.installed);

      if (st.installed) {
        const lic = st.license || {};
        $('installed-meta').textContent =
          `当前版本 v${st.version} · 许可证 ${lic.license_id || '—'} · 12 个月更新权至 ${lic.updates_until || '—'}（到期后永久离线可用）`;

        // Render Skills checklist with explicit user confirmation checkboxes (C6-5)
        const skBox = $('skill-list');
        skBox.textContent = '';
        (st.skills || []).forEach((s) => {
          const lbl = document.createElement('label');
          lbl.className = 'checkbox-label';
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.value = s.host;
          cb.checked = Boolean(s.installed || s.detected);
          const sp = document.createElement('span');
          sp.textContent = `${s.label}${s.installed ? '（已接入）' : s.detected ? '（已检测到目录）' : '（未检测到目录）'}`;
          lbl.appendChild(cb);
          lbl.appendChild(sp);
          skBox.appendChild(lbl);
        });

        // Render doctor-driven readiness checklist
        const cl = $('checklist');
        cl.textContent = '';
        (st.checklist || []).forEach((item) => {
          const li = document.createElement('li');
          li.textContent = `${item.done ? '✓' : '○'} ${item.label}`;
          cl.appendChild(li);
        });
      }
    }

    async function refreshStatus(fromPoll = false) {
      try {
        const st = await api('/api/addon/status');
        renderStatus(st);
        if (!fromPoll && dialog.open && st.installed) {
          await refreshVmDropdown();
        }
      } catch (_) {
        if (fromPoll) schedulePoll(5000);
      }
    }

    async function refreshVmDropdown() {
      const sel = $('vm-select');
      if (!sel) return;
      vmChoices = [];
      try {
        const deb = await api('/api/debian/state');
        (deb.vms || []).forEach((v) => vmChoices.push({ type: 'debian', name: v.name, state: v.state }));
      } catch (_) {}
      try {
        const tart = await api('/api/state');
        (tart.vms || []).forEach((v) => {
          if (v.name) vmChoices.push({ type: 'macos', name: v.name, state: v.state });
        });
      } catch (_) {}

      sel.textContent = '';
      if (!vmChoices.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = '暂无虚拟机（请先新建一台 Debian 或 macOS 虚拟机）';
        sel.appendChild(opt);
        $('bind-btn').disabled = true;
      } else {
        vmChoices.forEach((v, idx) => {
          const opt = document.createElement('option');
          opt.value = String(idx);
          opt.textContent = `${v.name}（${v.type === 'debian' ? 'Debian 轻量电脑' : 'macOS 虚拟机'} · ${v.state || 'stopped'}）`;
          sel.appendChild(opt);
        });
        updateBindConsentState();
      }
    }

    function updateBindConsentState() {
      const hasVm = vmChoices.length > 0 && $('vm-select').value !== '';
      $('bind-btn').disabled = !(hasVm && $('bind-ack').checked);
    }

    async function openNativeCheckout(flowId) {
      const handler = browser.webkit?.messageHandlers?.openExternalCheckout;
      if (handler && typeof handler.postMessage === 'function') {
        try {
          await handler.postMessage({ flow_id: flowId });
          return true;
        } catch (err) {
          toast('无法打开收银台：' + String(err || '白名单校验未通过'));
          return false;
        }
      }
      toast('请在 Gold VM 管理器原生窗口内发起支付，或前往 goldvmmanager.com 购买。');
      return false;
    }

    async function startCheckout() {
      const email = ($('email-input').value || '').trim();
      const errEl = $('error-box');
      errEl.hidden = true;
      if (!email || !email.includes('@')) {
        errEl.textContent = '请输入有效的电子邮箱（用于订单确认与许可证找回）。';
        errEl.hidden = false;
        return;
      }
      $('checkout-btn').disabled = true;
      try {
        const res = await api('/api/addon/checkout', { method: 'POST', body: { email } });
        await refreshStatus(false);
        if (res.flow && res.flow.flow_id) {
          await openNativeCheckout(res.flow.flow_id);
        }
      } catch (err) {
        errEl.textContent = err.message || '下单失败，请稍后重试或前往 goldvmmanager.com 购买。';
        errEl.hidden = false;
      } finally {
        $('checkout-btn').disabled = false;
      }
    }

    async function pickLocalLicense() {
      const errEl = $('error-box');
      errEl.hidden = true;
      const handler = browser.webkit?.messageHandlers?.pickLicenseFile;
      if (!handler || typeof handler.postMessage !== 'function') {
        errEl.textContent = '请在 Gold VM 管理器原生窗口内选择本地 .gvmlic 文件，或使用下方「订单号 + 邮箱找回」。';
        errEl.hidden = false;
        return;
      }
      try {
        const chosenPath = await handler.postMessage({});
        if (!chosenPath) return;
        await api('/api/addon/install-local', { method: 'POST', body: { license_path: chosenPath } });
        toast('已开始验签安装本地许可证…');
        await refreshStatus(false);
      } catch (err) {
        errEl.textContent = err.message || '导入许可证失败';
        errEl.hidden = false;
      }
    }

    async function recoverAndInstall(orderId, email) {
      const errEl = $('error-box');
      errEl.hidden = true;
      try {
        await api('/api/addon/install-local', { method: 'POST', body: { order_id: orderId, email } });
        toast('已找回许可证，正在自动验签安装…');
        await refreshStatus(false);
      } catch (err) {
        errEl.textContent = err.message || '找回许可证失败，请核对订单号与邮箱';
        errEl.hidden = false;
      }
    }

    async function doBindVm(resolution = null, existingAlias = null) {
      const errEl = $('error-box');
      errEl.hidden = true;
      const idx = Number($('vm-select').value);
      const vm = vmChoices[idx];
      if (!vm) return;

      const body = {
        vm_type: vm.type,
        vm_name: vm.name,
        acknowledge_write: $('bind-ack').checked,
      };
      if (resolution) body.resolution = resolution;
      if (existingAlias) body.existing_alias = existingAlias;

      $('bind-btn').disabled = true;
      $('conflict-box').hidden = true;
      $('bind-result').hidden = true;
      try {
        const res = await api('/api/addon/bind-vm', { method: 'POST', body });
        lastConflict = null;
        $('bind-result').hidden = false;
        $('bind-result-msg').textContent = res.restart_required
          ? `✓ 已为「${vm.name}」（别名 ${res.alias}）保存共享目录，请先重启该虚拟机使其生效，然后在客机终端执行下方命令：`
          : `✓ 已为「${vm.name}」（别名 ${res.alias}）绑定 agent-in（只读）与 agent-out（读写）。启动虚拟机后在客机终端执行下方命令：`;
        $('bind-cmd').textContent = res.guest_install_command || '';
        await refreshStatus(false);
        if (typeof onBound === 'function') onBound();
      } catch (err) {
        if (err.code === 'share_conflict' && err.details) {
          lastConflict = err.details;
          $('conflict-box').hidden = false;
          const d = err.details;
          $('conflict-text').textContent =
            d.reason === 'different_mailbox_path'
              ? `检测到该虚拟机已挂载不同路径的信箱目录（现有：${d.existing_in_path}，目标：${d.target_in_path}）。不会自动覆盖，请选择：`
              : d.reason === 'agent_in_not_read_only'
                ? `检测到现有 agent-in 不是只读目录（${d.existing_in_path}），存在安全风险。请确认改为只读：`
                : `检测到共享目录冲突（${d.reason || 'conflict'}）：${d.path || d.existing_in_path || ''}`;
          $('conflict-reuse-btn').hidden = !d.existing_alias;
          $('conflict-replace-btn').hidden = d.reason === 'path_used_by_other_share' || d.reason === 'existing_shares_invalid';
          $('conflict-replace-btn').textContent = d.reason === 'agent_in_not_read_only' ? '确认改为只读并绑定' : '替换为新信箱目录';
        } else {
          errEl.textContent = err.message || '绑定虚拟机失败';
          errEl.hidden = false;
        }
      } finally {
        updateBindConsentState();
      }
    }

    // Event wiring
    triggerBtn.addEventListener('click', async () => {
      $('error-box').hidden = true;
      dialog.showModal();
      await refreshStatus(false);
    });

    if (hideBtn) {
      hideBtn.addEventListener('click', async () => {
        try {
          await api('/api/addon/visibility', { method: 'POST', body: { hidden: true } });
          await refreshStatus(false);
        } catch (_) {}
      });
    }
    if (restoreBtn) {
      restoreBtn.addEventListener('click', async () => {
        try {
          await api('/api/addon/visibility', { method: 'POST', body: { hidden: false } });
          await refreshStatus(false);
        } catch (_) {}
      });
    }

    $('close-btn').addEventListener('click', () => dialog.close());
    $('tab-online').addEventListener('click', () => selectTab('online'));
    $('tab-local').addEventListener('click', () => selectTab('local'));
    $('checkout-btn').addEventListener('click', startCheckout);
    $('pick-lic-btn').addEventListener('click', pickLocalLicense);

    $('recover-submit-btn').addEventListener('click', () => {
      recoverAndInstall(($('rec-order').value || '').trim(), ($('rec-email').value || '').trim());
    });
    $('pending-recover-btn').addEventListener('click', () => {
      if (lastStatus && lastStatus.pending_order) {
        recoverAndInstall(lastStatus.pending_order.order_id, lastStatus.pending_order.email);
      }
    });
    $('pending-dismiss-btn').addEventListener('click', async () => {
      await api('/api/addon/dismiss-pending', { method: 'POST', body: {} });
      await refreshStatus(false);
    });
    $('flow-reopen-btn').addEventListener('click', () => {
      if (lastStatus && lastStatus.flow && lastStatus.flow.flow_id) {
        openNativeCheckout(lastStatus.flow.flow_id);
      }
    });
    $('flow-cancel-btn').addEventListener('click', async () => {
      if (lastStatus && lastStatus.flow && lastStatus.flow.flow_id) {
        await api('/api/addon/cancel', { method: 'POST', body: { flow_id: lastStatus.flow.flow_id } });
        await refreshStatus(false);
      }
    });
    $('flow-recover-btn').addEventListener('click', () => {
      if (lastStatus && lastStatus.pending_order) {
        recoverAndInstall(lastStatus.pending_order.order_id, lastStatus.pending_order.email);
      } else {
        selectTab('local');
      }
    });

    $('apply-skills-btn').addEventListener('click', async () => {
      const hosts = Array.from($('skill-list').querySelectorAll('input[type="checkbox"]:checked')).map((el) => el.value);
      if (!hosts.length) {
        toast('请至少勾选一个 AI 总控');
        return;
      }
      try {
        await api('/api/addon/integrate', { method: 'POST', body: { hosts } });
        toast('已将标准 Skill（含 CLI 绝对路径）写入所选总控！');
        await refreshStatus(false);
      } catch (err) {
        toast(err.message || 'Skill 写入失败');
      }
    });

    $('check-update-btn').addEventListener('click', async () => {
      try {
        const res = await api('/api/addon/check-update', { method: 'POST', body: {} });
        if (res.update_available && res.within_update_window) {
          toast(`发现新版本 v${res.latest_version}，正在验签升级…`);
          await api('/api/addon/apply-update', { method: 'POST', body: {} });
          await refreshStatus(false);
        } else if (res.update_available) {
          toast(`发现新版本 v${res.latest_version}（当前许可证更新权至 ${res.updates_until}，当前版本仍永久离线可用）`);
        } else {
          toast(`当前 v${res.installed_version} 已是最新版本。`);
        }
      } catch (err) {
        toast(err.message || '检查更新失败');
      }
    });

    $('vm-select').addEventListener('change', updateBindConsentState);
    $('bind-ack').addEventListener('change', updateBindConsentState);
    $('bind-btn').addEventListener('click', () => doBindVm(null, null));
    $('conflict-reuse-btn').addEventListener('click', () => {
      if (lastConflict && lastConflict.existing_alias) {
        doBindVm('reuse', lastConflict.existing_alias);
      }
    });
    $('conflict-replace-btn').addEventListener('click', () => {
      if (!lastConflict) return;
      const mode = lastConflict.reason === 'agent_in_not_read_only' ? 'fix_ro' : 'replace';
      doBindVm(mode, null);
    });
    $('copy-bind-cmd').addEventListener('click', () => {
      const txt = ($('bind-cmd').textContent || '').trim();
      if (txt && browser.navigator?.clipboard) {
        browser.navigator.clipboard.writeText(txt).then(() => toast('已复制客机单行接入命令')).catch(() => {});
      }
    });

    refreshStatus(false);
    return { refresh: () => refreshStatus(false) };
  }

  return { mount };
});
