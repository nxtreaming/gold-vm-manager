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
    let wasInstalled = false;
    let pollTimer = null;
    let statusReqSeq = 0;
    let activeTab = 'online';
    let lastConflict = null;
    let pendingForceOp = null;
    let pendingUpdateVersion = null;
    let vmChoices = [];

    const flowMessages = {
      waiting_payment: '正在等待支付确认（每 3 秒自动检测；付款完成后将自动验签升级）…',
      downloading: '已检测到付款完成！正在下载官方签名安装包…',
      verifying: '正在校验双公钥 Ed25519 签名与抗回滚检查…',
      installing: '正在落盘并原子切换扩展版本…',
    };

    const errorMessages = {
      paid_missing_license: '订单已付款但暂未收到许可证，请稍候点「我已付款，立即找回」。',
      license_revoked: '该许可证已被退款作废，无法安装。',
      order_refunded: '该订单已退款。',
      order_closed: '该支付订单已关闭，如未付款请重新发起升级。',
      order_not_found: '未找到该订单记录，请确认订单号或重新发起升级。',
      order_auth_rejected: '本次支付会话凭证已失效，如已完成付款请点下方找回。',
      poll_timeout: '等待支付已超时。如已完成付款，请点下方「我已付款，立即找回」。',
      poll_internal_error: '检测支付状态时出现异常；如已完成付款，请点下方「我已付款，立即找回」。',
      network_error: '暂时无法连接官方服务，请检查网络后重试。',
      download_failed: '下载安装包失败或网络中断，请稍后重试。',
      download_timeout: '下载安装包超时，请检查网络后重试。',
      signature_verify_failed: 'Ed25519 发布包签名校验失败，已拒绝安装。',
      rollback_rejected: '检测到历史降级版本，已按抗回滚策略拒绝安装。',
      installed_version_unknown: '检测到已有信箱扩展但状态探针不可用，已按抗回滚策略中止；请重启应用后重试，或参考排错文档移除损坏的旧扩展目录后再重新安装。',
      hwm_corrupted: '本地扩展版本高水位状态文件异常，请检查状态目录权限或参考排错文档清理异常状态文件后重试。',
      update_version_mismatch: '下载到的扩展版本与本次确认的目标版本不一致（服务端可能已发布更新版本），请重新点击「检查更新」后再升级。',
      update_confirmation_required: '更新检查结果已过期或未确认，请先点击「检查更新」后再执行升级。',
      unsafe_archive: '发布包未通过安全解压检查，已拒绝安装。',
      invalid_archive: '发布包损坏或格式异常，请稍后重试。',
      unsupported_archive: '发布包缺少兼容安装入口，请升级底座后重试。',
      archive_too_large: '发布包大小超出安全上限，已拒绝下载。',
      invalid_download_url: '服务端返回的下载地址未通过安全校验。',
      invalid_license_file: '许可证文件格式或签名无效，请检查后重试。',
      entry_install_failed: '执行本地安装切换失败，请查看状态后重试。',
      internal_install_error: '本地安装过程发生异常，请重试或使用命令行安装。',
      install_in_progress: '另一个安装进程正在运行，请稍候重试。',
    };

    function formatFlowError(code, fallback) {
      if (!code) return fallback;
      if (errorMessages[code]) return errorMessages[code];
      if (String(code).startsWith('download_auth_failed_')) {
        return '许可证在线校验未通过（可能已退款或格式异常），无法下载安装包。';
      }
      return fallback;
    }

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

    function clearBindTransientUI() {
      lastConflict = null;
      pendingForceOp = null;
      const cbox = $('conflict-box');
      if (cbox) cbox.hidden = true;
      const fbox = $('unbind-force-box');
      if (fbox) fbox.hidden = true;
      const obox = $('orphan-box');
      if (obox) obox.hidden = true;
      const rbox = $('bind-result');
      if (rbox) rbox.hidden = true;
    }

    function selectTab(tab) {
      activeTab = tab;
      $('tab-online').setAttribute('aria-selected', String(tab === 'online'));
      $('tab-local').setAttribute('aria-selected', String(tab === 'local'));
      $('panel-online').hidden = tab !== 'online';
      $('panel-local').hidden = tab !== 'local';
    }

    function renderSidebar(st) {
      if (st.supported === false) {
        if (wrap) wrap.hidden = true;
        if (restoreBtn) restoreBtn.hidden = true;
        return;
      }
      const hidden = Boolean(st.hidden);
      if (wrap) wrap.hidden = hidden;
      if (restoreBtn) restoreBtn.hidden = !hidden;
      triggerBtn.dataset.installed = String(Boolean(st.installed));
      if (st.flow && st.flow.status === 'awaiting_payment') {
        triggerBtn.textContent = '◷ 等待支付升级…';
      } else if (st.flow && st.flow.status === 'installing') {
        triggerBtn.textContent = '⟳ 正在验签升级…';
      } else if (st.installed) {
        triggerBtn.textContent = st.version ? `✓ 信箱版 v${st.version}` : '✓ 信箱版已安装';
      } else {
        triggerBtn.textContent = '✨ 升级信箱版';
      }
    }

    function renderStatus(st) {
      const prevInstalled = wasInstalled;
      wasInstalled = Boolean(st.installed);
      lastStatus = st;
      renderSidebar(st);

      const pendingBox = $('pending-banner');
      if (st.pending_order && !st.installed && (!st.flow || !['awaiting_payment', 'installing'].includes(st.flow.status))) {
        pendingBox.hidden = false;
        $('pending-text').textContent = `检测到未完成升级订单 ${st.pending_order.order_id}（${st.pending_order.email}），如已完成付款可一键找回并安装。`;
      } else {
        pendingBox.hidden = true;
      }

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
          $('flow-cancel-btn').hidden = !(flow.step === 'downloading' || flow.step === 'verifying');
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = true;
          schedulePoll(1200);
        } else if (flow.status === 'installed' || flow.status === 'installed_with_warnings') {
          const verStr = flow.version || st.version;
          $('flow-text').textContent = `✓ 已成功安装信箱版${verStr ? ' v' + verStr : ''}！请在下方勾选要接入的 AI 总控 Skill，并为虚拟机绑定信箱目录。`;
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = true;
          stopPoll();
        } else if (flow.status === 'expired_recoverable') {
          $('flow-text').textContent = formatFlowError(flow.error_code, '等待支付已结束；如已完成付款请点下方找回。');
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = flow.error_code === 'order_closed' || flow.error_code === 'order_not_found';
          stopPoll();
        } else {
          $('flow-text').textContent = formatFlowError(flow.error_code, '操作未完成，请稍后重试。');
          $('flow-cancel-btn').hidden = true;
          $('flow-reopen-btn').hidden = true;
          $('flow-recover-btn').hidden = Boolean(!st.pending_order);
          stopPoll();
        }
      } else if (!st.installed && st.error_code === 'windows_protocol_unsupported') {
        flowBox.hidden = false;
        $('flow-text').textContent = '检测到旧版扩展（不支持 Windows 协议），请使用新版许可证或在线重新安装以升级至支持 Windows 的版本。';
        $('flow-cancel-btn').hidden = true;
        $('flow-reopen-btn').hidden = true;
        $('flow-recover-btn').hidden = Boolean(!st.pending_order);
        stopPoll();
      } else {
        flowBox.hidden = true;
        stopPoll();
      }

      const installedSec = $('installed-section');
      const upgradeSec = $('upgrade-section');
      installedSec.hidden = !st.installed;
      upgradeSec.hidden = Boolean(st.installed);

      if (st.installed) {
        const lic = st.license || {};
        $('installed-meta').textContent =
          `当前版本${st.version ? ' v' + st.version : ''} · 许可证 ${lic.license_id || '—'} · 12 个月更新权至 ${lic.updates_until || '—'}（到期后永久离线可用）`;

        const skBox = $('skill-list');
        skBox.textContent = '';
        (Array.isArray(st.skills) ? st.skills : []).forEach((s) => {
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

        const cl = $('checklist');
        cl.textContent = '';
        (Array.isArray(st.checklist) ? st.checklist : []).forEach((item) => {
          const li = document.createElement('li');
          li.textContent = `${item.done ? '✓' : '○'} ${item.label}`;
          cl.appendChild(li);
        });
      }

      return !prevInstalled && Boolean(st.installed);
    }

    async function refreshStatus(fromPoll = false) {
      const seq = ++statusReqSeq;
      try {
        const st = await api('/api/addon/status');
        if (seq !== statusReqSeq) return;
        const justInstalled = renderStatus(st);
        if (st.installed && (justInstalled || (!fromPoll && dialog.open))) {
          await refreshVmDropdown();
        }
      } catch (_) {
        if (fromPoll && seq === statusReqSeq) schedulePoll(5000);
      }
    }

    function currentSelectedVmKey() {
      const sel = $('vm-select');
      if (!sel || sel.value === '') return '';
      const vm = vmChoices[Number(sel.value)];
      return vm ? `${vm.type}:${vm.name}` : '';
    }

    async function refreshVmDropdown() {
      const sel = $('vm-select');
      if (!sel) return;
      const prevKey = currentSelectedVmKey();
      vmChoices = [];
      try {
        const deb = await api('/api/debian/state');
        (deb.vms || []).forEach((v) => vmChoices.push({ type: 'debian', name: v.name, state: v.state }));
      } catch (_) {}
      if (!(lastStatus && lastStatus.platform === 'windows')) {
        try {
          const tart = await api('/api/state');
          (tart.vms || []).forEach((v) => {
            if (v.name) vmChoices.push({ type: 'macos', name: v.name, state: v.state });
          });
        } catch (_) {}
      }

      sel.textContent = '';
      if (!vmChoices.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = (lastStatus && lastStatus.platform === 'windows')
          ? '暂无虚拟机（请先新建一台 Debian 虚拟机）'
          : '暂无虚拟机（请先新建一台 Debian 或 macOS 虚拟机）';
        sel.appendChild(opt);
        $('bind-btn').disabled = true;
        if ($('unbind-btn')) $('unbind-btn').disabled = true;
      } else {
        let restoredIdx = 0;
        vmChoices.forEach((v, idx) => {
          const opt = document.createElement('option');
          opt.value = String(idx);
          opt.textContent = `${v.name}（${v.type === 'debian' ? 'Debian 轻量电脑' : 'macOS 虚拟机'} · ${v.state || 'stopped'}）`;
          sel.appendChild(opt);
          if (prevKey && `${v.type}:${v.name}` === prevKey) {
            restoredIdx = idx;
          }
        });
        sel.value = String(restoredIdx);
        if ($('unbind-btn')) $('unbind-btn').disabled = false;
        updateBindConsentState();
      }
    }

    function updateBindConsentState() {
      const hasVm = vmChoices.length > 0 && $('vm-select').value !== '';
      $('bind-btn').disabled = !(hasVm && $('bind-ack').checked);
      if ($('unbind-btn')) $('unbind-btn').disabled = !hasVm;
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
      const wv = browser.chrome?.webview;
      if (wv && typeof wv.postMessage === 'function') {
        try {
          wv.postMessage({ type: 'openExternalCheckout', flow_id: flowId });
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
      const diagWrap = $('error-diag-wrap');
      if (diagWrap) diagWrap.hidden = true;
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
        errEl.textContent = '请输入有效的电子邮箱（用于订单确认与许可证找回）。';
        errEl.hidden = false;
        return;
      }
      $('checkout-btn').disabled = true;
      try {
        const res = await api('/api/addon/checkout', { method: 'POST', body: { email } });
        await refreshStatus(false);
        if (res.reused && res.flow) {
          const origEm = res.flow.email ? `（原邮箱：${res.flow.email}）` : '';
          toast(`已复用进行中的订单 ${res.flow.order_id || ''}${origEm}`);
        }
        if (res.flow && res.flow.flow_id && res.flow.status === 'awaiting_payment') {
          await openNativeCheckout(res.flow.flow_id);
        }
      } catch (err) {
        errEl.textContent = err.message || '下单失败，请稍后重试或前往 goldvmmanager.com 购买。';
        errEl.hidden = false;
        if (diagWrap) diagWrap.hidden = false;
      } finally {
        $('checkout-btn').disabled = false;
      }
    }

    function requestWinWebViewLicensePick() {
      return new Promise((resolve, reject) => {
        const wv = browser.chrome?.webview;
        if (!wv || typeof wv.postMessage !== 'function' || typeof wv.addEventListener !== 'function') {
          reject(new Error('原生文件选择器不可用'));
          return;
        }
        const cbId = 'lic_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);
        let done = false;
        const cleanup = () => {
          done = true;
          clearTimeout(timer);
          try { wv.removeEventListener('message', onMsg); } catch (_) {}
        };
        const onMsg = (ev) => {
          const data = ev && ev.data;
          if (!data || data.type !== 'pickLicenseResult' || data.callback_id !== cbId) return;
          cleanup();
          if (data.cancelled) {
            resolve(null);
          } else if (data.error) {
            reject(new Error(String(data.error)));
          } else {
            resolve(data.pick_id || null);
          }
        };
        const timer = setTimeout(() => {
          if (!done) {
            cleanup();
            reject(new Error('选择许可证超时，请重试'));
          }
        }, 120000);
        wv.addEventListener('message', onMsg);
        wv.postMessage({ type: 'pickLicenseFile', callback_id: cbId });
      });
    }

    async function pickLocalLicense() {
      const errEl = $('error-box');
      errEl.hidden = true;
      const diagWrap = $('error-diag-wrap');
      if (diagWrap) diagWrap.hidden = true;
      const handler = browser.webkit?.messageHandlers?.pickLicenseFile;
      const hasWebView2 = Boolean(browser.chrome?.webview && typeof browser.chrome.webview.postMessage === 'function');
      if ((!handler || typeof handler.postMessage !== 'function') && !hasWebView2) {
        errEl.textContent = '请在 Gold VM 管理器原生窗口内选择本地 .gvmlic 文件，或使用下方「订单号 + 邮箱找回」。';
        errEl.hidden = false;
        return;
      }
      try {
        const pickId = (handler && typeof handler.postMessage === 'function')
          ? await handler.postMessage({})
          : await requestWinWebViewLicensePick();
        if (!pickId) return;
        await api('/api/addon/install-local', { method: 'POST', body: { pick_id: pickId } });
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
      const diagWrap = $('error-diag-wrap');
      if (diagWrap) diagWrap.hidden = true;
      try {
        await api('/api/addon/install-local', { method: 'POST', body: { order_id: orderId, email } });
        toast('已找回许可证，正在自动验签安装…');
        await refreshStatus(false);
      } catch (err) {
        errEl.textContent = err.message || '找回许可证失败，请核对订单号与邮箱';
        errEl.hidden = false;
      }
    }

    async function doBindVm(resolution = null, conflictToken = null) {
      const errEl = $('error-box');
      errEl.hidden = true;
      const diagWrap = $('error-diag-wrap');
      if (diagWrap) diagWrap.hidden = true;
      const idx = Number($('vm-select').value);
      const vm = vmChoices[idx];
      if (!vm) return;
      const vmKey = `${vm.type}:${vm.name}`;

      const body = {
        vm_type: vm.type,
        vm_name: vm.name,
        acknowledge_write: $('bind-ack').checked,
      };
      if (resolution) body.resolution = resolution;
      if (conflictToken) body.conflict_token = conflictToken;

      $('bind-btn').disabled = true;
      $('conflict-box').hidden = true;
      $('bind-result').hidden = true;
      try {
        const res = await api('/api/addon/bind-vm', { method: 'POST', body });
        clearBindTransientUI();
        $('bind-result').hidden = false;
        $('bind-result-msg').textContent = res.restart_required
          ? `✓ 已为「${vm.name}」（别名 ${res.alias}）保存共享目录，请先重启该虚拟机使其生效，然后在客机终端执行下方命令：`
          : `✓ 已为「${vm.name}」（别名 ${res.alias}）绑定 agent-in（只读）与 agent-out（读写）。启动虚拟机后在客机终端执行下方命令：`;
        $('bind-cmd').textContent = res.guest_install_command || '';
        await refreshStatus(false);
        if (typeof onBound === 'function') onBound();
      } catch (err) {
        if (err.code === 'share_conflict' && err.details) {
          const d = err.details;
          lastConflict = { vmKey, ...d };
          $('conflict-box').hidden = false;
          const unresolvable = d.reason === 'path_used_by_other_share'
            || d.reason === 'path_overlaps_agent_in'
            || d.reason === 'existing_shares_invalid';
          if (d.reason === 'different_mailbox_path') {
            $('conflict-text').textContent = `检测到该虚拟机已挂载不同路径的信箱目录（现有：${d.existing_in_path}，目标：${d.target_in_path}）。不会自动覆盖，如确认替换请点击下方按钮：`;
          } else if (d.reason === 'agent_in_not_read_only') {
            $('conflict-text').textContent = `检测到现有 agent-in 不是只读目录（${d.existing_in_path}），存在安全风险。请确认改为只读：`;
          } else if (d.reason === 'needs_reenable') {
            $('conflict-text').textContent = '检测到 agent-in 或 agent-out 已被停用或权限被修改，请确认重新启用并恢复标准权限：';
          } else if (d.reason === 'path_overlaps_agent_in') {
            $('conflict-text').textContent = `检测到可写共享「${d.share_name || ''}」（${d.path || ''}）与只读目录 agent-in 重叠，请先在主界面调整该共享后再绑定。`;
          } else if (d.reason === 'existing_shares_invalid') {
            $('conflict-text').textContent = '当前虚拟机已有失效的共享目录记录，请先在主界面「共享目录」中修复或清理后再绑定。';
          } else if (d.reason === 'path_used_by_other_share') {
            $('conflict-text').textContent = `目标目录已被其他共享「${d.share_name || ''}」（${d.path || ''}）占用，请先在主界面调整后再绑定。`;
          } else {
            $('conflict-text').textContent = `检测到不完整的信箱目录配置（${d.existing_in_path || d.existing_out_path || ''}），请确认是否替换为完整绑定：`;
          }
          const repBtn = $('conflict-replace-btn');
          repBtn.hidden = unresolvable;
          repBtn.textContent = d.reason === 'agent_in_not_read_only'
            ? '确认改为只读并绑定'
            : d.reason === 'needs_reenable'
              ? '确认重新启用并绑定'
              : '替换为新信箱目录';
        } else {
          errEl.textContent = err.message || '绑定虚拟机失败';
          errEl.hidden = false;
          if (err.code === 'guest_limit_exceeded' && Array.isArray(err.details?.orphaned_guests) && err.details.orphaned_guests.length) {
            renderOrphanGuests(err.details.orphaned_guests);
          }
        }
      } finally {
        updateBindConsentState();
      }
    }

    function showForceConfirm(op, message) {
      pendingForceOp = op;
      const fbox = $('unbind-force-box');
      const ftxt = $('unbind-force-text');
      if (ftxt) ftxt.textContent = message;
      if (fbox) fbox.hidden = false;
    }

    function renderOrphanGuests(aliases) {
      const obox = $('orphan-box');
      const otxt = $('orphan-text');
      const olist = $('orphan-list');
      if (!obox || !olist) return;
      if (otxt) {
        otxt.textContent = '检测到以下已解绑但仍占用槽位的客机，可先释放其占用后再绑定：';
      }
      olist.textContent = '';
      aliases.forEach((alias) => {
        const row = document.createElement('div');
        row.className = 'addon-orphan-row';
        row.dataset.alias = alias;
        const lbl = document.createElement('code');
        lbl.textContent = alias;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'button button-secondary';
        btn.textContent = '释放此占用';
        btn.addEventListener('click', () => releaseOrphan(alias, false));
        row.appendChild(lbl);
        row.appendChild(btn);
        olist.appendChild(row);
      });
      obox.hidden = false;
    }

    async function doUnbindVm(vmType, vmName, force = false) {
      const errEl = $('error-box');
      if (errEl) errEl.hidden = true;
      const fbox = $('unbind-force-box');
      if (fbox) fbox.hidden = true;
      pendingForceOp = null;
      const body = { vm_type: vmType, vm_name: vmName };
      if (force) body.force = true;
      try {
        const res = await api('/api/addon/unbind-alias', { method: 'POST', body });
        clearBindTransientUI();
        if (res.warning_code === 'slot_still_occupied' || res.still_occupies_slot === true) {
          toast(`已解除「${vmName}」的本机别名；当前仍有进行中任务，槽位将在任务完成后释放，或稍后通过孤立槽位列表强制停用。`);
        } else if (res.warning_code === 'legacy_extension_manual_slot_release') {
          toast(`已解除「${vmName}」的本机别名；当前扩展版本较旧，如需释放槽位请升级扩展或手动停用该客机。`);
        } else if (res.warning_code === 'addon_not_installed') {
          toast(`已解除「${vmName}」的本机别名（未检测到信箱扩展）`);
        } else if (res.unbound) {
          toast(`已解除「${vmName}」的本机别名并释放槽位（原共享目录未被删除）`);
        } else {
          toast(`「${vmName}」尚未登记本机别名`);
        }
        await refreshStatus(false);
      } catch (err) {
        if (!force && (err.code === 'guest_has_uncollected' || err.code === 'guest_has_inflight')) {
          showForceConfirm(
            { kind: 'unbind', vm_type: vmType, vm_name: vmName },
            `该客机${err.code === 'guest_has_inflight' ? '有正在执行的任务' : '有未收卷的任务结果'}。若继续强制操作：停用该客机以释放槽位；未收卷结果仍保留在宿主机，之后仍可收卷；绝不删除宿主目录或文件。是否确认强制停用？`,
          );
          return;
        }
        if (errEl) {
          errEl.textContent = err.message || '解除别名失败';
          errEl.hidden = false;
        }
        toast(err.message || '解除别名失败');
      }
    }

    async function releaseOrphan(alias, force = false) {
      const errEl = $('error-box');
      if (errEl) errEl.hidden = true;
      const fbox = $('unbind-force-box');
      if (fbox) fbox.hidden = true;
      pendingForceOp = null;
      const body = force ? { alias, force: true } : { alias };
      try {
        const res = await api('/api/addon/release-orphan', { method: 'POST', body });
        if (res.still_occupies_slot === true || res.warning_code === 'slot_still_occupied') {
          toast(`客机「${alias}」仍有进行中任务，槽位暂未释放；任务完成后将释放，或可再次确认强制停用。`);
        } else {
          const olist = $('orphan-list');
          if (olist && olist.children != null) {
            for (const ch of Array.from(olist.children)) {
              if (ch?.dataset?.alias === alias) {
                if (typeof ch.remove === 'function') {
                  ch.remove();
                } else if (Array.isArray(olist.children)) {
                  const idx = olist.children.indexOf(ch);
                  if (idx >= 0) olist.children.splice(idx, 1);
                }
              }
            }
            if (olist.children.length === 0) {
              const obox = $('orphan-box');
              if (obox) obox.hidden = true;
            }
          }
          toast(`已停用孤立客机「${alias}」并释放槽位，现在可以重新绑定。`);
        }
        await refreshStatus(false);
      } catch (err) {
        if (!force && (err.code === 'guest_still_occupied' || err.code === 'guest_has_uncollected' || err.code === 'guest_has_inflight')) {
          showForceConfirm(
            { kind: 'orphan', alias },
            `孤立客机「${alias}」仍有未完成或未收卷任务。若继续强制操作：停用该客机以释放槽位；扩展会将进行中任务移至旁路目录，未收卷结果仍保留在宿主机，之后仍可收卷；绝不删除宿主目录或文件。是否确认强制停用？`,
          );
          return;
        }
        if (errEl) {
          errEl.textContent = err.message || '释放孤立客机槽位失败';
          errEl.hidden = false;
        }
        toast(err.message || '释放孤立客机槽位失败');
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
        } catch (err) {
          toast(err.message || '保存界面设置失败');
        }
      });
    }
    if (restoreBtn) {
      restoreBtn.addEventListener('click', async () => {
        try {
          await api('/api/addon/visibility', { method: 'POST', body: { hidden: false } });
          await refreshStatus(false);
        } catch (err) {
          toast(err.message || '恢复入口失败');
        }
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
      try {
        await api('/api/addon/dismiss-pending', { method: 'POST', body: {} });
        await refreshStatus(false);
      } catch (err) {
        toast(err.message || '忽略订单失败');
      }
    });
    $('flow-reopen-btn').addEventListener('click', () => {
      if (lastStatus && lastStatus.flow && lastStatus.flow.flow_id) {
        openNativeCheckout(lastStatus.flow.flow_id);
      }
    });
    $('flow-cancel-btn').addEventListener('click', async () => {
      if (lastStatus && lastStatus.flow && lastStatus.flow.flow_id) {
        try {
          await api('/api/addon/cancel', { method: 'POST', body: { flow_id: lastStatus.flow.flow_id } });
          await refreshStatus(false);
        } catch (err) {
          toast(err.message || '取消当前流程失败');
        }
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
      const box = $('update-confirm-box');
      if (box) box.hidden = true;
      pendingUpdateVersion = null;
      try {
        const res = await api('/api/addon/check-update', { method: 'POST', body: {} });
        if (res.update_available && res.within_update_window && res.latest_version) {
          pendingUpdateVersion = String(res.latest_version);
          if (box && $('update-confirm-text')) {
            $('update-confirm-text').textContent = `发现可升级新版本 v${pendingUpdateVersion}（当前 v${res.installed_version || '—'}），点击下方确认后将执行 Ed25519 验签升级：`;
            box.hidden = false;
          }
        } else if (res.update_available) {
          toast(`发现新版本 v${res.latest_version}（当前许可证更新权至 ${res.updates_until}，当前版本仍永久离线可用）`);
        } else {
          toast(`当前 v${res.installed_version} 已是最新版本。`);
        }
      } catch (err) {
        toast(err.message || '检查更新失败');
      }
    });

    if ($('apply-update-btn')) {
      $('apply-update-btn').addEventListener('click', async () => {
        if (!pendingUpdateVersion) return;
        const target = pendingUpdateVersion;
        pendingUpdateVersion = null;
        if ($('update-confirm-box')) $('update-confirm-box').hidden = true;
        try {
          await api('/api/addon/apply-update', { method: 'POST', body: { target_version: target } });
          toast(`正在验签升级至 v${target}…`);
          await refreshStatus(false);
        } catch (err) {
          toast(err.message || '升级失败');
        }
      });
    }
    if ($('dismiss-update-btn')) {
      $('dismiss-update-btn').addEventListener('click', () => {
        pendingUpdateVersion = null;
        if ($('update-confirm-box')) $('update-confirm-box').hidden = true;
      });
    }

    $('vm-select').addEventListener('change', () => {
      clearBindTransientUI();
      updateBindConsentState();
    });
    $('bind-ack').addEventListener('change', updateBindConsentState);
    $('bind-btn').addEventListener('click', () => doBindVm(null, null));

    if ($('unbind-btn')) {
      $('unbind-btn').addEventListener('click', async () => {
        const idx = Number($('vm-select').value);
        const vm = vmChoices[idx];
        if (!vm) return;
        await doUnbindVm(vm.type, vm.name, false);
      });
    }

    if ($('unbind-force-confirm-btn')) {
      $('unbind-force-confirm-btn').addEventListener('click', async () => {
        const op = pendingForceOp;
        if (!op) return;
        pendingForceOp = null;
        if ($('unbind-force-box')) $('unbind-force-box').hidden = true;
        if (op.kind === 'unbind') {
          await doUnbindVm(op.vm_type, op.vm_name, true);
        } else if (op.kind === 'orphan') {
          await releaseOrphan(op.alias, true);
        }
      });
    }
    if ($('unbind-force-cancel-btn')) {
      $('unbind-force-cancel-btn').addEventListener('click', () => {
        pendingForceOp = null;
        if ($('unbind-force-box')) $('unbind-force-box').hidden = true;
      });
    }

    $('conflict-replace-btn').addEventListener('click', () => {
      if (!lastConflict) return;
      if (lastConflict.vmKey !== currentSelectedVmKey()) {
        clearBindTransientUI();
        toast('所选虚拟机已切换，请重新点击绑定检测冲突');
        return;
      }
      const mode = lastConflict.reason === 'agent_in_not_read_only'
        ? 'fix_ro'
        : lastConflict.reason === 'needs_reenable'
          ? 'reenable'
          : 'replace';
      doBindVm(mode, lastConflict.conflict_token || null);
    });

    $('copy-bind-cmd').addEventListener('click', () => {
      const txt = ($('bind-cmd').textContent || '').trim();
      if (!txt) return;
      if (browser.navigator?.clipboard && typeof browser.navigator.clipboard.writeText === 'function') {
        browser.navigator.clipboard.writeText(txt)
          .then(() => toast('已复制客机单行接入命令'))
          .catch(() => toast('复制失败，请手动选中命令复制'));
      } else {
        toast('当前窗口不支持剪贴板写入，请手动选中命令复制');
      }
    });

    refreshStatus(false);
    return { refresh: () => refreshStatus(false) };
  }

  return { mount };
});
