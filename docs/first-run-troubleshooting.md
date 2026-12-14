# 首次使用排错 · First-run troubleshooting

[返回首页](../README.md) · [English](#english)

| 现象 | 先做什么 |
| --- | --- |
| 创建报 `insufficient-safe-staging-space` | 看宿主可用空间，不是 VM 内剩余容量。默认 50 GiB，1.5.1 起也可选 30 GiB。宿主缓存和虚拟盘在同一卷时，复用已缓存的默认镜像按所选容量 +12 GiB 检查；首次下载或手工重新导入按 +32 GiB 检查。以失败卡显示的实际缺口为准。低于门槛时本次还没开始恢复系统。旧的失败暂存盘或重复导入的 IPSW 可能仍占空间；归档任务不等于删除暂存盘。不要删除仍在使用的 VM 或唯一的恢复镜像。 |
| 关机后扩容仍报「正忙」 | 1.5.1 可能把以前中断、尚未建盘的同名下载当成活动任务。1.5.2 会核对原进程、任务编号、暂存目录和事务证据，只有确认已退出且没有开始写盘才放行这项历史检查。归档只收尾该任务记录，不终止活动下载或清除共享缓存。若新版仍报忙，保留现场；不要删除锁或手工改任务记录。 |
| 设置助理选完「成人」一直转圈 | 先确认本次从「首次设置启动…」进入，管理器显示「首次设置 · 普通网络，未过滤」。如果走的是受保护启动，先在客机内正常关机再检查启动方式。若已是普通网络，检查宿主联网情况；仅凭转圈无法确定原因。不要提前标记首次设置完成。 |
| Clash Verge 提示「正在从临时路径运行」 | 退出 Clash。在**客机 Finder** 中，把应用从 `gold-installers` 逐个拖到客机桌面，再从桌面逐个拖入「应用程序」。如已直接复制进「应用程序」，先移到客机桌面再移回。从「应用程序」打开，不要在共享目录中启动，也不要清除隔离属性。 |

如仍失败，报告管理器版本、宿主 macOS 版本、失败步骤和固定错误码即可。不要附真实 YAML、节点地址、账号或未脱敏的日志。

## English

| Symptom | First check |
| --- | --- |
| `insufficient-safe-staging-space` | Check **host** free space. Starting in 1.5.1 the default is 50 GiB and the minimum is 30 GiB. On the same host volume allow the selected size plus 12 GiB with a cached, default IPSW, or plus 32 GiB for a new download/explicit import. The error reports the actual shortfall; this attempt stopped before restore. Archived staging disks and repeated IPSW imports can still take up space. Archiving is not deletion. Keep your only restore image and any live VM disks. |
| A stopped VM reports storage busy during expansion | In 1.5.1 a past interrupted same-name download could remain marked active. 1.5.2 verifies the old worker is gone and there is no stage or pending transaction before allowing that history check to pass. Archiving does not kill an active download or erase shared caches. If checks still refuse, keep the evidence; do not remove locks or edit status files. |
| Setup Assistant spins after selecting Adult | Verify the manager shows **首次设置 · 普通网络，未过滤** (First Setup · ordinary, unfiltered network). If started in protected mode, shut down normally and check the startup mode. If already on ordinary networking, check the host connection; the spinner alone does not reveal its cause. Do not mark setup complete yet. |
| Clash Verge reports it is running from a temporary path | Quit Clash. In the **guest Finder**, drag the apps individually from `gold-installers` to the guest Desktop, then from the Desktop to Applications. If already copied directly to Applications, move the app to the guest Desktop and back. Open the copy in Applications; do not remove quarantine attributes. |

For support, share the app version, host macOS version, failed step, and fixed error code—not your YAML, endpoints, account details or unredacted logs.

## Extension anti-rollback recovery (`installed_version_unknown` / `hwm_corrupted`)

- **`installed_version_unknown`**: An existing mailbox extension installation was detected, but the local status probe could not determine its version (for example after partial file deletion or antivirus quarantine). First restart Gold VM Manager and retry; if it still fails, remove or back up the damaged extension directory and re-run installation:
  - macOS: `~/Library/Application Support/GoldVMManager-Mailbox`
  - Windows: `%LOCALAPPDATA%\GoldVMManager-Mailbox`
- **`hwm_corrupted`**: The local high-water-mark file `addon_install_hwm.json` inside the manager state directory (macOS: `~/Library/Application Support/GoldVMManager/addon_install_hwm.json`; Windows: `%LOCALAPPDATA%\GoldVMManager\addon_install_hwm.json`) failed integrity or permission checks. Check directory permissions or remove that single file before retrying. Note that deleting `addon_install_hwm.json` resets the local anti-rollback floor for that machine until the next successful status probe or installation.
