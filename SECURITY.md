# 安全与公开发布边界

## 本项目保护什么

本项目用于本机 VM 生命周期管理和明确授权的目录共享，不是多用户安全边界、匿名工具或 Claude 账号“防封”工具。网络约束依赖用户另行配置和审核的受保护启动器、包过滤模块及后端。失败时应停止排查，不应删除校验或改用普通 NAT 绕过。预装 VM 的首次设置是负责人决定的例外（2026-11-19）：在客机装好 Clash 之前使用普通网络，由用户在确认框里明确选择，标记完成后不可撤销地改为只走受保护启动。管理器不往客机磁盘写入任何东西（2026-11-20）；首次设置时挂的只读安装文件夹里有明文节点配置，和导入客机的内容相同。

完整自动初始化没有交付，实验代码保留不代表已经通过安全或可用性验收。首次设置与认证应由用户在本地、官方界面完成。详见 [README](<README.md>)。

## 绝不上传的材料

- 系统恢复镜像、VM 磁盘、NVRAM、暂停状态、App/启动器备份。
- 运行状态目录、私有 setup 材料、代理节点/订阅配置、控制服务令牌。
- Claude/CCBaga 账号数据、OAuth token、API key、密码、Cookie、Keychain 或 SSH 私钥。
- 未脱敏日志、带令牌 URL、屏幕截图和浏览器资料。

[忽略规则](<.gitignore>)排除本项目常见的生成物和私有目录，但忽略规则不是秘密扫描器，也不会自动移除已经提交的内容。提交前必须审查暂存差异，不能盲目使用 `git add .` 或强制加入被忽略文件。

## 报告问题

一般 Bug 可以在 GitHub Issue 中提供版本、错误类别和最小复现说明。不要提交凭据、完整代理配置、私人路径清单、VM 镜像或含用户数据的诊断包。

若问题涉及尚未修复的凭据泄漏或可利用安全漏洞，不要在公开 Issue 粘贴攻击细节或敏感材料。请先检查仓库是否提供 GitHub 私密漏洞报告入口；若未提供，先以不含秘密的方式请求维护者建立私密沟通渠道。不要假定本仓库已有漏洞奖励计划或响应 SLA。

## 泄漏后的处理

删除文件或重建 VM 不会撤销服务端凭据。若凭据已经提交或公开，应首先在对应服务撤销/轮换，再评估 Git 历史、缓存、fork 和备份的清理范围。仅追加一个“删除秘密”的提交不足以消除历史泄漏。

## 发布与许可

当前公开的是源码原型，不是经过 Developer ID 公证的通用安装包。不要关闭 Gatekeeper、降低宿主安全设置或使用未经审核的第三方材料。

第三方组件遵守各自许可和条款，本仓库不打包其二进制、账号或节点。仓库公开可见不自动授予开源许可证；在项目明确提供许可证之前，不应假定存在 MIT、Apache 或其他再分发授权。


## Optional Add-on Bridge Network & Verification Boundaries

- The core open-source VM manager operates strictly locally without outbound telemetry.
- Only when the user explicitly initiates an optional add-on upgrade, recovery, or update check does `addon_bridge.py` send HTTPS requests to `https://goldvmmanager.com` (including the user-provided email for checkout/recovery) and open allowlisted `https://www.creem.io/checkout/...` URLs in the system browser via `NSWorkspace`.
- All downloaded add-on tarballs are verified offline against pinned dual Ed25519 release public keys (`ssh-keygen -Y verify`, supporting optional revocation lists and key rotation by shipping updated public keys) before streaming safe extraction and anti-rollback enforcement.
- No remote shell scripts are downloaded or executed, and `access_token` values are never persisted to disk, logged, or exposed to WebView JavaScript.
- **Shared-folder write protections by platform / 共享目录跨平台写保护差异**：
  - On Windows, guest RW shares are served over a loopback WebDAV bridge (`win_share_server.py`) that blocks shortcut/shell-namespace files (`.lnk`, `.url`, `.scf`, `desktop.ini`, `autorun.inf`, CLSID directory suffixes) and applies NTFS Mark-of-the-Web (`ZoneId=3`) on `PUT` and file `MOVE` destinations while allowing normal developer outputs (`.js`, `.ps1`, `.exe`, etc.). On macOS, shared folders mount directly via VirtioFS without an equivalent host-side filename filter or MOTW stream.
  - Windows 端通过本机回环 WebDAV 桥接（`win_share_server.py`）对客机读写共享拦截快捷方式与 Shell 命名空间文件（`.lnk`、`.url`、`.scf`、`desktop.ini`、`autorun.inf`、CLSID 目录后缀），并在 `PUT` 及文件 `MOVE` 目标上附加 NTFS Mark-of-the-Web（`ZoneId=3`），同时不阻断正常研发产物（`.js`、`.ps1`、`.exe` 等）；macOS 端通过 VirtioFS 直挂，不提供同等的宿主机侧文件名过滤或 MOTW 标记。
