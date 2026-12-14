# PLAN_012 · Gold VM Manager v1.7.20 安全纵深加固方案（v1.1 修订版）

- **目标版本**：`v1.7.20`（macOS / Windows Build `36`）
- **基线提交**：`gold-vm-manager` `origin/main` @ `511409f`（`v1.7.19` + 双语 README 同步）
- **修订记录**：v1.1 针对方案审查意见完整闭环 **1 项 P0（P0-1）+ 6 项 P1（P1-1…P1-6）+ 11 项 P2（P2-1…P2-11）**。
- **商业隔离红线**：本仓库严格零闭源协议、路径或私有文件名；提交前本仓运行 `python3 -I scripts/check_commercial_isolation.py`（`COMMERCIAL_ISOLATION_GATE_OK`），发版负责人另在私有发布流水线运行零白名单商业隔离扫描（0 hits）。

---

## 1. 目标与范围（全部 9 项纵深加固）

| 编号 | 模块与位置 | 现状缺口 | v1.1 审定加固方案 |
|---|---|---|---|
| **G-1** | `addon_bridge.py:1306-1335, 1739-1748`、`static/addon-bridge.js:51-56` | `_installed_version()` 依赖 5s 探针并吞错，超时或指针异常时静默回退至平台下限 | **单调高水位线（HWM）+ 严格重试 + 可恢复 fail-closed**：经既有注入 `self._read_json` / `self._write_json` 持久化 `addon_install_hwm.json`；每次状态探针成功与安装成功均单调播种；探针失败先重试 `_probe_entry_status_strict()`（12s），仍失败时若存在 HWM 则以 HWM 作下限放行重装修复，仅在无 HWM 且存在已装迹象时 fail-closed（`installed_version_unknown`）并在前端给出恢复指引（详 §2.2） |
| **G-2** | `addon_bridge.py:463-614, 1788-1795, 1858-1923`、`static/addon-bridge.js` | `apply_update(target_version)` 仅约束 `strict_greater_than=installed_ver`，未把确认的目标版本与实际解包版本绑定 | ① `apply_update` 要求 `self._last_update_check` 存在且未过期（30 分钟），并用 `parse_semver` 元组校验 `target_version == latest_version`（过期或为空报 `update_confirmation_required`）；② 给 `safe_extract_and_check` 增加 `expected_version` 参数，在解析顶层目录名和 `release.json` 时即刻强绑定（无需等 64 MiB 解压完），不符报 `update_version_mismatch`；③ 升级成功后清空 `_last_update_check` |
| **G-3** | `addon_bridge.py:2205-2230` | `_validate_bind_dirs` 仅约束目录在 `home_dir` 下且末级非 reparse，未限定结构形态、未封禁敏感目录、未基于词法路径逐级查祖先 reparse | ① 强制兄弟结构：`in_p.name == 'in'`、`out_p.name == 'out'`、`in_p.parent == out_p.parent`，且相对 `home_dir` 深度 `>= 3`（`<home>/<root>/<alias>/{in,out}`）；② 禁止首段为隐藏目录（`.` 开头）、精确命中系统目录黑名单或前缀命中 `onedrive`（详 §2.3）；③ Windows 要求 `pcompat.is_local_drive_path`；④ 基于**未经 `realpath` 的词法路径**从 `home_dir` 逐级向下对每个已存在祖先段检查 `pcompat.is_reparse_or_symlink`（dry-run 允许尚不存在的末端，live 后所有段必检） |
| **G-4** | `win_share_server.py:36-40, 74-90, 414, 472, 498, 563`、`SECURITY.md` | `_is_dangerous_write_name` 作用于所有 Windows RW 共享（含用户代码仓库），仅靠快捷方式黑名单，未拦截 CLSID 外壳目录，且 `MOVE` 目标文件未补打 MOTW | **采纳方案 A（不误伤正常开发产物）**：① 保持快捷方式类全局黑名单（`.lnk/.url/.scf/.library-ms/.search-ms/.searchconnector-ms/.settingcontent-ms/.website`），**不拦截** `.js/.com/.exe/.ps1/.bat/.jar` 等正常开发与交付产物；② 新增 CLSID 外壳目录名拦截（匹配 `\.\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}[. ]*$`，大小写不敏感且吞尾随点/空格，对 `PUT`/`MKCOL`/`MOVE` 生效）；③ 补齐 MOTW（`ZoneId=3`）覆盖：对 `PUT`（含覆盖写）与文件 `MOVE` 落地目标均执行 `_apply_motw`；④ 在 `SECURITY.md` 说明 Windows WebDAV 与 macOS VirtioFS 的平台防护差异 |
| **G-5** | `diagnostics.py:129-130` | `_ORDER_ID_RE` / `_LICENSE_ID_RE` 使用 `\b`，紧邻下划线 `_` 或字母数字（含尾随 hex）时漏脱敏 | 去掉 `\b` 与过严尾部断言，改为宁多勿漏：`GVM(?:US|CN)\d{13}[0-9A-Fa-f]{8,}` 与 `GVM-MB-[0-9A-Fa-f]{16,}`（前缀已高度特异，无误伤风险，覆盖前后紧贴下划线、字母或数字的全部边界） |
| **G-6** | `addon_bridge.py:86-87, 140-144` | `SEMVER_RE.match(...)` 与 `TOP_DIR_RE` 的 `$` 会匹配末尾 `\n`（如 `'1.0.10\n'`） | 正则锚点改为 `\A...\Z` 并统一使用 `.fullmatch(...)`；`parse_semver` 严格要求 `type(ver) is str`；`_sanitize_status_payload` 仅接受经严格 `SEMVER_RE.fullmatch` 校验的版本字符串（拒绝含换行/空白的脏串，与 G-1 fail-closed 协同） |
| **G-7** | `addon_bridge.py:181-202, 797-867` | `validate_download_url` 对 query 未做字符集校验；模块级 `_http_json`/`_http_download_file` 的诊断事件 `url_host` 硬编码为 `'goldvmmanager.com'` | ① **不设脆弱的 query 键白名单**（兼容商业侧鉴权 query 参数及既有测试 `?t=1`、避免未来新增参数导致全员 502）：保持总长 `<= 1024`、同源 scheme/host/port、路径 `DOWNLOAD_PATH_RE.fullmatch`、禁止 `#`/userinfo/`..`/控制字符/反斜杠，并对 `p.query` 增加有界安全字符集校验（仅允许 `[A-Za-z0-9._~%&=/+-]*`，拒绝引号/尖括号/分号/空白）；② 模块级 `_http_json`/`_http_download_file` 不改函数签名，直接调用已有 `diag.sanitize_url_host_route(url, default_route=...)` 写入实际脱敏 host（绝不带出 query） |
| **G-8** | `win_share_server.py:286-306` | `PROPFIND Depth:1` 先全量 `sorted(target.iterdir())` 再截断，海量文件下放大 CPU/内存 | 改用 `os.scandir(target)` 有界遍历：按**有效非符号链接条目**计数至 `MAX_PROPFIND_ENTRIES`，同时设总扫描硬上限 `4 * MAX_PROPFIND_ENTRIES`（防海量链接退化），再对采集结果按名称排序；触发截断时记录诊断计数（注：超过上限时仅返回目录枚举顺序下的有界子集，属可接受的 DoS 保护降级） |
| **G-9** | `README.md:68`, `README.en.md:68` | 方式 1 文案未注明 Windows 端仅支持 Debian 虚拟机 | 立即补充「（Windows 端仅支持 Debian 虚拟机）」/ `(Debian VMs only on Windows)`；商业安装器 `v1.0.10` 链接与固定 SHA-256 底座文案**严格等待顺序**：先发开源 `v1.7.20` → 再发商业 `v1.0.10` 并线上实测 200 → 最后另行提交同步 README 商业下载链接 |

---

## 2. 关键架构与安全边界设计

### 2.1 抗回滚高水位线（`addon_install_hwm.json`）架构与威胁模型（G-1）
- **威胁模型声明**：`addon_install_hwm.json` 位于当前用户私有状态目录（同用户可写），其设计目标是**抵御本地状态探针抖动、杀软临时锁文件或指针瞬时不可读导致的抗回滚 fail-open 退化**，而非抵御已经控制当前用户账户的本地攻击者。
- **持久化方式（复用既有架构）**：不新增 `self.state_dir`，完全通过 `AddonUpgradeService` 既有注入的 `self._read_json('addon_install_hwm.json', None)` 与 `self._write_json('addon_install_hwm.json', payload)` 读写（底层由 `manager.private_json` / `atomic_json` 自动提供拒绝符号链接、属主/权限核查、重复键检测、原子替换与 Windows Protected DACL）。
- **Schema（严格校验）**：
  ```json
  {
    "schema": 1,
    "min_installed_version": "1.0.9",
    "updated_at": "2026-12-14T23:00:00Z"
  }
  ```
  读取时用 `try/except Exception` 包装所有读取异常（含底层 `AppError`）并转为 `AddonError('hwm_corrupted', ..., 500)`，确保后台线程不会将其吞为 `internal_install_error`。校验键集合严格 `<= {'schema', 'min_installed_version', 'updated_at'}`、`schema == 1`、`min_installed_version` 通过严格 `parse_semver`。
- **单调播种与恢复路径**：
  1. **播种**：每次 `_installed_version()` 或 `_probe_entry_status_strict()` 返回合法版本，以及每次 `_execute_verified_install` 成功后，单调更新 `new_hwm = max(old_hwm, ver)`（仅在 `new_hwm > old_hwm` 时写入；若读取旧 HWM 报 `hwm_corrupted`，探针路径不覆盖，留待安装路径 fail-closed 报错）。
  2. **安装前下限计算（无死锁、可修复）**：
     - 读取 `hwm_ver = self._read_hwm()`（损坏直接抛 `AddonError('hwm_corrupted')`）。
     - 判定已装迹象 `has_existing`：`self._entry_path().is_file()`，或（Windows 上）`os.path.lexists(self._install_root() / 'current-release.txt')`。
     - 先查 `installed_ver = self._installed_version()`；若 `has_existing` 且 `installed_ver is None`，再以 `self._probe_entry_status_strict()`（12s）重试一次获取版本。
     - 若重试仍失败：
       - **有 `hwm_ver`**：以 `hwm_ver` 作为单调下限继续安装（允许损坏扩展通过同版本或更高版本重装自愈！）；
       - **无 `hwm_ver`**：fail-closed 中止，返回 `AddonError('installed_version_unknown', ..., 409)`，前端提示「检测到旧版信箱扩展但状态异常，请重启应用后重试，或按排错说明移除旧扩展目录后重新安装」。
     - 最终 `min_ver = max(platform_min, installed_ver, hwm_ver)`。
  3. **前滚发版纪律**：HWM 具有单调不可逆特性；商业侧若某版本（如 `1.2.0`）发现缺陷，一律通过发布更高补丁号（`1.2.1`）前滚修复，不可退回旧版本号。

### 2.2 `apply_update` 目标版本强绑定（G-2）
- `apply_update(target_version)`：
  - 严格 `parse_semver(target_version)`；
  - 读取 `self._last_update_check`：若为空或距 `checked_at` 超过 `FLOW_TTL_SECONDS`（30 分钟），抛 `AddonError('update_confirmation_required', '更新检查结果已过期，请先重新检查更新', 409)`；
  - 用 `parse_semver` 元组校验 `parse_semver(target_version) == parse_semver(last_latest)`，不符报 `update_confirmation_required`；
  - 透传 `expected_version=target_version` 给 `_execute_verified_install` → `safe_extract_and_check(..., expected_version=expected_version)`；
  - `safe_extract_and_check` 解析到顶层目录名与 `release.json` 版本时立即校验 `parse_semver(ver) == parse_semver(expected_version)`，不符即刻抛 `AddonError('update_version_mismatch', ..., 409)`（不解包后续成员、不执行 `entry.py install`）；
  - 升级成功后清空 `self._last_update_check = None`。

### 2.3 `_validate_bind_dirs` 纵深校验（G-3）
- 敏感首段黑名单（唯一定义源，大小写不敏感匹配 `home_dir` 下一级目录名）：
  - 精确匹配：`appdata`, `library`, `applications`, `desktop`, `documents`, `downloads`, `pictures`, `movies`, `music`, `videos`, `public`, `favorites`, `links`, `contacts`, `searches`, `saved games`, `3d objects`
  - 前缀匹配：`.`（任意隐藏目录）、`onedrive`（覆盖 `OneDrive` 与 `OneDrive - <组织名>`）
- 词法祖先 reparse 检查：基于原始 `Path(in_dir)` / `Path(out_dir)`（**不先 `realpath`**）计算相对 `self.home_dir` 的每一级路径段；从 `self.home_dir` 开始逐级拼接，对每一级 `os.path.lexists(cur)` 的目录调用 `pcompat.is_reparse_or_symlink(cur)`，任一级命中即拒绝 `invalid_bind_response`；live 阶段目录已创建，所有段全部强制实检。
- Windows 额外调用 `pcompat.is_local_drive_path(in_p)` 与 `pcompat.is_local_drive_path(out_p)` 拒绝 UNC/网络盘。

### 2.4 WebDAV 危险名拦截、MOTW 闭环与有界 `PROPFIND`（G-4 / G-8）
- `_CLSID_DIR_RE = re.compile(r'\.\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}[. ]*$')`
- `_is_dangerous_write_name(name)`：检查 `_DANGEROUS_WRITE_NAMES`、原有 8 个快捷方式后缀 `_DANGEROUS_WRITE_EXTS` 及 `_CLSID_DIR_RE.search(name)`。
- `do_MOVE` 在完成文件改名/移动后，若目标为普通文件，补充调用 `_apply_motw(dst)`，补齐 MOTW 缺口。
- `do_PROPFIND`：使用 `os.scandir(target)` 循环，维护 `valid_entries`（上限 `MAX_PROPFIND_ENTRIES`）与 `scanned_count`（上限 `4 * MAX_PROPFIND_ENTRIES`），跳过 symlink/reparse，再按 `entry.name` 排序输出；若因上限截断则记录结构化诊断计数。

### 2.5 前端错误码文案同步（P2-10）
- 在 `static/addon-bridge.js` 错误文案映射中补齐：
  - `installed_version_unknown`：提示重启应用重试或按文档移除损坏旧扩展目录后重装；
  - `hwm_corrupted`：提示本地版本记录文件异常，请检查权限或参考文档清理异常状态文件后重试；
  - `update_version_mismatch`：提示服务器已发布更新版本，请重新点击「检查更新」后确认升级。

---

## 3. 版本号提升与预期变更清单（显式报批）

### 3.1 版本号与构建号更新文件（`1.7.19` / Build `35` → `1.7.20` / Build `36`）
- `manager.py`（`VERSION = '1.7.20'`）
- `bootstrap.py`（`CONTROLLER_VERSION = '1.7.20'`, `BUILD_NUMBER = 36`）
- `install_app.py`（`VERSION = '1.7.20'`）
- `debian_artifacts.py`（`USER_AGENT = 'GoldVMManager/1.7.20'`）
- `windows/GoldVMManager/GoldVMManager.csproj`（`1.7.20.36` / `1.7.20`）
- `windows/installer.iss`（`AppVersion=1.7.20`, `BuildNumber=36`）
- `README.md`、`README.en.md`（本 PR 先更新开源底座 `v1.7.20` 与 Windows Debian-only 说明；商业 `v1.0.10` 安装器链接待商业上线后再同步）

### 3.2 有意的测试预期变更（均属发版号升级伴随更新，不弱化断言）
1. `tests/test_clipboard_defaults.py:486-489`：预期版本字符串 `1.7.19` → `1.7.20`；
2. `tests/test_host_tools.py:422-425`：预期版本 `1.7.19` → `1.7.20`、构建号 `'35'` → `'36'`；
3. `tests/test_windows_merge_security.py:144-148`：发版号一致性矩阵 `"35"` → `"36"`、`1.7.19.35` → `1.7.20.36`、`BUILD_NUMBER = 35` → `36`，反例 `"36"` → `"37"`（保持正反例不同）。
4. `tests/test_windows_addon_bridge.py:514-515`（`?t=1`）：因 G-7 采纳“有界字符集、不设键白名单”，**无需修改该测试预期**，保持 100% 兼容！

### 3.3 回滚策略
- **开发/发版侧**：独立分支 `feat/plan-012-v1720`，按功能粒度拆分提交（安全加固提交与版本号提升提交分离，便于针对单项独立 `git revert`）。
- **终端用户侧**：
  - macOS：可直接重新拖入 `v1.7.19` `.dmg` 覆盖；旧版忽略 `addon_install_hwm.json`，再次升级到 `v1.7.20+` 时 HWM 仍自动生效（预期行为）；
  - Windows：`installer.iss` 默认允许用户重装 `v1.7.19` 安装包覆盖应用文件，状态目录不受破坏；
  - 观测信号：若线上诊断日志出现 `invalid_download_url`、`installed_version_unknown` 或 `invalid_bind_response` 异常突增，优先回退对应单项提交并发布 `v1.7.21` 前滚修复。

---

## 4. 验收测试矩阵（正向 + 负向完整覆盖）

| 项 | 正向 / 兼容用例 | 负向 / 安全用例 |
|---|---|---|
| **G-1 (HWM + fail-closed)** | ① 全新首次安装（无 entry、无 HWM）成功并写入 HWM；② 从 1.7.19 升级（有 entry、无 HWM、探针正常）成功并播种 HWM；③ 重装同版本（`extracted == hwm`）放行；④ 探针失败但 HWM 存在时按 HWM 下限放行重装修复；⑤ 状态探针成功自动单调播种 HWM | ① 有 entry/指针、无 HWM 且严格探针失败 → `installed_version_unknown`；② `hwm=1.2.0` 时尝试安装 `1.0.9` → `rollback_rejected`；③ HWM 文件损坏/非白名单键/symlink → flow 中明确报 `hwm_corrupted`（非 `internal_install_error`）；④ 安装失败时 HWM 保持不变且只升不降 |
| **G-2 (`apply_update`)** | ① `check_update` 后 `target == latest == extracted` 升级成功并清空 `_last_update_check` | ① `_last_update_check` 为空或超 30 分钟 → `update_confirmation_required`；② 确认 `1.1.0` 但下载包为 `1.3.0` → `update_version_mismatch` 且**不执行** `entry.py install`；③ `target='1.1.0\n'` → `invalid_version` |
| **G-3 (`_validate_bind_dirs`)** | ① `<home>/mailboxes/<alias>/{in,out}` 放行；② `<home>/<custom_dir>/<alias>/{in,out}` 放行；③ dry-run 末端尚不存在时放行 | ① `AppData\...\Startup`、`Documents`、`Applications`、`.ssh`、`OneDrive - Acme`、`3D Objects` 全拒；② 词法路径中间祖先为 symlink/junction（含 live 后复核）拒；③ 非 `in`/`out` 兄弟结构或深度不足拒；④ Windows UNC 路径拒 |
| **G-4 (WebDAV 写入与 MOTW)** | ① 普通 RW 共享 `PUT index.js`、`PUT tool.exe`、`PUT run.ps1` → 201；② `MKCOL github.com` → 201；③ `MOVE a.tmp → a.js` → 204 且目标文件带 MOTW | ① `PUT evil.lnk` / `desktop.ini` → 403；② `MKCOL foo.{645FF040-5081-101B-9F08-00AA002F954E}` 与带尾随点 `foo.{645FF040-5081-101B-9F08-00AA002F954E}.` → 403；③ `MOVE` 至 CLSID 目录名 → 403 |
| **G-5 (`diagnostics.py`)** | 正常文本/URL/SHA-256 哈希不被误伤 | `order_GVMUS...01`、`id_GVM-MB-...`、`GVMCN...01_retry`、`GVMUS...01a9`（尾随 hex）全部脱敏为 `[REDACTED_ORDER_ID]` / `[REDACTED_LICENSE_ID]` |
| **G-6 (`parse_semver`)** | `'1.0.9'`、`'1.7.20'` 正常解析 | `'1.0.10\n'`、`123`、`None` 均抛 `invalid_version`；`_sanitize_status_payload` 拒绝脏 `version` |
| **G-7 (URL 与诊断 host)** | `?lid=...&exp=1&sig=aa+b/c=` 与 `?t=1` 均放行；自定义 `api_base` 下诊断 `url_host` 等于实际脱敏 host | 含 `#frag`、空白、引号、`..`、控制字符、异源 host 的 URL 报 `invalid_download_url` |
| **G-8 (`PROPFIND`)** | 未超上限时结果与旧版排序逐字节一致 | 超过 `MAX_PROPFIND_ENTRIES` 时返回条数 `<= 上限` 且不报错、记录截断计数；大量 symlink 不超过 `4N` 总扫描上限 |
| **G-9 & 全量门禁** | macOS 全量 `unittest` + Windows Server 2022 CI + `check_commercial_isolation.py` | 0 失败 / `COMMERCIAL_ISOLATION_GATE_OK` / 私有流水线红线 0 hits |
