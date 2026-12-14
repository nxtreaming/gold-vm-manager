# PLAN_012 · Gold VM Manager v1.7.20 安全纵深加固方案

- **目标版本**：`v1.7.20`（macOS / Windows Build `36`）
- **基线提交**：`gold-vm-manager` `origin/main` @ `511409f`（`v1.7.19` + 双语 README 同步）
- **来源依据**：Opus 5.5 独立安全复审报告（`O20261214-17`，结论 `PASS_WITH_MINOR`：0 P0 / 0 P1 / 9 P2）
- **商业隔离红线**：本仓库严格零闭源协议、路径或私有文件名；提交前必跑 `scripts/check_commercial_isolation.py` 与零白名单商业隔离红线扫描（0 hits）。

---

## 1. 目标与范围（闭环全部 9 项 P2）

| 编号 | 模块与位置 | 现状缺口 | 目标加固方案 |
|---|---|---|---|
| **G-1** (P2-1) | `addon_bridge.py:1306-1335, 1739-1748` | `_installed_version()` 依赖 5s 超时探针，超时或指针瞬时不可读时回落到平台下限（fail-open），导致已装高版本后的抗回滚纵深缺口 | 双重防线：① 私有状态文件 `addon_install_hwm.json` 记录已安装版本高水位线（`0o600` + Windows ACL 加固 + 原子写）；② 若 `_entry_path().is_file()` 或 Windows `current-release.txt` 存在但状态探针返回空，fail-closed 中止（`installed_version_unknown`）；最终 `min_ver = max(platform_min, installed_ver, hwm_ver)` |
| **G-2** (P2-2) | `addon_bridge.py:1858-1923, 1788-1795` | `apply_update(target_version)` 仅传 `strict_greater_than=installed_ver`，未把用户确认的 `target_version` 绑定到 `extracted_ver` | `apply_update` 要求 `target_version` 等于最近一次 `check_update` 的 `latest_version`（若存在且未过期，或至少严格等于传入 `target_version`）；给 `_execute_verified_install` 新增 `expected_version=target_version`，解包后强制 `parse_semver(extracted_ver) == parse_semver(expected_version)`，不符返回 `update_version_mismatch` |
| **G-3** (P2-3) | `addon_bridge.py:2205-2230` | `_validate_bind_dirs` 仅约束目录位于 `home_dir` 下且末级非 reparse，未限制结构形态、未封禁敏感系统目录、未逐级查祖先 reparse | 在不引入任何闭源目录名硬编码的前提下：① 强制结构为 `<home>/<root>/<alias>/{in,out}`（`in_p.name == 'in'`、`out_p.name == 'out'`、`in_p.parent == out_p.parent`，深度 `>= len(home_parts) + 3`）；② 禁止首段（大小写不敏感）落入系统/敏感目录集合（`appdata`、`library`、`desktop`、`documents`、`downloads`、`pictures`、`movies`、`music`、`videos`、`public`、`favorites`、`links`、`contacts`、`searches`、`saved games`、`onedrive` 或任意 `.` 开头隐藏目录）；③ Windows 要求 `pcompat.is_local_drive_path`；④ 从 `home_dir` 逐级向下对每个祖先段检查 `pcompat.is_reparse_or_symlink` |
| **G-4** (P2-4) | `win_share_server.py:36-40, 74-78, 414, 498, 563` | WebDAV `agent-out` 写入黑名单仅覆盖 `.lnk/.url/.scf/...` 快捷方式类，未拦截 `.bat/.cmd/.ps1/.exe/.msi/.reg/...` 与 CLSID 外壳目录 | 扩展 `_DANGEROUS_WRITE_EXTS` 覆盖 Windows Attachment Manager 高危可执行/脚本扩展名（`.exe .com .scr .pif .bat .cmd .ps1 .psm1 .vbs .vbe .js .jse .wsf .wsh .hta .msi .msp .reg .cpl .chm .jar .appref-ms .application`），并在 `_is_dangerous_write_name` 中拦截匹配 `\.\{[0-9A-Fa-f-]{36}\}$` 的 CLSID 目录名（同时对 `PUT`、`MKCOL`、`MOVE` 生效） |
| **G-5** (P2-5) | `diagnostics.py:129-130` | `_ORDER_ID_RE` / `_LICENSE_ID_RE` 使用 `\b`，紧邻下划线 `_`（如 `order_GVMUS...`、`id_GVM-MB-...`）时漏脱敏 | 改用字母数字感知环视：`(?<![A-Za-z0-9])GVM(?:US|CN)\d{13}[0-9A-Fa-f]{8}(?![0-9A-Fa-f])` 与 `(?<![A-Za-z0-9])GVM-MB-[0-9A-Fa-f]{16}(?![0-9A-Fa-f])`，补全回归测试矩阵 |
| **G-6** (P2-6) | `addon_bridge.py:86-87, 140-144` | `SEMVER_RE.match(...)` 与 `TOP_DIR_RE` 的 `$` 会匹配末尾 `\n`（如 `'1.0.10\n'`） | 正则锚点改为 `\A...\Z` 并统一使用 `.fullmatch(...)`（同步检查 `parse_semver` 拒绝非 `str` 与含换行的输入） |
| **G-7** (P2-7) | `addon_bridge.py:181-202, 797-867` | `validate_download_url` 未拒绝 `p.query`；诊断事件中 `url_host='goldvmmanager.com'` 硬编码 | `validate_download_url` 明确拒绝 `p.query`（与 `validate_checkout_url` 对齐，且确认当前线上 `/api/files/<ver>/(tarball|sig)` 无 query，或核实实际 Worker 签发 URL 是否带 `?lid=&exp=&sig=`——**注意安全关键核验见第 2 节！**）；诊断事件改为读取 `self._diag_api_host()`（由 `urlsplit(self.api_base).hostname` 经安全清洗得到） |
| **G-8** (P2-8) | `win_share_server.py:286-295` | `PROPFIND Depth:1` 先 `sorted(target.iterdir())` 枚举全量再按 `MAX_PROPFIND_ENTRIES` 截断，海量文件下放大 CPU/内存占用 | 使用 `os.scandir(target)` 配合 `itertools.islice(..., MAX_PROPFIND_ENTRIES)` 先有界采集再排序输出 |
| **G-9** (P2-9) | `README.md:68`, `README.en.md:68` | 方式 1 文案未注明 Windows 端仅支持 Debian 虚拟机 | 同步补充「（Windows 端仅支持 Debian 虚拟机）」/ `(Debian VMs only on Windows)`，并在发版后同步 `v1.7.20` 与商业 `v1.0.10` 链接 |

---

## 2. 关键协议核验与数据结构/状态机设计

### 2.1 `validate_download_url` 的 `query` 核验（重要兼容性护栏）
- **实测事实核对**：线上商业 Worker `POST /api/download` 返回的 `download_url` / `signature_url` 形式为：
  `https://goldvmmanager.com/api/files/<ver>/tarball?lid=<id>&exp=<ts>&sig=<hmac>`（HMAC 鉴权参数正位于 query 中！）。
- **结论**：**绝不能一刀切拒绝 `p.query`**，否则会直接导致所有真实在线下载全部 502！
- **正确加固设计（G-7 修订）**：
  - 保留允许合法的鉴权查询参数白名单：`parse_qsl(p.query, keep_blank_values=True)` 仅允许键集合 `{'lid', 'exp', 'sig'}`、禁止重复键、限制值长度与安全字符集（`[A-Za-z0-9._~-]{1,128}`），且严禁 `fragment`（`#`）、`..`、控制字符、userinfo；
  - 对 `url_host` 诊断上报改为 `self._diag_api_host()`（从 `self.api_base` 提取并校验 hostname，失败回落 `'unknown'`）。

### 2.2 抗回滚高水位线（`addon_install_hwm.json`）数据结构与状态机
- 存储位置：`self.state_dir / 'addon_install_hwm.json'`（权限 `0o600` + Windows `harden_private_path(is_dir=False)`）。
- JSON Schema：
  ```json
  {
    "schema": 1,
    "min_installed_version": "1.0.9",
    "updated_at": "2026-12-14T23:00:00Z"
  }
  ```
- 状态转移规则：
  1. **读取**：文件不存在 → 返回 `None`；文件存在但为 symlink/reparse、解析失败、或 `min_installed_version` 非法 semver → **fail-closed 抛出 `AddonError('hwm_corrupted', ..., 500)`**（不静默降级）。
  2. **安装前下限计算**：
     - 检测是否存在已装迹象：`has_existing = self._entry_path().is_file()` 或（Windows 上）`self._install_root() / 'current-release.txt'` 存在（lexists）。
     - 调用 `installed_ver = self._installed_version()`。若 `has_existing` 为真且 `installed_ver is None` → **fail-closed 中止**（`error_code='installed_version_unknown'`），绝不静默回退到 `1.0.9`。
     - 取 `min_ver = max(platform_min, installed_ver or '0.0.0', hwm_ver or '0.0.0')`。
  3. **更新确认强绑定（`apply_update`）**：
     - `apply_update(target_version)` 校验 `parse_semver(target_version)`（严格无换行）。
     - 若 `self._last_update_check` 存在且未超过 30 分钟，要求 `target_version == self._last_update_check['latest_version']`（防止篡改目标版本）；同时透传 `expected_version=target_version` 给 `_execute_verified_install`。
     - `safe_extract_and_check` 完成后，若 `expected_version` 非空且 `parse_semver(extracted_ver) != parse_semver(expected_version)` → 中止并返回 `error_code='update_version_mismatch'`。
  4. **写入**：仅在 `entry.py install` 成功且（Windows）指针复核通过后，取 `new_hwm = max(hwm_ver or '0.0.0', extracted_ver)` 原子写入 `addon_install_hwm.json`（临时文件 `open_nofollow` + `O_EXCL` + `harden_private_path` + `os.replace`）。

### 2.3 `_validate_bind_dirs` 路径与祖先校验算法
1. 校验 `in_dir`、`out_dir` 为非空绝对路径字符串；
2. Windows 下调用 `pcompat.is_local_drive_path(in_p)` 与 `pcompat.is_local_drive_path(out_p)`；
3. 校验 `in_p.name == 'in'`、`out_p.name == 'out'`、`in_p.parent == out_p.parent`；
4. 规范化分段后要求位于 `self.home_dir` 之下且 `len(in_parts) >= len(home_parts) + 3`（即至少 `<home>/<root>/<alias>/in`）；
5. 检查 `rel_first = in_parts[len(home_parts)].casefold()`：拒绝以 `.` 开头或命中敏感根目录黑名单（`appdata`, `library`, `desktop`, `documents`, `downloads`, `pictures`, `movies`, `music`, `videos`, `public`, `favorites`, `links`, `contacts`, `searches`, `saved games`, `onedrive`, `start menu`, `startup`, `ntuser.dat`）；
6. 从 `self.home_dir` 逐级向下遍历到 `in_p` 与 `out_p`（含每一级已存在祖先目录），任一级命中 `pcompat.is_reparse_or_symlink` 即刻拒绝 `invalid_bind_response`。

### 2.4 WebDAV `agent-out` 危险写入拦截与有界 `PROPFIND`
- 扩展 `_DANGEROUS_WRITE_EXTS` 加入全部 23 个高危可执行/脚本后缀；
- 新增 `_CLSID_DIR_RE = re.compile(r'\.\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$')`，在 `_is_dangerous_write_name(name)` 中同时检查后缀与 CLSID 目录名；
- `PROPFIND Depth:1` 改为 `with os.scandir(target) as it: raw_entries = list(itertools.islice(it, MAX_PROPFIND_ENTRIES))`，再对 `raw_entries` 按 `e.name` 排序输出，彻底消除百万文件全量列举 OOM/CPU 放大。

---

## 3. 版本号与回滚策略

- 版本号提升：`1.7.19` (Build `35`) → **`1.7.20`** (Build `36`)，同步更新 `manager.py`、`bootstrap.py`、`install_app.py`、`windows/GoldVMManager/GoldVMManager.csproj`、`windows/installer.iss`、`README.md`、`README.en.md`。
- 回滚策略：所有改动均在独立分支 `feat/plan-012-v1720` 开发；`addon_install_hwm.json` 为新增可选状态文件，旧版本忽略该文件，无不可逆数据迁移，发现问题可秒级回退至 tag `v1.7.19`。

---

## 4. 验收测试矩阵

| 用例类别 | 覆盖点 | 预期结果 |
|---|---|---|
| 抗回滚 fail-closed + HWM | (1) 已有 `entry.py` 但 `status` 探针超时/失败；(2) `hwm=1.2.0` 时尝试安装 `1.0.9`；(3) `hwm` 文件损坏/为 symlink | (1) 返回 `installed_version_unknown`；(2) `rollback_rejected`；(3) `hwm_corrupted` |
| `apply_update` 版本强绑定 | (1) 确认 `1.1.0` 但下载包实际为 `1.3.0`；(2) `target_version='1.1.0\n'` | (1) `update_version_mismatch`；(2) `invalid_version` |
| `_validate_bind_dirs` 纵深 | (1) `%APPDATA%\...\Startup` / `~/Documents` / `~/.ssh`；(2) 中间目录为 symlink/junction；(3) 非 `in`/`out` 兄弟结构；(4) 合法 `<home>/<root>/<alias>/{in,out}` | (1)(2)(3) 均报 `invalid_bind_response`；(4) 放行 |
| WebDAV 危险名与有界 PROPFIND | (1) PUT `.bat/.cmd/.ps1/.exe/.msi/.reg`；(2) MKCOL `foo.{645FF040-5081-101B-9F08-00AA002F954E}`；(3) 超过上限时 `PROPFIND` 有界返回 | (1)(2) 返回 HTTP 403；(3) 最多扫描 `MAX_PROPFIND_ENTRIES` 条 |
| `diagnostics.py` 脱敏边界 | `order_GVMUS...`、`id_GVM-MB-...`、`GVMCN..._retry` | 100% 替换为 `[REDACTED_ORDER_ID]` / `[REDACTED_LICENSE_ID]` |
| `validate_download_url` 鉴权参数 | (1) 合法 `?lid=...&exp=...&sig=...`；(2) 非白名单 query `?next=https://evil`；(3) 重复键或 `#frag` | (1) 放行；(2)(3) 报 `invalid_download_url` |
| 全量回归与 CI | macOS 全量 `unittest` + Windows Server 2022 CI + `check_commercial_isolation.py` + `check_opensource_redline.sh` | 0 失败 / 0 红线命中 |
