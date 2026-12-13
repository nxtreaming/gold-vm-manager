# PLAN_010: 底座高优先级体验止血与无头轻量运行改造（G01 / G06 / G12 / G07）

- **版本**：v1.0（待独立方案审查）
- **日期**：2026-12-13
- **主干基线**：`origin/main` @ `1aa6488`（`v1.7.17` + README 更新）
- **开发分支**：`feat/p0-ux-headless`（独立 worktree `/Users/mima0000/project2026/cc/gvm-wt-p0-ux-headless`）
- **目标**：在不弱化任何现有安全边界的前提下，一次闭环解决开源底座最影响首次可用性与日常资源占用的四项高优先级缺口：**G01（配置兼容性与无值定位诊断）**、**G06（镜像下载前空间预检与安全断点续传）**、**G12（一句话脱敏故障摘要预览）**、**G07（Debian 纯 CLI 无头轻量模式）**。

---

## 1. 背景、目标与非目标

### 1.1 背景
1. **G01（配置导入诊断盲区）**：`vpn_config.py` 出于防秘密回显考虑只抛固定常量文案 `VPNConfigurationError`，且 `manager.py:604-608` 与 `static/preinstall.js:501-505` 进一步吞掉全部细节返回单一笼统错误；同时 `_plan_chain` 中的 `_anytls_static` 早于 `_node` 端口检查执行，多处错误仅报首错，且 `>16` 节点配置整份拒收，用户无法定位原因（对应 Issue #6 等真实挫折）。
2. **G06（安装下载重传与满盘）**：`debian_builder.ensure_debian_base_image` 已有源回退与 60s 慢速切换，但每次均通过 `tempfile.mkstemp` 从零下载（不支持 HTTP `Range` 断点续传），且下载与构建启动前未校验宿主机可用磁盘空间，慢网中断重头再来或下满才报写入错误。
3. **G12（脱敏诊断难一眼看懂）**：`diagnostics.py` 已支持导出脱敏 ZIP 包，但弹窗缺少面向用户的“失败阶段 + 一句话结论 + 一键复制无敏感摘要”，用户仍需把 ZIP 发给作者人工拆包排查。
4. **G07（无头轻量模式缺失）**：`debian_launcher.py` 每次启动 Debian VM 均无条件拉起 `Xtigervnc :1`、`openbox`、`tint2`、`fcitx5` 与 `claude-desktop --no-sandbox --disable-gpu`，即使仅跑纯 CLI / 后台自动化任务也会白白消耗内存电量并增加无沙箱 Electron 常驻攻击面。

### 1.2 非目标（保持红线）
- **绝不**在任何错误提示、诊断接口或摘要文本中回显用户输入的密码、UUID、服务器 IP/域名、node `name`、YAML 原文或本机文件路径。
- **绝不**放开 YAML 锚点（`&`）、别名（`*`）、合并键（`<<`）、标签（`!`）、重复键、`proxy-providers`/`rule-providers`/`script`/`listeners`、私网/保留 IP、53 端口、`disable-sni: true`、`vmess`/`wireguard` 未审协议，也不放宽最终入库 `MAX_NODES = 16` 上限。
- **绝不**改动 `vpn_store` 沿用已有 VM 节点（`input_mode == 'vm'`）的统一错误语义（`test_manager.py:902-932`）。
- **绝不**改动 `packet_policy.py`、`debian_policy.py` 二层网络硬围栏及现有共享目录安全约束。

---

## 2. 总体架构与模块职责

### 2.1 G01：配置无值定位诊断、阶段纠偏与超限子集选择

#### A. 结构化无值诊断模型（`vpn_config.py`、`safe_yaml.py`）
1. **错误数据结构**：新增 `VPNValidationIssue`（普通不可变 `dict` 结构，序列化后仅含以下白名单键）：
   - `code: str`：稳定机器枚举码（正则 `^[a-z0-9_]{1,64}$`），例如：
     - YAML 解析类：`yaml_empty_or_too_large`、`yaml_multiple_documents`、`yaml_anchor_or_alias`、`yaml_merge_key`、`yaml_duplicate_key`、`yaml_tag_rejected`、`yaml_non_string_key`、`yaml_float_or_date_rejected`、`yaml_structural_limit`、`yaml_syntax_error`
     - 结构/顶层类：`unsupported_root_key`、`invalid_root_type`、`relay_group_unsupported`、`node_count_empty`、`node_count_exceeded`、`forbidden_directive`
     - 节点字段类：`unsupported_proxy_type`、`unsupported_proxy_option`、`invalid_port_type`、`invalid_port_range`、`invalid_port_53`、`invalid_server`、`domain_resolve_required`、`hostname_resolve_failed`、`empty_or_invalid_password`、`invalid_uuid`、`invalid_ss_cipher`、`invalid_boolean`、`insecure_sni_disabled`、`invalid_alpn`、`invalid_fingerprint`、`invalid_reality_opts`、`invalid_obfs`、`invalid_anytls_session`、`dialer_proxy_empty`、`dialer_proxy_reserved`、`dialer_proxy_missing_target`、`dialer_proxy_duplicate_target`、`dialer_proxy_self_or_loop`、`dialer_proxy_chain_too_long`、`dialer_proxy_invalid_upstream_type`、`chain_only_requires_dialer`、`udp_chain_unsupported`、`udp_chain_anytls_upstream`、`entry_exit_endpoint_collision`
   - `node_index: int | None`：1-based 节点序号（顶层/语法错误时为 `None`）。
   - `key_path: str`：严格受限的无值路径（正则 `^[A-Za-z0-9_.\[\]-]{1,96}$`，如 `proxies[2].port`、`proxies[1].dialer-proxy`、`root`、`yaml`），**永不包含节点 `name` 或用户输入字段名以外的自由文本**；未知字段场景仅报 `proxies[2]` + `code='unsupported_proxy_option'`，不回显未知键本身，防止把意外写入密钥位置的键名泄露出去。
   - `line: int | None`：仅当 YAML 词法/结构阶段可安全定位时提供 1-based 行号，**绝不附带行文本**。
2. **双解析器同步安全报错**：
   - `safe_yaml.py`：`SafeYAMLError(ValueError)` 新增可选字段 `code: str = 'yaml_syntax_error'` 与 `line: int | None = None`（由现有词法/缩进扫描器直接记录行号）。
   - `vpn_config._RUBY_YAML`：在 `rescue` 中仅向标准错误输出严格受控的两段短标记 `<code>:<line_or_0>`（其中 `code` 为固定词 `size|documents|limit|alias|anchor|tag|duplicate|key|type|syntax`），Python 侧正则白名单匹配映射为 `VPNValidationIssue`，其余一律回落到 `yaml_syntax_error`；**绝不让 Ruby 异常原话跨越子进程边界**。
3. **阶段序调整与多错误聚合**：
   - `VPNConfigurationError(ValueError)` 新增可选关键字参数 `issues: tuple[dict, ...] = ()`，`str(exc)` 保持原有固定常量英文文案以 100% 兼容既有单测。
   - 当 `_safe_yaml` 与 `_reject_directives` 通过且 `raw_nodes` 为非空列表时：
     - **节点数 `> MAX_NODES (16)`**：记录 `node_count_exceeded`（附结构化计数 `found_count`），同时仍可走只读预检模式列出各节点兼容状态供子集勾选。
     - **静态多错误收集（最多 `MAX_ISSUES = 32` 条）**：对每个节点先执行通用基础字段检查（`type` 白名单 → 未知键检查 → `server` 格式 / 端口整数与范围 → `tls`/`sni`/`skip-cert-verify`/`disable-sni` → 协议凭据与静态选项 → `dialer-proxy` 静态与 DAG 校验），**单节点报错不中止后续节点**；仅在全部静态校验无误且未传 `inspect_only` 时，才进入需 DNS 的 `_endpoint` 解析与 `_guest_policy` 生成。
     - 由此彻底消除“Sample 08 端口错误被 `_anytls_static` 抢报成文本错误”的误导，且一次展示所有静态错误。

#### B. `>16` 节点子集导入与只读预检接口（`vpn_config.py`、`vpn_store.py`、`manager.py`）
1. **安全前提**：
   - `MAX_NODES = 16` 永不放宽；`selected_indices` 仅在 `yaml` / `yaml_path` 模式下受支持，要求为 `1..128` 范围内的去重正整数列表且 `1 <= len <= 16`。
   - 新增 `vpn_config.inspect_submission(payload)`（只读，不解析 DNS、不写票据、不连网）：支持 `yaml` / `yaml_path` / `fields`，上限 `MAX_INSPECT_NODES = 128`，返回：
     - `ok: bool`（当无任何错误且 `1 <= node_count <= 16` 时为 `True`）
     - `node_count: int`、`max_nodes: int`、`over_limit: bool`
     - `nodes: list[dict]`：每项仅含 `{index: int, type: str | None, supported: bool, dialer_index: int | None, issues: list[dict]}`——**绝不返回 `name`、`server`、`port`、`password`、`uuid`、`sni` 等任何原始输入值**。
     - `issues: list[dict]`：全局与逐节点诊断列表（最多 32 条）。
2. **裁剪校验**：
   - `store_submission` 与 `manager.validate_vpn` 新增可选 `selected_indices`（在校验提交结构白名单内显式允许）。选中后将对应 1-based 节点抽取为有序子集（`<= 16`），对子集完整执行 `parse_submission`；若所选节点包含 `dialer-proxy` 而其目标节点不在 `selected_indices` 中，精确报 `dialer_proxy_missing_target` 提示补选上游节点。
3. **API 与前端**：
   - 新增路由 `POST /api/preinstall/vpn/inspect`（仅本机受信任 Token + 同源校验，走 `validate_vpn` 同等安全护栏）。
   - `manager.validate_vpn` 对 `input_mode != 'vm'` 的 `VPNConfigurationError` / `VPNStoreError` 在 `AppError` 扩展 `issues`（白名单字段数组）与 `over_limit: bool`，仍保持 `code='vpn_validation_failed'`；对 `input_mode == 'vm'` 保持原样单一固定错误，绝不增设任何细分信息。
   - `static/debian.js` 与 `static/preinstall.js`：
     - 在 YAML 区域增加**支持协议与限制兼容矩阵**；
     - 校验失败时保留「节点校验失败」主标题并通过**本地白名单翻译字典**逐条渲染 `issues`（如「第 2 个节点 · `port`：端口必须是 1–65535 的整数」），绝不直接拼接未经校验的服务端字符串；
     - 当遇到 `over_limit: true` 时调用 `/api/preinstall/vpn/inspect` 展示节点序号勾选列表（如 `节点 #1 [anytls] ✅` / `节点 #4 [vmess] ❌ 不支持的协议`，自动按 `dialer_index` 联动提示上游依赖），用户勾选 `1..16` 个后提交 `selected_indices` 完成校验与绑定。

---

### 2.2 G06：镜像下载前磁盘预检、安全断点续传与缓存自救

#### A. 下载前可用空间预检（`debian_builder.py`）
1. 在 `ensure_debian_base_image`（以及 `ensure_debian_base_tar` 与 `build_golden_template` 入口）执行任何大文件下载或磁盘克隆前，调用 `shutil.disk_usage` 检查 `cache_dir` / `debian_root` 所在卷可用字节数：
   - 下载阶段最小要求：`remaining_to_download + 512 MiB`（`512 * 1024 * 1024`）；
   - 完整母镜像构建最小要求：`6 GiB`（覆盖镜像解压、rootfs 扩盘与安装缓存余量）。
   - 不足时立即抛出明确错误码 `insufficient_disk_space`（携带所需 GiB 与当前可用 GiB 数值，不泄露用户名路径），触发诊断事件 `stage='error', error_code='insufficient_disk_space'`。

#### B. 跨中断持久化的 HTTP Range 断点续传（`debian_artifacts.py`、`debian_builder.py`）
1. **受控临时缓存文件**：
   - 弃用每次生成随机路径的 `mkstemp`，改为在 `cache_dir` 下使用确定性安全路径：`.{artifact.key}.part` 与 `{artifact.key}.part.json`（均在创建与每次打开前校验 `not is_reparse_or_symlink`、`S_ISREG`、`st_nlink == 1`、当前 UID/Windows 属主权限 `0600`）。
   - 元数据 JSON（受控字段）：`{'version': 1, 'artifact_key': str, 'source_key': str, 'url': str, 'expected_size': int, 'expected_digest': str, 'etag': str | None, 'last_modified': str | None, 'bytes_downloaded': int}`。
2. **Range 协商与防混拼红线**：
   - 仅当本地 `.part` 存在且大小 `0 < existing < candidate.size_bytes`、元数据文件校验合法且 `url == candidate.url`、`expected_size == candidate.size_bytes`、`expected_digest == candidate.digest` 时，通过扩展后的 `debian_artifacts.pinned_urlopen(..., extra_headers={'Range': f'bytes={existing}-'})` 发起续传：
     - 响应 `206 Partial Content`：校验响应头 `Content-Range` 精确匹配 `^bytes <existing>-(\d+)/(\d+)$`（末字节与总大小合法），且若本地记录了强 `etag` 或 `last_modified` 则要求一致（弱/缺失 ETag 时至少保证 `last_modified` 与总大小一致，否则拒绝拼接并安全归零重下）。
     - 响应 `200 OK` 或 `416 Range Not Satisfiable`：不追加，归零截断重新全量写入并更新元数据。
   - **跨源切换零混拼**：从镜像源（如 `ustc`）切换至另一源（如 `official`）时，因为不同源时间戳或镜像包未必完全对齐，必须清空 `.part` 从 `0` 下载，**严禁跨源拼接字节**。
   - **普通断网/取消保留进度，终局校验不放水**：网络超时/中断/用户取消时保留已落盘合法 `.part`（供下次直接续传，进度文案展示「已从 X MiB 断点续传」）；下载达到 `candidate.size_bytes` 后**仍从头到尾全量计算文件实际哈希 `hash_file(part_path, artifact.hash_algo)`**，校验严格相等后再原子 `os.replace` 为正式镜像并删除 `.part.json`。
3. **满盘自救清理入口（`debian_builder.py`、`debian_engine.py`、`manager.py`、`static/debian.js`）**：
   - 新增只读统计与受控清理方法 `clear_download_cache(state_dir, *, dry_run=True)`（对应 `POST /api/debian/golden/cache/clear`，请求体仅 `{dry_run: bool}`）：
     - 仅扫描并计算/删除 `cache_dir` 下的 `*.part`、`*.part.json` 与已损坏/未完成的残留临时缓存（绝不触碰已创建的 `vms/`、运行锁目录以及已生效的 `golden/` 母镜像）。
     - 前端在出现 `insufficient_disk_space` 或 `debian_disk_write_failed` 时，于准备面板展示「可释放未完成下载缓存 X MiB（不影响已有虚拟机与已建成模板）」的预览与清理按钮。

---

### 2.3 G12：基于既有白名单的「一句话脱敏故障摘要」
1. **单源数据不变量（`diagnostics.py`）**：
   - 新增纯函数 `build_fault_summary(summary_obj: dict) -> dict`，**唯一输入**为 `export_diagnostics_bundle` 同源构造的脱敏 `summary_obj`（严禁另读未脱敏日志文件）。
   - 返回固定结构：
     ```json
     {
       "status_kind": "build_failed | network_failed | env_missing | disk_low | healthy",
       "failed_stage": "downloading_debian | preflight | ...",
       "error_code": "proxy_not_http_protocol",
       "headline": "准备环境在「下载系统」阶段停止：所填本地端口不是 HTTP 代理（疑似填成了 SOCKS5 端口）。",
       "next_action": "请在代理软件中确认 HTTP/混合端口（如 7897 / 7890）后重试。",
       "copy_text": "GoldVM 脱敏诊断摘要\n版本: ... | 平台: ... | 剩余磁盘: ... GiB\n阶段: ... | 错误码: ...\n结论: ...\n建议: ..."
     }
     ```
   - 新增摘要构建辅助 `collect_redacted_summary_only(...) -> tuple[dict, dict]`（不写磁盘 ZIP、不碰桌面，仅内存组装 `summary_obj` 并生成 `fault_summary`），对应只读路由 `GET /api/diagnostics/summary`；同时 `export_diagnostics_bundle` 的返回值 `public_info` 新增 `fault_summary` 字段。
2. **前端展示（`static/index.html`、`static/diagnostics.js`）**：
   - 打开「导出脱敏诊断日志」弹窗即自动加载并渲染 `fault_summary` 预览区（阶段标签 + 一句话结论 + 建议 + 「复制脱敏摘要」按钮）；默认仅驻留本机，绝不自动外发。

---

### 2.4 G07：Debian 纯 CLI 无头轻量运行模式（Headless Mode）
1. **注册表与 API 契约（`debian_registry.py`、`debian_engine.py`、`manager.py`、`API_CONTRACT.md`）**：
   - `debian-registry.json` 条目新增可选布尔字段 `headless: bool`（缺省 `False`）。`_validate_registry` 严格校验若存在 `headless` 必须是 `bool`。
   - `create_vm` 允许可选布尔 `headless: bool = False`；新增 `POST /api/debian/vms/<name>/headless`（请求体 `{enabled: bool}`，与 `/clipboard` 对称，运行中修改时提示「下次启动生效」）；`action('start')` 允许可选覆盖参数 `headless: bool`（未传则取 `entry.get('headless', False)`）。
   - `debian_engine.state()` 每个 VM 返回新增：`headless_enabled: bool`（已保存默认模式）、`headless_effective: bool | None`（运行态实际启动模式）。
2. **Launcher 与秘密生命周期防泄漏保证（`debian_launcher.py`）**：
   - CLI 新增互斥参数 `--headless` / `--desktop`（默认 `--desktop` 保持 100% 向后兼容）。`debian_engine._spawn_launcher` 探针检测 `--headless` 支持情况并在 `status.json` 写入 `headless: bool`。
   - **客机引导分叉 `_build_guest_boot_script(..., headless: bool = False)`**：
     - 当 `headless=True` 时：
       - **跳过** `Xtigervnc`、`openbox`、`tint2`、`vncconfig`、`fcitx5`（及 `ime_packages` 安装）；
       - **跳过** 启动 `claude-desktop --no-sandbox --disable-gpu`；
       - **保留** 宿主机网络围栏、`mihomo` 启动、代理环境变量、时区同步、共享目录挂载及串口回执；
       - 不写入 `vnc-pass` 秘密文件（`vnc_pass_file = None`）。
   - **关键安全修正（无 VNC 场景下的 `vpn_config_file` 擦除时机）**：
     - 现有 `debian_launcher.py:1886` 仅在 `vnc_ready` 变 `True` 时调用 `_cleanup_stage_secrets`。
     - 当 `headless=True` 时不会探测 VNC；因此在 `headless=True` 下：
       1. 在 `_build_guest_boot_script` 的 `secret_cleanup` 后通过串口输出固定消费回执 `GVM_SECRETS_CONSUMED=<secrets_nonce>`（复用既有 `secrets_nonce` 机制，并把 `vmshare` 与 `qemu-iso-davfs` 两路均对齐支持串口消费回执）；
       2. 主循环检测到 `GVM_SECRETS_CONSUMED=<secrets_nonce>`（或 `vm_ready` 后最长兜底超时如 120s 确认客机已进入运行后）立即调用 `_cleanup_stage_secrets((vpn_config_file,))` 覆写并删除暂存配置文件；进程 `finally` 兜底照旧保留。
   - **禁用桌面动作兜底**：当 `headless_effective is True` 时，调用 `action('open-vnc')` 立即以 `409 headless_mode_no_desktop` 明确拒绝（不返回模糊的 `vnc_not_ready`）。
3. **前端交互（`static/debian.js`）**：
   - VM 卡片顶部信息行展示运行模式（`桌面模式` / `纯 CLI 无头模式` 及待重启生效提示）；操作菜单支持切换「默认使用纯 CLI 无头模式 / 默认使用桌面模式」；无头运行态隐藏或禁用「打开桌面」并在提示中解释原因。

---

## 3. 跨文件改动清单

| 模块 | 改动概要 |
|---|---|
| `safe_yaml.py` | `SafeYAMLError` 增加 `code` 与 `line` 定位（仅行号，不含行原文） |
| `vpn_config.py` | `VPNValidationIssue` 模型、`VPNConfigurationError(issues=...)`、`_RUBY_YAML` 稳定 token:line 输出、静态阶段全量错误聚合、修正 `_anytls_static` 阶段序、`inspect_submission` 与子集索引校验 |
| `vpn_store.py` | 支持 `selected_indices` 子集裁剪传递与 `store_submission` 结构化错误透传 |
| `manager.py` | 新增 `/api/preinstall/vpn/inspect`、`/api/diagnostics/summary`、`/api/debian/golden/cache/clear`、`/api/debian/vms/<name>/headless`；`validate_vpn` 对非 `vm` 模式透传白名单 `issues` 与 `over_limit` |
| `debian_artifacts.py` | `pinned_urlopen` 支持受控 `extra_headers`（`Range`）并返回状态码/响应头供断点续传核验 |
| `debian_builder.py` | 下载/构建前 `shutil.disk_usage` 硬预检、安全 `.part` + `.part.json` 同源 Range 断点续传（禁跨源混拼，全量哈希终验）、`clear_download_cache` |
| `diagnostics.py` | `build_fault_summary` 与 `collect_redacted_summary_only` 单源脱敏摘要推导 |
| `debian_registry.py` | 注册表校验并持久化 `headless: bool`，新增 `set_debian_headless` |
| `debian_launcher.py` | `--headless`/`--desktop` 参数、无头引导脚本（无 GUI/Electron）、串口消费秘密回执清理 `vpn_config_file` |
| `debian_engine.py` | `create_vm`/`action('start')`/新方法 `set_headless` 接入，无头态拒绝 `open-vnc`，`state()` 暴露 `headless_enabled`/`headless_effective`、`clear_download_cache` |
| `static/debian.js`, `static/preinstall.js`, `static/diagnostics.js`, `static/index.html`, `static/style.css`, `API_CONTRACT.md` | 兼容矩阵、逐条无值报错、>16 节点序号勾选、磁盘清理预览、一句话摘要卡、无头模式开关与文档同步 |

---

## 4. 安全边界、异常兜底与回滚策略

1. **防回显与防 XSS**：所有后端 `issues` 与 `fault_summary` 仅包含受控枚举码/整数/白名单键路径；前端一律经本地字典映射 + `textContent` 渲染。
2. **断点续传防混包**：必须同时满足 URL 一致 + `Content-Range` 精确匹配 + ETag/Last-Modified 兼容，且最终全量重算哈希等于 `candidate.digest`；任意不一致自动丢弃 `.part` 从零重下。
3. **无头模式秘密零残留**：即使不启动 VNC，也必须由串口消费回执 + `finally` 双重擦除暂存代理配置。
4. **回滚策略**：全部改动位于独立特性分支 `feat/p0-ux-headless`；所有新增字段在注册表与 API 中均为向后兼容可选字段（缺省值行为与 `v1.7.17` 完全一致），若需回滚只需切回 `origin/main`，既有已创建的 VM 配置与磁盘镜像无需迁移即可继续启动。

---

## 5. 验收测试矩阵

1. **G01（`tests/test_vpn_config.py`, `tests/test_vpn_store.py`, `tests/test_manager.py`, `tests/test_preinstall_ui.js`, `tests/test_debian_ui_regressions.js`）**：
   - 复现原 12 组场景：第 2/3 项端口错分别返回 `proxies[2].port` / `proxies[3].port`；Sample 08 一次返回 3 条独立错误（端口 + 空密码 + 引用缺失）；重复键返回 `yaml_duplicate_key` 及安全行号；
   - `>16` 节点（如 17 节点及含不支持协议）返回 `over_limit=True` 与 `inspect` 无敏感列表；勾选 1–16 个节点可成功裁剪入库，漏选 `dialer-proxy` 上游时精确报错；
   - 严苛反向安全断言：注入密钥/密码/真实 IP/节点 `name` / XSS payload 绝不出现在任何 `issues`、HTTP 响应或 DOM 中；`_reuse_vpn` 仍保持单一错误文本。
2. **G06（`tests/test_debian_builder_and_launcher.py`, `tests/test_debian_engine.py`）**：
   - 模拟低磁盘空间在发起网络请求前即精确阻断 `insufficient_disk_space`；
   - 本地 stub HTTPS 服务器测试 `206 Partial Content` Range 续传、服务器返回 `200` 回退全量、ETag 变化强制归零重下、跨镜像源切换不混拼、最终哈希错拒收并清理、`clear_download_cache(dry_run=True/False)` 不触及 `vms/` 与 `golden/`。
3. **G12（`tests/test_diagnostics.py`, `tests/test_diagnostics_ui.js`）**：
   - 覆盖构建失败、代理错配、满盘、正常态摘要生成；验证注入假账号/路径/代理串在 `fault_summary.copy_text` 中零泄露；验证 `GET /api/diagnostics/summary` 不写磁盘且不触发桌面权限弹窗。
4. **G07（`tests/test_debian_builder_and_launcher.py`, `tests/test_debian_engine.py`, `tests/test_debian_ui_regressions.js`）**：
   - 校验 `headless=True` 生成的 guest boot script 不含 `Xtigervnc`/`openbox`/`tint2`/`fcitx5`/`claude-desktop`；
   - 校验无头态收到 `GVM_SECRETS_CONSUMED` 串口回执后即刻覆写擦除 `vpn-config.yaml`，且状态转 `running` 不等 `vnc_ready`；
   - 校验运行态无头 VM 调用 `open-vnc` 返回 `409 headless_mode_no_desktop`；缺省 `headless=False` 与原有行为逐字节对齐。
5. **全量基线与商业隔离校验**：跑通全部 Python `unittest`、Node JS 测试、以及闭源隔离扫描（零命中）。
