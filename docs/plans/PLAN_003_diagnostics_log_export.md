# PLAN_003（v2.1）：开源底座一键导出脱敏诊断日志与结构化下载排错方案（macOS + Windows x64）

- **版本目标**：`v1.7.13`（Build `28`）
- **开发分支**：`feat/diagnostics-log-export`（基于最新 `origin/main` `8e3d4ce` / `v1.7.12`）
- **覆盖平台**：macOS 14.0+（Apple Silicon WKWebView）与 Windows 10/11 x64（.NET 8 WebView2）
- **版本修订记录**：v2.1 吸收第 2 轮复审全部 R1–R5、P2-a~P2-l 与 Nit-1~5（含顺延 `v1.7.13`/Build `28`、锚定线性正则防 ReDoS、转义 JSON/CLI 参数/截断 PEM 状态机、`configure_sink(state_dir)`、`_report_progress` 补齐 `apt_mirror`/`proxy_port_configured` 与 `capabilities.host_platform`）。

---

## 一、背景与痛点

用户反馈在「准备 Debian 运行环境 / 构建母镜像 / 下载恢复镜像 / 预装客体软件 / 升级可选扩展」环节出现下载错误时，当前存在三处排障短板：
1. **无一键导出入口**：现有日志分散在私有目录（macOS `~/Library/Application Support/GoldVMManager/`、Windows `%LOCALAPPDATA%\GoldVMManager\`），普通用户难以定位；
2. **下载排错信息不足**：各下载与网络预检环节未结构化记录**预检结果（Fake-IP/代理端口不可达）、镜像源尝试/回退链路、HTTP 状态码、TLS/Schannel 预热、读流阶段字节与耗时、SHA-256 校验结果与丢包统计**；
3. **直接发原始目录有隐私与安全风险**：状态目录内包含 `server.json`（本地 API Bearer token）、`vpn/`（Clash 节点配置与凭据）、`config.json`（用户共享目录路径）等敏感文件，绝不能整目录打包外发。

**已知局限（本版本范围外）**：当 `controller` 进程本身启动失败时，Web UI 无法调用本地 HTTP API 导出日志；后续可在 `bootstrap.py` 增加离线 CLI 导出入口（复用同一 `diagnostics.py`）。

**跨端壳层安全边界**：Windows `windows/GoldVMManager/Program.cs` 中 `core.DownloadStarting => args.Cancel = true` 与 `--no-proxy-server` **保持零改动**；macOS `WKWebView` 同样不开放任意浏览器下载。导出全程由本地受控后端安全写入本地 ZIP 并通过原生系统 API 高亮定位（Reveal）。

---

## 二、总体架构与精确实现设计

### 2.1 新增核心模块：`diagnostics.py`（仅依赖 Python 标准库与 `platform_compat`）

> **模块依赖约束（防循环导入）**：`diagnostics.py` 位于底层工具层，**只能导入 Python 标准库与 `platform_compat`**，严禁反向导入 `manager`、`debian_engine`、`debian_artifacts`、`debian_builder` 或 `host_artifacts`；需通过 `install_app.py` 依赖闭包检查。

#### (A) 结构化下载诊断日志（`STATE_DIR/logs/download-diagnostics.jsonl`）
- **跨进程锁与写入安全（关闭 P1-1）**：
  - 写入方涵盖 `manager.py` 主进程、`debian_builder.py` 子进程、`oneclick.py`/`lifecycle.py` worker 子进程；
  - 所有写入与轮转统一由 `pcompat.file_lock(logs_dir / '.download-diagnostics.lock', blocking=False)` 保护（拿不到锁或遇任何 IO 异常立即静默放弃本条记录并仅向 `stderr` 输出异常类名，**绝不阻塞或中断正常下载主流程**）；
  - 写入前校验 `STATE_DIR`、`logs_dir` 及目标文件非符号链接/重解析点（`pcompat.is_reparse_or_symlink`）；
  - 使用 `pcompat.open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)` 并在 Windows 对日志目录/文件调用 `pcompat.harden_private_path`，单条完整 JSON 行通过一次 `os.write` 写入；导出读取端自动容忍并跳过任何损坏 JSON 行。
- **体积轮转与防刷屏**：
  - 单文件上限 **`1 MiB`**（`1_048_576` 字节），持跨进程文件锁期间若 `fstat().st_size >= 1 MiB` 则原子 `os.replace` 轮转至 `download-diagnostics.jsonl.1`（最多保留 1 个历史文件，总占用 <= `2 MiB`）。
- **Schema v1（严格结构化，绝不落盘自由异常文本，关闭 P1-2）**：
  - 严禁调用 `str(exc)` 写入标准库/第三方异常原文；错误诊断完全使用受控枚举/整数/类名字段：
  ```json
  {
    "schema": 1,
    "ts": "2026-12-08T07:40:00Z",
    "component": "debian_image|mihomo|gvproxy|podman_installer|ipsw|tart|tart_guest_agent|guest_app|addon_bridge|golden_build",
    "stage": "preflight|start|cache_hit|mirror_try|mirror_fallback|tls_warm_retry|success|cancelled|error",
    "mirror_key": "official|ustc|...|null",
    "artifact_key": "debian-13-arm64|mihomo-linux-arm64|gvproxy-windows|podman-installer|ipsw|addon-tarball|null",
    "url_host": "mirrors.ustc.edu.cn",
    "url_route": "debian_cloud_image|github_release|apple_cdn|addon_download|custom",
    "proxy_configured": true,
    "proxy_port": 7890,
    "http_status": 502,
    "redirect_count": 1,
    "error_code": "debian_mirror_slow",
    "exc_type": "TimeoutError",
    "errno": 60,
    "ssl_verify_code": 20,
    "bytes_downloaded": 1048576,
    "expected_bytes": 173256704,
    "duration_ms": 15230,
    "sha256_matched": false
  }
  ```
  - `mirror_key` 校验动态取自允许键集合，不写死硬编码列表；
  - 对固定制品只记录 `artifact_key` + `url_host` + 固定 `url_route` 标签（关闭 Nit-4 与订单号路径泄露风险），若提供 `raw_url` 则经 `sanitize_url()` 仅提取主机名与受控路由（强制剥离 `userinfo`、订单号路径段、`?query` 与 `#fragment`）；
  - `golden_build_cancelled` / 用户取消一律记录 `stage="cancelled"`，不计入 `error`。

#### (B) 统一强脱敏引擎 `redact_text(text: str, *, home_dir: Path | None = None, username: str | None = None) -> str`（关闭 P0-1、P2-1、P2-3、P2-5）
按严格顺序执行（防 ReDoS 与跨行凭据遗漏）：
1. **跨行 PEM 私钥块脱敏（必须在分行前执行）**：
   - `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----` → `[REDACTED_PRIVATE_KEY]`；
2. **逐行预处理与单行长度硬上限（防 P2-5 平方级回溯与二进制污染）**：
   - 先剥离 ANSI 转义序列（`\x1b\[[0-9;?]*[ -/]*[@-~]`）与除 `\t` 外的控制字符；
   - 单行超过 **4 KiB**（`4096` 字符）先截断为前 4096 字符并追加 ` [TRUNCATED_LINE]`，再进入正则脱敏；
3. **路径与用户名脱敏（关闭 P2-1）**：
   - 替换当前进程 `HOME`（含 `resolve()` 真实路径、正斜杠 `/`、单反斜杠 `\`、JSON 双反斜杠 `\\` 与 URL 编码形态）为 `~`；
   - 通用用户目录正则（终止符为路径分隔符而非空白，支持含空格用户名、非 C 盘、8.3 短名 `ZHANGS~1`、`file:///`、JSON `\\`）：
     - `(?i)(?:file:///)?(?:[A-Z]:(?:\\\\|\\|/)|\\\\\\\\[^\\/\s"']+\\\\[^\\/\s"']+\\\\)(?:Users|Documents and Settings)(?:\\\\|\\|/)[^\\/\r\n"'` + "`" + `,;}\]]+` → `~`；
     - `/(?:Users|home)/[^/\r\n"'` + "`" + `,;}\]]+` → `~`；
     - `/Volumes/[^/\r\n"'` + "`" + `,;}\]]+` → `/Volumes/[REDACTED_VOLUME]`；
   - 若当前系统用户名 `username`（长度 >= 3 且非通用词如 `root`/`admin`/`user`）单独出现，使用边界匹配字面量替换为 `[USER]`；
4. **代理分享链接与订阅 URL 脱敏**：
   - 代理分享 scheme 整段替换：`(?i)\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|tuic|wireguard)://[^\s"'<>\]}]+` → `[REDACTED_PROXY_URI]`；
   - 任意 URL 的 `userinfo@` 替换：`://[^/\s@"']+?@` → `://[REDACTED]@`；
   - 任意 URL 的 `?query` / `#fragment` 替换（非回溯线性字符集）：`(https?://[^\s"'<>?#]+)[?#][^\s"'<>]+` → `\1?[REDACTED_QUERY]`；
   - 已知订阅路径令牌形态：`(?i)(https?://[^\s"'<>?#]+/(?:sub|link|subscribe|api/order)/)[^\s"'<>/?#]+` → `\1[REDACTED_PATH_TOKEN]`；
5. **凭据键值对脱敏（全面覆盖 JSON、YAML、引号值、下划线前缀、Clash 字段，关闭 P0-1）**：
   - `Bearer\s+[A-Za-z0-9._~+/=-]{8,}` → `Bearer [REDACTED]`；
   - `(?i)\b(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:\s*[^\r\n]+` → `<Header>: [REDACTED]`；
   - 键名匹配（支持可选引号 + 任意前缀单词/连字符 + 全量敏感关键词 + 三分支值：双引号串 / 单引号串 / 裸值）：
     ```python
     r'''(?i)(["']?[\w.-]*(?:token|secret|passw(?:or)?d|passwd|api[_-]?key|private[_-]?key|pre[_-]?shared[_-]?key|psk|uuid|auth(?:[_-]?str)?|sig(?:nature)?|hmac|cookie|credential)[\w.-]*["']?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s&"'`,;}\]]+)'''
     ```
     统一替换为 `\1[REDACTED]`；
   - 订单号形态（`GVM(?:US|CN)\d{13}[0-9A-Fa-f]{8}`）→ `[REDACTED_ORDER_ID]`；
   - 已知云/API 密钥前缀（`sk-ant-...`、`sk-...`、`gh[pousr]_...`、`AIza...`、`glpat-...`、`npm_...`、`hf_...`）→ `[REDACTED_SECRET]`；
   - 44 字符 WireGuard/高熵独立 Token 兜底：对独立出现且长度 >= 36 的 base64url/base64 串（非已知 64 位纯 hex SHA-256 摘要且非标准 UUID/日期/路径）替换为 `[REDACTED_HIGH_ENTROPY]`；
6. **电子邮箱脱敏（防 ReDoS）**：
   - 使用限定长度非回溯字符集 `[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}` → `[EMAIL_REDACTED]`。

#### (C) 严格白名单脱敏诊断包导出 `export_diagnostics_bundle(...)`（关闭 P0-3、P0-4、P1-3、P1-4、P1-7、P1-8、P2-2、P2-3、P2-4、P2-6、P2-7）

1. **安全文件读取器 `_read_tail_safe` / `_read_head_tail_safe`（关闭 P2-3、P2-4）**：
   - 通过 `pcompat.open_nofollow(path, flags)` 打开（POSIX 带 `O_RDONLY | O_NONBLOCK`，防 FIFO 挂起）；
   - 对打开后的 `fd` 执行 `os.fstat(fd)`：严格断言 `stat.S_ISREG(st.st_mode)`、`st.st_nlink == 1`（防硬链接指向 `server.json`）且属主为当前用户（POSIX `st.st_uid == os.getuid()`）；
   - 仅从该 `fd` 读取；若从文件尾部截断读取（`offset > 0`），**强制丢弃第一条不完整行**（避免键名被截断留下裸凭据值），使用 `decode('utf-8', errors='replace')`，**先脱敏再按字节二次截断**。
2. **严格白名单采集内容与按类别配额（关闭 P0-3、P1-3、P1-4、P1-8、P2-2）**：
   - `README.txt`：中英文说明（包含文件清单、已排除项、提示「本文件由程序自动脱敏，但仍请在发送前自行打开检查，只发送这一个 ZIP，不要发送整个文件夹」、说明桌面同步至 iCloud/OneDrive 提示与删除方式）；
   - `summary.json`（**明令禁止调用 `platform.node()` / `socket.gethostname()` / `platform.uname()` 防主机名泄露**）：
     - `schema_version: 1`、`app_version`、`exported_at_utc`、`platform`（`darwin`/`win32`）、`os_version`、`arch`、`python_version`、`disk_free_gib`、`cpu_count`、`memory_gib`；
     - **网络/代理诊断布尔态（关闭 P1-3）**：
       - `system_proxy_configured: bool`（基于 `urllib.request.getproxies()` 是否非空，绝不输出代理值）；
       - `dns_fake_ip_suspected: bool | None`（对固定域名 `deb.debian.org` 检查是否解析为非公网/Fake-IP，带超时保护不阻塞）；
       - `last_golden_proxy_port_configured: bool | None`；
     - **母镜像构建最终状态与丢包统计（关闭 P1-4）**：从 `debian/golden-build.json` 读取白名单结构字段：`phase`、`error`、`progress`、`apt_mirror`、`proxy_port_configured`、`packet_stats_counters`（纯整数字典）；
     - `debian_readiness`：各组件布尔就绪态（`engine_ready`、`golden_ready`、`mihomo_ready`、`gvproxy_ready`、`qemu_ready`）；
     - `recent_download_errors`：来自 `download-diagnostics.jsonl` 最近 10 条 `stage in ("error", "mirror_fallback", "preflight")` 的脱敏结构化摘要；
     - `entries_truncated: dict[str, bool]`（按条目精确记录是否发生截断，关闭 P2-11）；
   - `download-diagnostics.jsonl`：合并 `.1` 与当前文件末尾，总上限 **512 KiB**，逐行校验 JSON 并脱敏；
   - `events.jsonl`（关闭 P2-2）：读取最近 **300 行**（上限 **256 KiB**），保留真实字段 **`time`、`action`、`level`、`message`**，对 `vm` 字段做稳定匿名化（`vm_<sha256[:8]>`），`message` 经 `redact_text`；
   - `controller.log`：读取末尾 **256 KiB**，经 `redact_text`；
   - `logs/` 分类配额白名单（关闭 P0-3、P1-8）：
     - **必收类（母镜像构建日志，默认包含）**：
       - 最近一次构建的 4 类日志（按 mtime 选最近构建，单文件采用 **首部 16 KiB + 尾部 240 KiB = 256 KiB** 截断，确保开头的镜像源/环境信息与末尾报错都在）：
         1. `^debian-golden-[0-9A-Za-z_-]{1,24}-build\.log$`
         2. `^debian-golden-[0-9A-Za-z_-]{1,24}-serial\.log$`
         3. `^debian-golden-[0-9A-Za-z_-]{1,24}-gvproxy\.log$`
         4. `^debian-golden-[0-9a-f]{8}-[0-9a-f]{6}\.log$`（builder 进程 stderr）
     - **可选类（VM 运行期 launcher 日志，默认关闭 `include_runtime_logs=False`）**：
       - 仅当用户显式传 `include_runtime_logs: true` 时收集最近 2 个 `^debian-[0-9a-f]{8}-\d{8}-\d{6}-[0-9a-f]{6}\.log$`（单文件末尾 128 KiB，经强脱敏），**不收集**外部不可审计的 macOS 第三方 `launcher.py` 日志。
   - **硬性排除**：`server.json`、`server.lock`、`vpn/`、`config.json`、`github-star.json`、`addon-*.json`、`*.gvmlic`、所有 VM 磁盘/共享目录/ISO。
3. **内存组包、总预算与跨平台安全落盘（关闭 P0-4、P1-7、P2-6、P2-7）**：
   - 全流程受总耗时预算（10 秒）与未压缩字节硬上限 **3 MiB** 约束；
   - 先在内存中通过 `io.BytesIO` + `zipfile.ZipFile(..., ZIP_DEFLATED)` 组装完整 ZIP（成员名仅扁平文件或 `logs/<basename>`，固定 `date_time=(2026,1,1,0,0,0)`、`external_attr=0o600 << 16`，零 uid/注释元数据）；
   - **分平台安全目标路径解析与回退（关闭 P0-4、P1-7、P2-6）**：
     - 独立私有回退目录位于 `STATE_DIR` **之外**：
       - macOS：`~/Library/Application Support/GoldVMManager-Diagnostics/`（`0700`）
       - Windows：`%LOCALAPPDATA%\GoldVMManager-Diagnostics\`（`harden_private_path`）
       - 私有目录内仅保留最近 **5** 个历史导出包，自动清理更旧导出文件，且**绝对与 `server.json` / `vpn/` 物理隔离**！
     - 当 `destination == "desktop"` 时：
       - **Windows**：通过 `platform_compat` 新增 `windows_desktop_dir()`（调用 `shell32.SHGetKnownFolderPath(FOLDERID_Desktop)` 兼容 OneDrive KFM 重定向），并新增 `verify_windows_owner_sid_only(path)`（仅校验 Owner SID 属于当前用户或 `BUILTIN\Administrators` 提权创建场景，**不要求** `SE_DACL_PROTECTED`，**绝不对桌面文件调用 `harden_private_path`**！）；同时单独检查父目录链非重解析点；
       - **macOS**：校验 `HOME / "Desktop"` 存在、非 symlink、属主为当前用户；**若创建文件时触发 TCC 拒绝（`EPERM`/`EACCES`）或其他 `OSError`，平滑自动回退至独立私有目录 `GoldVMManager-Diagnostics/`**，并把 `saved_location` 置为 `"private"` 与 `fallback_reason` 告知前端；
     - 独占写入：`pcompat.open_nofollow(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)`（4 位 hex 冲突时最多重试 5 次），一次性写入完整内存 ZIP 字节并 `fsync`；若中途写入异常，校验 `(st_dev, st_ino)` 后安全删除残留文件；
     - 内存注册 `export_id`（32 hex）→ `(path, st_dev, st_ino, size_bytes)`（LRU 上限 10 条）。

---

### 2.2 精确下载与预检埋点清单（关闭 P0-2）

| 层级 | 模块与真实函数 | 埋点事件与字段 |
| --- | --- | --- |
| **网络预检层** | `debian_builder._preflight_build_network`、`_preflight_proxy_port`、丢包异常判定（`drop.non_public_ip >= 5`） | `component="golden_build"`, `stage="preflight"` / `"error"`, `error_code`（`fake_ip_dns_detected` / `invalid_proxy_port` / `proxy_unreachable` / `packet_drop_non_public_ip`）, `proxy_configured`, `proxy_port` |
| **建连与 TLS 层** | `debian_artifacts.pinned_urlopen`、`_WindowsAutoRootHTTPSHandler.https_open`（Schannel 根证书预热重试） | `stage="tls_warm_retry"` / `"error"`, `url_host`, `http_status`, `redirect_count`, `exc_type`, `errno`, `ssl_verify_code`, `proxy_configured`, `proxy_port` |
| **读流、校验与镜像回退层** | `debian_builder.ensure_debian_base_image`（`mirror_try` / `mirror_fallback` / `cache_hit` / `success` / `cancelled` / `error`）、`debian_artifacts.ensure_mihomo_linux`、`debian_artifacts.ensure_windows_gvproxy`、`debian_artifacts.ensure_debian_gvproxy` | `bytes_downloaded`, `expected_bytes`, `duration_ms`, `sha256_matched`, `mirror_key`, `error_code`（含 `debian_short_read` / `debian_mirror_slow` / `debian_digest_mismatch` 等） |
| **母镜像构建总控** | `debian_builder.build_golden_template` & `_build_golden_windows_qemu` | 构建完成 / 取消（`stage="cancelled"`）/ 失败（`stage="error"`, `error_code`） |
| **macOS 制品下载层** | `host_artifacts._open_response`、`_download`、`_hash_file`（覆盖 `podman-installer`、`tart`、`tart-guest-agent`、`ipsw` 及 `manager.py:1360` 与 `oneclick.py` 调用） | `component` 映射制品 key、`http_status`、`redirect_count`、`bytes_downloaded`、`duration_ms`、`error_code`、`sha256_matched` |
| **客体应用与空白 IPSW** | `guest_app_artifacts._open_artifact_response` / `download_artifact`、`lifecycle.offline_image` | 结构化 `error_code` 映射（不记录裸 `ValueError` 文本）、`bytes_downloaded`、`duration_ms` |
| **可选扩展桥接层** | `addon_bridge.py` 下载/验签失败与成功 | 仅记录 `component="addon_bridge"`, `url_host="goldvmmanager.com"`, `url_route="addon_download"`, `http_status`, `error_code`（**零订单号/邮箱/sig/query**） |

---

### 2.3 后端 HTTP API 与原生 Reveal（关闭 P1-5、P1-6、P2-8）

复用 `manager.py` 既有 `_guard`（`Host` + `Origin` + `Bearer Token` 鉴权）与 `strict_pairs` JSON 解析：
- **静态资源白名单（关闭 P1-5）**：在 `manager.py` `do_GET` 硬编码静态资源元组中加入 `'/diagnostics.js'`；
- **路由顺序（关闭 P1-5）**：`/api/diagnostics/export` 与 `/api/diagnostics/reveal` 放置在 `do_POST` 的 `/api/vms/...` 正则兜底分支**之前**；
- **同步 `API_CONTRACT.md`** 文档描述新增两条端点；
- **端点 1：`POST /api/diagnostics/export`**（macOS + Windows 均支持）：
  - 请求体白名单：`{"destination": "desktop" | "private", "reveal": true | false, "include_runtime_logs": true | false}`（默认 `destination="desktop"`, `reveal=true`, `include_runtime_logs=false`）；
  - 并发锁 `diagnostics_lock`（非阻塞，冲突返回 `409 busy`）+ 2 秒频控（`429 rate_limited`）；
- **端点 2：`POST /api/diagnostics/reveal`**（macOS + Windows 均支持）：
  - 请求体白名单：`{"export_id": "<32hex>"}`；
  - 共用 `diagnostics_lock` 与 1 秒频控；
  - 定位前严格复核目标文件依然存在、非 symlink/重解析点、且 `(st_dev, st_ino, st_size)` 与导出时记录完全一致（不一致返回 `404`）；
- **跨平台安全 Reveal 实现（关闭 P1-6）**：
  - **macOS**：`subprocess.run(['/usr/bin/open', '-R', str(zip_path)], timeout=10)`；
  - **Windows**：在 `platform_compat.py` 新增 `reveal_file_in_explorer(path: Path) -> bool`，优先通过 `ctypes` 调用 `shell32.SHParseDisplayName` + `shell32.SHOpenFolderAndSelectItems`（COM `CoInitializeEx` 保护，完全绕过命令行解析，天然兼容空格/中文/逗号且返回精确 `HRESULT`）；若 COM 初始化失败再以 `GetWindowsDirectoryW` 定位 `explorer.exe` 兜底（严格拒绝路径中含逗号/引号/控制字符，超时 5s）。

---

### 2.4 前端 UI 设计（关闭 P2-10）

新增 `static/diagnostics.js`（在 `static/index.html` 中按 `defer` 顺序排在 `addon-bridge.js`、`debian.js`、`app.js` **之前**）：
- 自行监听 `gold-token-updated` 维护令牌并处理 `401`（绝不把令牌挂到 `window`）；
- 模块内保存 `exporting` 加载态，避免被 `debian.js` 轮询重绘抹掉；
- 所有 DOM 创建采用 `document.createElement` + `textContent`，**零 `innerHTML`、零内联事件**；
- **入口**：
  1. 侧栏底部按钮「导出诊断日志」（`id="export-diagnostics-btn"`）；
  2. `debian.js` 引擎/构建错误渲染函数内直接渲染「导出诊断日志」按钮；
  3. `app.js` macOS 任务失败横幅渲染函数内直接渲染「导出诊断日志」按钮；
  4. `addon-bridge.js` 错误提示区附加「导出诊断日志」按钮（Windows 自动随 addon 隐藏）；
- **统一结果对话框（`<dialog id="diagnostics-dialog" class="modal">`）**：
  - 展示后端返回的 `filename`、`display_path`、文件大小、脱敏清单，明确提示「只发送这一个 ZIP，不要发送整个文件夹」及桌面云同步说明；
  - 提供「保存到私有目录（不同步桌面）」重导出选项与按平台文案动态切换的「在访达中显示 / 在资源管理器中显示」复点按钮（依赖 `/api/health` 的 `platform` 字段）。

---

### 2.5 打包清单与版本号同步（关闭 Nit-1、Nit-2）

- `install_app.py`：加入 `diagnostics.py`、`static/diagnostics.js`；
- `windows/build_windows_bundle.py`：`WINDOWS_PY_FILES` 加入 `diagnostics.py`，`WINDOWS_STATIC_FILES` 加入 `diagnostics.js`；
- **6 处版本号升级至 `1.7.13` + Build `28`**：
  1. `bootstrap.py`（`CONTROLLER_VERSION = '1.7.13'`）
  2. `manager.py`（`VERSION = '1.7.13'`）
  3. `install_app.py`（`CFBundleShortVersionString = '1.7.13'`, `CFBundleVersion = '28'`）
  4. `debian_artifacts.py`（`USER_AGENT = 'GoldVMManager/1.7.13'`）
  5. `windows/GoldVMManager/GoldVMManager.csproj`（`<Version>1.7.13</Version>`）
  6. `windows/installer.iss`（`#define MyAppVersion "1.7.13"`）
- `packet_policy.py` SHA-256 保持零改动；外部私有仓的开源隔离扫描脚本核验 0 命中。

---

## 三、验收测试矩阵（关闭 P0-1~P0-4、P2-11）

1. **`tests/test_diagnostics.py`（macOS 全量）与 `tests/test_windows_diagnostics.py`（Windows CI 自动选中运行）**：
   - **参数化「凭据形态 × 载体」脱敏矩阵**：`"token": "..."`、`password: "..."`、`client_secret=`、`VNC_PASSWORD=`、`uuid:`、`private-key:`、`psk:`、`ss://`/`vmess://`/`trojan://`/`vless://`、PEM 多行私钥块、`Cookie:`、`GVMUS...` 订单号、邮箱、高熵串、含空格/中文/JSON `\\` / 8.3 短名路径分别注入 `controller.log`、`events.jsonl`、`logs/debian-golden-...-build.log`、`logs/debian-golden-...-serial.log`，**对导出 ZIP 解压后的全部字节（含成员名与注释）搜索断言零命中**；
   - **诱饵与 TOCTOU 测试**：放置 `server.json`、`vpn/clash.yaml`、`config.json`、`license.gvmlic`、硬链接至 `server.json` 的日志文件、symlink 日志、命名管道（POSIX FIFO），断言导出零泄露且不挂起；
   - **截断与 ReDoS 测试**：尾部截断丢弃首行残片、100 KB 无 `@` 超长单行在 `< 0.2s` 内完成脱敏、`entries_truncated` 标记准确；
   - **构建失败三日志必收与配额测试**：同时存在 6 份 VM 运行日志与 4 份 `debian-golden-*` 构建失败日志时，4 份构建日志全部收录，且 `include_runtime_logs=False` 时运行日志 0 收录；
   - **多进程并发写入与轮转测试**：2 个子进程并发写 `download-diagnostics.jsonl` 触发 1 MiB 轮转，导出读取无崩溃、无损坏丢全量；
   - **下载埋点 & fail-safe 端到端测试**：模拟 `ensure_debian_base_image` 镜像失败回退与取消（`stage="cancelled"`）、`_preflight_build_network` Fake-IP 失败、`record_download_event` 内部抛异常时主流程返回值与异常类型完全不变；
   - **落盘回退与 API 契约测试**：桌面为 symlink / EPERM 回退至独立目录 `GoldVMManager-Diagnostics/`（不进入 `STATE_DIR`）；Windows 默认 ACL 桌面放行且不调用 `harden_private_path`；`GET /diagnostics.js` 返回 200；`POST /api/diagnostics/export` 鉴权/409/429；`POST /api/diagnostics/reveal` 校验 `(st_dev, st_ino, st_size)` 与防路径穿越。
2. **`tests/test_diagnostics_ui.js`**：侧栏入口、错误区渲染入口、重渲染保持加载态、零 `innerHTML`、零内联事件、按平台切换 Reveal 文案。
3. **双端回归与校验**：macOS 全量测试 + Windows CI（`windows-2022`）+ `build_windows_bundle.py --verify-only` + `packet_policy.py` SHA-256 不变。
