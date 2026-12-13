# REVIEW_CODE_PLAN_010：P0 体验止血与无桌面后台模式 — 代码与安全审查（Step 4）

> 审查对象：`feat/p0-ux-headless`，HEAD = `d2c4496`（G12 `48198ee` → G07 `1fa4b81` → G06 `13e0d94` → G01 `d2c4496`）
> 依据：`docs/plans/PLAN_010_p0_ux_headless_hardening.md` v3.1；`docs/reviews/REVIEW_PLAN_010_v4_p0_ux_headless_hardening.md` 的放行边界（含实现提示 P-1、P-2）
> 方法：逐文件静态阅读源码、测试与方案并做比对。本轮审查环境**没有 shell**，所以**没有运行**任何单测或 JS 回归，也**无法用 git 做 diff 或核对 `packet_policy.py` 的 SHA**；行号以 HEAD 工作树为准。
> 范围外：只写了本报告，没有修改任何源码或测试。

## 结论：**需整改后复审**

没有阻断（Blocking）项。有 **2 条高危（High）**，都属于"实现偏离已放行方案、且测试没有覆盖"：

1. **G06-H1**：续传用的 `.part` 文件在"建立连接前就失败"时会被删掉（包括连接超时、DNS 失败、代理没开、5xx/429、磁盘预检失败），这正是最常见的断网场景，等于让 G06 的核心承诺"断点续传"在主要场景下失效。
2. **G01-H2**：选了 >16 节点中的一部分后，`dialer-proxy` 的同名检查只在选中的子集里统计，违反方案 R-M8（必须用全文件的 `name_counts`）。原来会被拒绝的"上游节点名有歧义"的配置现在会被静默放行；方案要求的 `dialer_proxy_unselected` 码和"两个同名 HK 只选其一"的用例都没有落地。

另有 5 条中危、15 条低危。G12（脱敏摘要）和 G07（无桌面钩子、包过滤策略、nonce、串口）这两个安全边界**整体符合放行方案**，没有发现信息泄露或提权路径。

---

## 0. 已核对通过的安全边界（无需整改）

| 领域 | 核对项 | 结论 |
|---|---|---|
| G12 | `collect_redacted_summary_only`（`diagnostics.py:1282-1334`）固定传入 `dns_probe=False`、`deadline=None`、`entries_truncated=None`、`budget_exhausted=None`、`include_runtime_logs=False`；不调用 `_check_dns_fake_ip_suspected` / `_resolve_desktop_dir` / `_ensure_private_diagnostics_dir` / `_write_exclusive_zip` | 通过 |
| G12 | 返回的 JSON 和 `copy_text` 只用白名单字段：`os_version`、`python_version`、`cpu_count`、`memory_gib`、`proxy_port`、主机名、用户名、路径、IP 都不出现在结果里。`apt_mirror` 经 `_MIRROR_KEY_RE` 过滤，`error`/`phase` 经 `_clean_code` 过滤，版本号经 `[^0-9A-Za-z._-]` 剔除 | 通过 |
| G12 | `/api/diagnostics/summary` 走 `_guard(authenticated=True)`（以 `/api/` 开头）；1.0s 单调时钟缓存加 `diagnostics_lock`（`manager.py:267-282`） | 通过（有低危 L3） |
| G12/G01/G07 | `static/` 下**没有** `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write`；摘要、诊断项、节点筛选列表都用 `textContent`/`createElement` 渲染 | 通过 |
| G07 | `DebianPacketPolicy(vnc_port=None)`：`management` 恒为 False，网关发往 5901 的 SYN 落到 endpoint 白名单检查并被拒（`debian_policy.py:176-196`）；`_vm_policy` 工厂显式传入 `host_ip=HOST_IP`，三处构造点都已替换（`debian_launcher.py:1118-1147, 1281, 1292, 1795, 1805`） | 通过 |
| G07 | 无头钩子脚本（`debian_launcher.py:639-679`）：root 只做 `-L`/`-e`/`realpath -e`/`stat` 这类只读检查；`mkdir`、日志重定向、`exec` 都在 `runuser -u golduser -- setsid -f /bin/sh -c` 里执行，并设了 `umask 077`；三级目录 `_dir_ok` 加 `_file_ok` 检查；排除 `/mnt/*`；`GOLD_UID` 为空时判 `rejected`（已落实 P-2）；`/run/gold-headless.env` 用 `install -m 0644 -o root` 写入，不含密钥；全脚本没有 `set -x`；通过 `runcmd: [bash, …]` 执行（P-1） | 通过 |
| G07 | 种子脚本权限 `0700`（`debian_launcher.py:917`）；macOS 上 `/dev/hvc0` 改为 `chown root:root` + `0600`；剪贴板状态由 root 一侧转发（`:870-889`）；`secrets_nonce` 和 `ready_nonce` 各用一次 `token_hex(16)` 独立生成；超过 120s 只记 `consumption_receipt_missing` 告警、不删凭证；`--headless` 时 gv.yaml 省略 `forwards:` 段，也不再生成或挂载 `vnc-pass` | 通过（有低危 L9） |
| G07 | `action()` 只在 `start` 时接受 `headless`，且必须严格为 `bool`；`open-vnc`、`copy-vnc-password`、`reveal-vnc-password` 在 `cur_op`（含预约期）与 live status 两层都拦截 `headless_mode_no_desktop`（409）；`launcher_outdated` 在写入 `status_reservation` 之前就 fail-closed；预约里写入 `headless`，并把 `vnc_port` 置为 None（`debian_engine.py:1649-1760, 1904-1964`） | 通过（有低危 L10） |
| G06 | 锁的顺序：`Controller.lock`（短暂持有，只登记 `__golden__`）→ 释放 → `acquire_build_lock`（非阻塞 `flock`/`LockFileEx`）。`prepare_golden(import/ensure-tools)` 已补上锁，`clear_download_cache` 拒绝任何 `operations` 或活跃的构建；没有反向加锁路径，**没有发现死锁** | 通过 |
| G06 | 清理白名单：`_CACHE_PART_PATTERNS` 只匹配 `.part`/`.part.json`；同时要求 lstat 是普通文件、`nlink==1`、属主一致、不是符号链接；`tmp/` 下只处理 `gold-deb-builder-*`，跳过仍持锁的目录和符号链接；统计目录大小用 `scandir(follow_symlinks=False)`，并有深度和条目数上限；返回结果里没有路径 | 通过（有低危 L12） |
| G06 | `pinned_urlopen` 只允许 `Range`/`If-Range` 两个头，并拒绝含 CR/LF 的值；重定向后仍保留这两个头，且重新校验 https 和主机白名单；拒绝 `W/` 弱 ETag；206 严格校验 `Content-Range`（拒绝 `/*` 和 `multipart`）以及 `Content-Length`；返回 200 时在同一个 fd 上 `ftruncate(0)`；416 不计入错误诊断 | 通过 |
| G01 | Ruby 用 `rescue SystemExit; raise` 放在 `rescue Exception` 之前；错误时退出码 3，输出 `E:code:line` 令牌；Python 端只读前 64 字节、用正则校验、按 `[1,total_lines]` 截断行号；`DisallowedClass` 的行号为 None；未知选项键名不出现在任何 issue 里（`keypath=None`）；`KNOWN_SUPPORTED_TYPES` 不含 `shadowsocks`，大小写严格；Phase 1 有错误时 DNS 调用次数为 0；`input_mode=vm` 走单一固定错误文本 + `details=None` | 通过 |

---

## 1. Blocking

无。

---

## 2. High

### G06-H1　续传 `.part` 在"建连前失败"或"预检失败"时被删除，违反 §2.2 的保留/删除表

- **位置**：`debian_artifacts.py` 的 `download_artifact_resumable`，`:952-1019`、`:1162-1170`
- **成因**：只有三种路径会把 `retain_part` 置为 True：读流时抛出 `OSError`/`HTTPException`；`cancel`/`debian_mirror_slow`；短读。其余异常都会落到 `finally: if not retain_part: _unlink_part_pair(...)`，连同 `.part.json` 一起删掉。具体包括：
  - `pinned_urlopen` 在建连阶段抛出 `urllib.error.URLError`（连接超时、DNS 失败、本机代理端口没开、TLS 握手失败），以及除 416 以外的 `HTTPError`（429/500/502/503）——它们只被外层 `finally` 处理；
  - `skip_disk_check=False` 时在 `:959-966` 抛出的 `insufficient_disk_space`（`ensure_mihomo_linux`、`ensure_windows_gvproxy` 都走这条路径）；
  - 打开响应后在 cancel 检查处、且 `checkpoint_bytes < 64KiB` 的情况（这一点符合方案，不算问题）。
- **影响**：方案 §2.2 的表格规定"超时、慢镜像中断、用户取消、进程崩溃时**保留**"。实际上，用户在第一次下载中断后（`.part` 已保留），只要第二次启动时网络仍然不通或镜像返回 5xx，之前下载的几百 MiB 就被删掉；磁盘预检不足时也会把已有进度删掉，用户清理出空间后只能从头下载。方案 §5.2 规定的 M5 序列（"官方源中断 → 第二次运行续传"）在"第二次运行先遇到连接失败"时会被破坏。`tests/test_debian_artifacts.py:130-255` 只覆盖了读流中断和 200/416/multipart 三种情况，**没有覆盖建连失败和 5xx**。
- **整改**：
  1. 在循环外维护 `retain_part = offset >= RESUME_MIN_KEEP_BYTES and meta_valid`，作为默认值（已有的有效 checkpoint 默认保留）。只在方案表格中明确要求"删除"的分支（`Content-Range` 不合规、multipart、416 且大小不等、`verify_digest` 失败、发现符号链接或 `nlink!=1`、`expected_digest` 不一致）显式置为 False 并删除。
  2. 把 `check_disk_space` 移到 `_open_verified_part_fd()` 之前，用 `valid_partial_bytes()` 计算剩余量，预检失败时不碰 `.part`。
  3. 补测试：(a) 已有 70000B 的 `.part` 时，`pinned_urlopen` 抛出 `URLError(timeout)` 或 `HTTPError(503)`，之后 `.part` 和 `.part.json` 仍在且 `downloaded_bytes` 不变；(b) 预检不足时 `.part` 不变；(c) 完整走一遍 M5 序列：慢镜像 → 官方源中断 → 第二次建连失败 → 第三次续传成功。

### G01-H2　子集选择时 `dialer-proxy` 的同名检查只看子集，违反 R-M8

- **位置**：`vpn_config.py` 的 `_inspect_chain_subset`（`:1171-1210`），由 `:1422` 用 `sub_metas`（只含选中节点）调用
- **成因**：`name_counts` 和 `name_to_sub` 只统计 `meta_by_sub` 里的节点，没有按方案 §1.5 Step 3"携带全集 `name_counts`"实现；同时也没有区分"目标在全文件里不存在"和"目标存在但没有被选中"。
- **影响**：
  - 全文件里有两个 `name: HK`，用户只选了其中一个，并让另一个节点用 `dialer-proxy: HK` 引用它。v1.7.17 和方案都要求拒绝（`dialer_proxy_duplicate_target`），现在会被**静默接受**，并在 `proxy-N` 重编号后固定绑到被选中的那个 HK。用户在 Clash 客户端里实际用的可能是另一个 HK，导致出口链路和用户预期不一致。这不会绕过包过滤策略，但改变了一条明确的安全/正确性判定（原来拒绝、现在放行），且没有提示。
  - 引用了没被选中的节点时，返回的是 `dialer_proxy_target_missing`，文案是"必须引用 proxies 中定义的节点"，与实际情况不符（节点存在，只是没被勾选）。方案要求的码是 `dialer_proxy_unselected`。
  - 方案 §5.2 G01 筛选项第 2 条要求的测试（"两个 HK 只选 1 个仍拒绝"、"未被引用的重名节点照常放行"）**不存在**；`tests/test_vpn_config.py:1779-1808` 只测了"缺上游"。
- **整改**：
  1. 在 `_inspect_and_optionally_build` 里先对全文件（所有 `type(raw) is dict` 且 `name` 合法的节点）计算 `global_name_counts` 和 `global_name_to_orig`，传给 `_inspect_chain_subset`。
  2. 判定顺序：`dp not in global_name_counts` → `dialer_proxy_target_missing`；`global_name_counts[dp] > 1` → `dialer_proxy_target_duplicate`（或按方案统一改名为 `dialer_proxy_duplicate_target`，前后端码表同步）；目标的原始索引不在 `effective_indices` 里 → 新增 `dialer_proxy_unselected`；否则映射到对应的子集索引。
  3. 在 `preinstall.js:30-108` 和 `debian.js` 的 `VPN_ISSUE_MESSAGES` 里补上 `dialer_proxy_unselected` 的文案。
  4. 补上方案 R-M8 要求的三条用例（inspect 和 validate 各一组）。

---

## 3. Medium

### G01-M1　没有实现 `max_inspect_nodes = 128`，预览模式可以返回、渲染上千个节点

- **位置**：`vpn_config.py:1338-1397`（预览分支只要求 `len(raw_nodes) >= 1`）、`:21 MAX_TREE_NODES = 8192`；`manager.py:705, 716-744`（`node_index` 和 `nodes[].index` 的上限都用 `MAX_TREE_NODES`，`nodes` 列表**没有条数上限**）；`preinstall.js:448-469`、`debian.js:1424-1456` 会为每个节点生成一个 checkbox
- **影响**：方案 §1.2、§1.4、§1.6 规定 inspect 最多 128 个节点、`node_index ∈ 1..128`。现在一个 256KiB 的 YAML 可以产生约 8000 个节点：响应体可达 MB 级，前端会一次创建几千个 DOM 节点，UI 明显卡顿；manager 的第二层白名单对 `nodes` 列表也没有截断。
- **整改**：在 `vpn_config.py` 里加上 `MAX_INSPECT_NODES = 128`，超过时直接 `_fail(...)`（固定码 `too_many_nodes_for_inspect`），或者只返回前 128 个节点并在顶层置 `truncated=True`；`_sanitize_validation_details` 把 `nodes` 截到 128 条，`node_index`/`index`/`dialer_proxy_index` 的上限改为 128；补一个 129 节点的用例。

### G01-M2　manager 的第二层过滤直接透传 `message`，没有按 §1.6 查本地常量词典

- **位置**：`manager.py:710-711`（`msg = str(msg)[:300]`）；上游 `vpn_config.py:945, 996, 1050, 1055, 1060, 1078, 1494` 会把 `str(exc)` 填进 `message`
- **成因**：方案 §1.6-1 要求 `message`/`hint`"二次查本地常量词典"。现在 manager 只截断长度，安全性完全依赖 `vpn_config` 的所有 `_fail()` 文案都是常量。
- **影响**：目前所有文案确实都是常量，**还没有实际泄露**。但第二道防线等于没有：以后任何一处 `_fail(f'... {value}')`，或者第三方异常文本混进 `VPNConfigurationError`，都会把用户提交的值（服务器地址、节点名）原样带到 API 响应里。前端虽然不渲染 `message`，但响应体本身会进入网络调试、日志和诊断包。
- **整改**：在 manager 里维护 `_VPN_ISSUE_MESSAGES: dict[code, str]`，或者从 `vpn_config` 导出一份 `ISSUE_MESSAGES` 常量表；未知的 code 一律输出固定的"配置校验未通过"。补一条用例：给一个 issue 注入 `message='sk-SECRET 1.2.3.4'`，断言响应里不出现这些字符串。

### G01-M3　`yaml_file_changed`、缺 `inspect_token`、服务重启这三种情况的状态码和错误码不符合 §1.5-3、§5.2

- **位置**：`manager.py:826-835`（缺令牌或令牌无效时返回 400 + `vpn_validation_failed`，`details=None`）；`manager.py:844-860`（`VPNStoreError('yaml_file_changed')` 被统一映射成 **400** + `vpn_validation_failed`，只有 `details.issues[0].code` 是 `yaml_file_changed`）；`vpn_store.py:649-653`
- **影响**：方案要求"文件被换或服务重启时返回 HTTP **409** `yaml_file_changed`"。现在重启后返回的是"检查令牌无效或已过期"（400，没有 details），文件变动时返回 400。前端只能靠 `details` 区分，而 `debian.js` 在这条路径上会走 `err.message` 分支（见 L7）。`tests/test_manager.py:1428-1500` 没有覆盖"文件变动"和"重启后令牌失效"这两种 manager 层情况。
- **整改**：缺令牌、签名或过期失败、`VPNStoreError.code == 'yaml_file_changed'` 这三种情况统一抛 `AppError('文件已在检查后发生变动或服务曾重启，请重新检查订阅后再导入', 'yaml_file_changed', 409, details=<单条固定 issue>)`；补 manager 层用例：改写文件后 validate 返回 409，替换 `_vpn_inspect_secret` 模拟重启后也返回 409。

### G01-M4　>16 节点筛选 UI：选中子集后无法再加入其他节点；提示类 issue 被标成"异常"并排除在默认勾选之外

- **位置**：`static/preinstall.js:432-471, 488-504, 660-675`；`static/debian.js:1401-1459, 1617-1623, 1711-1729`；后端 `vpn_config.py:1439-1454`（非预览分支的 `nodes` 只包含 `effective_indices`）
- **成因**：
  1. 带 `selected_indices` 调用 inspect 后，后端返回的 `nodes` 只有选中的那几个，但 `requires_subset_selection` 仍是 True（因为 `total_nodes > 16`）。前端 `renderSubsetSelector` 据此重绘，列表里**只剩已选节点**；取消勾选后，未选节点无法再加回来，只能改路径或切换输入方式才能重置。`validate()` 在发送前会自动做一次 pre-inspect（`preinstall.js:662-669`），所以只要提交一次就会触发这个问题。
  2. `VPNNodeReport.issue_codes` 包含 `info` 级的 `domain_requires_dns_consent` 和 `chain_only_proxy_type`。前端把这类节点标成"异常(1)"，默认勾选时也把它们排除（`!nd.issue_codes?.length`）。对全是域名节点的常见订阅来说，会退化成"直接勾前 16 个"，可能把真正有错误的节点也勾进去。
- **整改**：后端在子集模式下也返回全集的 `nodes`（只对选中节点执行 Phase 1/2，其他节点只返回静态摘要），或者新增 `all_nodes` 字段专门给选择器用；前端 `issue_codes` 只统计 `severity=='error'`（后端另加 `error_codes` 字段，或者在 `to_dict` 里拆分），默认勾选只排除有 error 的节点。补一条 JS 回归：18 个节点时，勾选 → 提交 → 取消一个 → 能重新勾选另一个未选节点。

### G06-M5　断点 checkpoint 与 `.part` 实际长度不一致时没有防护；`os.write` 的短写被忽略

- **位置**：`debian_artifacts.py:1097`（`os.write(fd, chunk)` 不检查返回值）、`:943-946`（只处理 `st_size > checkpoint`，`st_size < checkpoint` 时直接 `lseek(checkpoint)`）、`:704-711`（`valid_partial_bytes` 取 `min(st_size, downloaded_bytes)`，和下载函数用的 checkpoint 口径不同）
- **影响**：普通文件很少发生短写，但磁盘将满或网络卷上可能出现。一旦发生，`total` 和 checkpoint 会比实际落盘的字节多，下次续传会在文件里留下一段全零空洞，最终 `verify_digest` 失败并整包重下。如果 `.part` 被外部截断（同 UID），也会走到同样的空洞路径。**完整性由固定 digest 兜底**，不会造成安全问题，但会浪费流量，也让预检估算的剩余量与实际不符。
- **整改**：写入改成循环直到写完，或者短写时直接报 `debian_disk_write_failed`；`_open_verified_part_fd` 遇到 `st_size < checkpoint` 时把 `.part` 视为无效，截断到 0 并重写 meta；预检和下载统一使用 `valid_partial_bytes` 的口径。

---

## 4. Low

| 编号 | 位置 | 问题与影响 | 整改建议 |
|---|---|---|---|
| L1 | `static/index.html:295-302` | G12 新增的 4 处 `style="…"` 内联样式会被 CSP `style-src 'self'`（`manager.py:1908`）拦截：flex 布局失效、`pre-wrap` 不生效，控制台会报 CSP 违规 | 把样式移到 `style.css` 的 class 里 |
| L2 | `static/diagnostics.js:94-97` | 摘要获取失败时 `lastSummaryText=''`，`copySummary` 会退而复制 `textContent`，把错误信息或"正在生成脱敏摘要…"当作摘要复制出去 | 只在 `lastSummaryText` 非空时允许复制，否则提示用户先刷新 |
| L3 | `manager.py:267-282, 298-299` | 摘要用阻塞方式 `with diagnostics_lock`，导出用非阻塞方式：导出期间（可能卡在 macOS 桌面 TCC 授权弹窗）摘要请求线程会一直阻塞；摘要正在生成时去导出，会收到误导性的"正在导出诊断日志"409。另外缓存是在 `_json(allow_nan=False)` **序列化之前**写入的，`golden-build.json` 里的 `progress: NaN`（`json.loads` 会接受）会让 1 秒内的请求都返回 500 | 摘要改用独立的 `summary_lock`，或者 `acquire(timeout=…)`；`progress` 用 `math.isfinite` 过滤 |
| L4 | `vpn_config.py:603-694, 397-409` | `_plan_chain` 和 `_reject_directives` 已经是死代码（全仓库没有调用方），"每条 `_fail` 原样保留"的不变式现在只能靠人工对照来保证；另外，有多处错误时，`parse_submission` 报出的第一条错误顺序（按节点逐项）与 v1.7.17（先 `_plan_chain` 全局检查）不同 | 删除死代码，或者把它作为等价断言的对照基线加一条差分测试：用同一组夹具，断言 `{_plan_chain 失败} ⇔ {inspect 有链路/类型 error}` |
| L5 | `vpn_config.py:871-883`；`manager.py:763-768` | `selected_indices` 没有按方案要求"严格递增"，顺序会决定 `proxy-N` 的编号和 PROXY 选择器的默认出口；`input_mode='fields'` 也能带 `selected_indices`（方案要求保持严格的 `{input_mode,nodes}`）；索引非法时没有返回方案要求的 `invalid_selection` 码 | 增加严格递增校验，fields 模式拒绝 `selected_indices`，非法时返回固定码 `invalid_selection`（不回显数值） |
| L6 | `vpn_config.py:59-80`（`_RUBY_YAML`） | 一个 mapping 节点会先检查自己所有键是否重复，再处理子节点，所以"第 3 行的重复键"会排在"第 2 行子值里的锚点"之前报出来，与方案说的"文档序第一处错误"不完全一致；对照矩阵里的码名（`yaml_anchor_unsupported` 等）和实现（`yaml_anchor_alias`、`yaml_tag_disallowed`、`yaml_tab_indentation`）也不一致，Ruby 端遇到 Tab 只会报 `yaml_syntax_error` | 在方案或 VPN_CONFIG 文档里以实现的码名为准更新矩阵；如果要严格按文档序，重复键检查放到子节点入栈之后，并按行号取最小值 |
| L7 | `static/debian.js:1624, 1705, 1731, 1689-1709` | (a) `if (!preInsp.valid && !preInsp.ok)`：inspect 总是返回 `ok:true`，所以这道预检门永远不生效；(b) 在 else 分支和 inspect 的 catch 里直接显示 `err.message`，违反方案 §1.1-3"始终忽略 err.message"（目前服务端文案都是常量，没有实际泄露）；(c) validate 失败后没有清掉 `inspectToken`，文件变动或令牌过期后重试会一直复用失效令牌 | 条件改成 `!preInsp.valid`；VPN 相关错误改为按 code 映射固定文案；catch 里置 `inspectToken = null` |
| L8 | `static/preinstall.js:115`、`debian.js:224-225` | 前端直接显示服务端给的 `keypath`，没有本地 allowlist（方案 §1.6-2 要求"未允许的 key_path 一律显示通用文案"）；目前依赖 manager 的白名单，属于单层防护 | 前端加一份与 `ALLOWED_ISSUE_KEYPATH_OPTIONS` 一致的常量集合，不在集合里时不显示字段名 |
| L9 | `debian_launcher.py:449-457`；`:916-921` | (a) Windows 的 `/dev/ttyS0` 只有注释"keep root-only"，没有实际的 `chown/chmod 0600`；如果 golduser 在 `dialout` 组，仍能写串口、刷屏 `serial.log` 或伪造 `GOLD_MIHOMO_FAILED`（不知道 nonce 就无法伪造回执）；(b) nonce 同时写在 cidata 种子 ISO 的 `user-data` 里，这张光盘整个运行期都挂着；如果 golduser 在 `cdrom` 组，可以读到 nonce，`0700` 并不能完全保护 nonce | (a) 在 qemu-iso-davfs 分支加上 `chown root:root /dev/ttyS0; chmod 0600 /dev/ttyS0`；(b) 在文档里写明 nonce 的威胁模型（只用于防伪造回执，泄露后最坏结果是提前擦除凭证），或者在模板里把 golduser 移出 `cdrom`/`dialout` 组（需另开任务核对模板中的用户组） |
| L10 | `debian_launcher.py:1536-1542, 2061-2068` | 扫到 `saw_ready` 但 `secrets_wiped`/`ejected_secrets` 还是 False 时，`ready_scan_offset` 已经跳过了这个标记，之后就再也不会置 `headless_ready`。现在两次扫描步调一致，实际很难触发，但比较脆弱 | `saw_ready and not wiped` 时不推进 `ready_scan_offset`，或者记一个 `ready_seen` 标志，等擦除完成后再置 ready |
| L11 | `debian_engine.py:1924-1928` | `launcher_outdated` 只靠源码里是否出现子串 `'--headless'` 来判断（注释或字符串里出现也算） | 改成固定的能力标记常量，比如 `LAUNCHER_CAPABILITIES = ('headless',)`，或者 `--print-capabilities` |
| L12 | `debian_artifacts.py:677`、`:1658`、`:46-50` | `_write_part_meta_atomic` 用 `mkstemp(prefix='.meta-')` 生成临时文件，进程崩溃后的残留不在清理白名单里；Windows gvproxy 的 `.part` 放在 `bin/` 下而不是 `cache_dir`，"清理下载缓存"既不统计也不清理 | 临时文件改名为 `.<part>.json.tmp-XXXX`，加进清理正则；Windows gvproxy 的 `.part` 改放到 `cache_dir`（或者扩展清理范围并保持同样的四项校验） |
| L13 | `debian_artifacts.py:633-637` | `_read_part_meta` 先用 lstat 做校验，再用会跟随符号链接的 `read_text` 读取，中间有 TOCTOU 窗口（同 UID、0700 私有目录，影响很小） | 改成 `open_nofollow` + `fstat` 后在同一个 fd 上读取 |
| L14 | `debian_builder.py:703-709`；`debian_artifacts.py:1718-1768` | 镜像下载的预检固定 `allow_macos_important_usage=False`；在可清除空间很多的 APFS 卷上可能误阻断；macOS 的 `ensure_debian_gvproxy` 下载路径没有磁盘预检（方案 §2.1-1 要求有） | 下载预检也允许"important usage + 告警"的降级；gvproxy 获取前补一次预检 |
| L15 | `manager.py:657-686`；`vpn_store.py:412-417` | (a) 令牌里含非 ASCII 字符时，`body_b64.encode('ascii')` 或 `compare_digest(str, str)` 会在 try 之外抛出，返回 500 `internal_error`；(b) 令牌只绑定 `(dev, ino, size, mtime_ns)`，同 UID 进程如果原地改写并恢复 mtime 就检测不到 | (a) 开头加 `token.isascii()` 检查，或者统一用 bytes 比较；(b) 往 `file_meta` 里加内容的 sha256（读文件时一并计算，开销很小） |

---

## 5. 回归契约与测试覆盖缺口

方案 §5 要求、但 HEAD 中没有找到对应用例的项（没有运行环境，只做了静态检索）：

1. **G06**：建连失败、5xx、预检失败时保留 `.part`（对应 H1）；完整的 M5 四段序列；`st_size > checkpoint` 时 `ftruncate` 回退（现有用例只覆盖了 200、416、multipart、读流中断）。
2. **G01**：R-M8 的"两个 HK 只选 1 个"和"未被引用的重名节点照常放行"（对应 H2）；129 个节点的上限（对应 M1）；manager 层文件变动和重启后返回 409 `yaml_file_changed`（对应 M3）；manager 第二层过滤遇到恶意 `message` 时被替换（对应 M2）；选择器在提交后仍能重新加入其他节点的 JS 回归（对应 M4）。
3. **G07**：没有自动化手段核对 `packet_policy.py` 未改动（本次无法运行 git，需要复审时提供 `git diff --stat origin/main...HEAD -- packet_policy.py` 为空的证据）；方案 §5.2 G07-3(b) 的实机 E2E（`autostart.log -> /etc/passwd` 反向用例等）需要另行提供执行记录。
4. **G12**：有零副作用和 1s 缓存的用例；建议补上 L1（CSP 内联样式）的 UI 断言，以及 `progress: NaN` 的鲁棒性用例。

方案 §5.1 的既有契约（`tests/test_vpn_config.py:140-149`、`test_vpn_store.py:391-395`、`test_preinstall_ui.js` 中忽略 `e.message` 与 `deepEqual` 的断言、`test_debian_builder_and_launcher.py:1057-1217`）：静态检索没有发现被放宽，但**本轮没有实际运行**，复审时需要附上完整测试输出。

---

## 6. 复审放行清单

1. 修复 G06-H1，并补齐第 5 节第 1 条的用例。
2. 修复 G01-H2（全集 `name_counts` + `dialer_proxy_unselected`），并补齐 R-M8 用例。
3. M1–M5 全部关闭；如果某条决定延期，需要在方案里写明理由，并由评审确认。
4. Low 项建议这一轮一并处理；至少 L1、L3、L7、L9(a)、L12 要处理，它们改动小，且直接影响 UI 正确性或防伪造边界。
5. 附上 Python 单测、`node tests/*.js` 的完整输出，以及 `packet_policy.py` 未改动的 diff 证据。
