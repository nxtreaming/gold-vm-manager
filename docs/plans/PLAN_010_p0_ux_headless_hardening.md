# PLAN_010: P0–P1 环境可靠性与轻量执行增强设计方案（v2 修订版）

> 版本：`v2.0`（对应 `REVIEW_PLAN_010_p0_ux_headless_hardening.md` 全面修订版）
> 分支：`feat/p0-ux-headless`（基于 `origin/main` `v1.7.17` / `1aa6488`）
> 范围：**G01**（VPN/YAML 全量聚合体检与 >16 节点筛选）、**G06**（磁盘预检、HTTP `Range` 断点续传与下载缓存清理）、**G12**（诊断单源脱敏故障摘要）、**G07**（Debian 无桌面共享目录协同运行模式）

---

## 0. 背景与总目标

基于 `v1.7.17` 源码实测与社区痛点交叉分析，开源底座用户的核心摩擦集中在「配置导入排错不透明」「大镜像下载中断重下与满盘构建失败」「排障导出重量过高」「低功耗长期后台运行缺乏无桌面模式」。本方案在**不突破任何既有安全边界**（HTTP 错误边界脱敏、PacketPolicy Fail-Closed、不削弱剪贴板/凭证/锁机制）的前提下，完成 4 项高杠杆增强，并逐条闭环首轮独立评审指出的全部 **1 个阻断项（B1）、6 个高危项（H1–H6）、9 个中危项（M1–M9）、7 个低危项（L1–L7）**。

---

## 1. G01：VPN / YAML 全量聚合体检与 >16 节点筛选

### 1.1 目标与安全红线

1. 用户提交 YAML 文本、本地 YAML 文件路径或表单字段后，不再在第 1 个错误处即中断，而是返回**全量可定位诊断列表**与修复建议。
2. 支持对超过 16 节点（上限扩展到预检最多 `MAX_INSPECT_NODES = 128` 个）的机场订阅文件进行安全体检，允许用户在前端勾选 `1..16` 个有效节点子集后提交验证与落盘。
3. **绝对红线**：
   - `input_mode == 'vm'` 的 `_reuse_vpn()` 路径保持**单条完全相同的统一报错文**且 `details=None`，禁止向 `vm` 模式传入 `selected_indices`；
   - 任何错误响应的 `message`、`hint`、`key_path`、`issue.code` 均**严禁拼入原始 YAML 键值、服务器地址、端口、密码、UUID、文件路径或操作系统报错**；
   - `inspect` 接口返回结果受封闭枚举与路径文法约束；`preinstall.js` 保持忽略 `err.message`，仅渲染经过代码表映射或校验的 `err.details.issues`，绝不引入 `innerHTML`。

### 1.2 数据结构与闭集语法（H1, H2, M2）

在 `vpn_config.py` 新增冻结数据类与常量集：

```python
MAX_NODES = 16
MAX_INSPECT_NODES = 128

KNOWN_SUPPORTED_TYPES = frozenset({
    'anytls', 'ss', 'shadowsocks', 'vless', 'trojan', 'hysteria2', 'tuic',
})
KNOWN_UNSUPPORTED_TYPES = frozenset({
    'vmess', 'wireguard', 'ssr', 'shadowsocksr', 'snell',
    'hysteria', 'http', 'socks5', 'ssh', 'direct', 'reject',
})

ALLOWED_ISSUE_KEYPATH_OPTIONS = frozenset({
    'type', 'name', 'server', 'port', 'password', 'cipher', 'uuid',
    'network', 'tls', 'servername', 'sni', 'skip-cert-verify', 'alpn',
    'fingerprint', 'client-fingerprint', 'dialer-proxy', 'flow',
    'packet-encoding', 'reality-opts', 'ws-opts', 'grpc-opts',
    'obfs', 'obfs-password', 'up', 'down', 'ports', 'mport',
    'udp', 'udp-over-tcp', 'version', 'congestion-controller',
    'udp-relay-mode', 'disable-sni', 'reduce-rtt', 'plugin',
})

@dataclass(frozen=True)
class VPNValidationIssue:
    severity: Literal['error', 'warning']
    code: str
    key_path: str
    node_index: int | None
    line: int | None
    message: str
    hint: str | None = None
```

- **封闭 `key_path` 构造函数 `_format_issue_key_path(node_index: int | None, option: str | None = None, root_scope: str = 'proxies') -> str`**：
  - 仅允许产出 `root`、`yaml`、`proxies`、`proxies[{i}]`、`proxies[{i}].{opt}`（其中 `type(i) is int and i >= 1` 且 `opt in ALLOWED_ISSUE_KEYPATH_OPTIONS`）。
  - 遇到未知字段（如用户私自定义键 `my-secret-tag`）时，`code='unsupported_proxy_option'`，其 `key_path` 强制回退为 `f'proxies[{i}]'`，**禁止把未知键名拼入 `key_path`、`message` 或 `hint`**（M2）。
- **封闭 `inspect` 节点 `type` 字段（H1）**：
  - `node_summaries[k].type` 仅当小写后属于 `KNOWN_SUPPORTED_TYPES | KNOWN_UNSUPPORTED_TYPES` 时输出该规范常量字符串；任何其他协议名、数字或异常值统一输出 `None` 并附 `unsupported_proxy_type` 诊断项。
  - `node_summaries` 严格只包含 `{'index': int, 'type': str | None, 'supported': bool, 'status': 'ok' | 'warning' | 'error', 'issue_codes': list[str]}`，**不包含 `name`、`server`、`port`、用户名或任何原始字段**。
  - 数量上限元数据仅置于响应顶层 `details`（`node_count`, `max_nodes=16`, `max_inspect_nodes=128`, `over_limit: bool`, `truncated: bool`），不写入每条 `issue` 对象（M2）。

### 1.3 双平台 YAML 解析器行号与错误码对齐（M1）

为消除 macOS（Ruby `Psych`）与 Windows（纯 Python `safe_yaml.py`）的行号偏移与语义分歧：

1. **Ruby `_RUBY_YAML`（`vpn_config.py`）改造**：
   - 将 LIFO 栈 `.pop` 遍历替换为确定性**递归文档序遍历**；
   - `Psych::Nodes::Node#start_line` 从 0-based 统一 `+ 1` 转为 1-based；
   - 映射重复键检测：发现 `seen.key?(k)` 时定位到**重复键节点自身 `key_node.start_line + 1`**，而非映射父节点行号；
   - `Psych::SyntaxError` 行号裁剪至 `[[e.line.to_i, 1].max, total_lines].min`；
   - 解析错误以专用退出码 **`3`** 通过 `stdout` 输出单行封闭令牌 `E:<code_token>:<1based_line>`（继续保持 `stderr=DEVNULL`），Python 端用严格正则 `^E:([a-z0-9_]+):([0-9]+)$` 解析并查静态码表映射 `message`/`hint`；退出码 `2` 或正则不匹配时一律按通用解析失败处理，绝不透传原始文本。

2. **Windows `safe_yaml.py` 改造**：
   - 将逻辑行拆分为记录 `(lineno, indent, text)`，流式容器（`[...]` / `{...}`）跨行时保留起始 `lineno`；
   - `SafeYAMLError` 增加 `code: str` 与 `line: int | None`，所有结构报错（制表符缩进、重复键、别名/锚点、块标量 `|`/`>`、YAML 1.1 歧义布尔 `yes/no/on/off`、十六进制 `0x1F`、下划线数字 `1_000`、六十进制 `1:30`、超深/超长）统一使用闭集 `code` 与精确 `line`。

3. **双解析器统一错误码对照矩阵**：

| `code` | Ruby `Psych` 检测触发点 | Windows `safe_yaml.py` 检测触发点 | 预期 `line` |
|---|---|---|---|
| `yaml_tab_indent` | 词法检查（`Psych::SyntaxError` 或前导 `\t` 行） | 逻辑行前导 `\t` 检查 | 首个含前导 Tab 的物理行 |
| `yaml_syntax_error` | `Psych::SyntaxError`（非 Tab 类） | 冒号缺失、未闭合引号/流式括号、缩进错位 | 异常语句行（裁剪到 `1..N`） |
| `yaml_duplicate_key` | mapping 中重复标量键 | 同级 mapping 中重复规范化键 | 重复出现的后键所在物理行 |
| `yaml_anchor_unsupported` | 存在 `node.anchor` | 行内出现 `&anchor` 标记 | 锚点节点起始行 |
| `yaml_alias_unsupported` | `Psych::Nodes::Alias` | 行内出现 `*alias` 标记 | 引用节点起始行 |
| `yaml_block_scalar_unsupported` | 标量 `style` 为 `LITERAL`/`FOLDED` | 值起始为 `|` / `>`（含 `|-`/`>+` 等） | 块标量起始行 |
| `yaml_ambiguous_scalar` | 未加引号的 `yes/no/on/off/y/n`、十六进制、下划线数字、六十进制 | 未加引号的同集合标量（含未加引号的流式元素） | 该标量所在行 |
| `yaml_size_limit` / `yaml_depth_limit` | 文本字节/行数/AST 深度超上限 | `MAX_BYTES` / `MAX_LINES` / `MAX_DEPTH` 超限 | 超限行或 `None` |

### 1.4 `_node()` 二阶段拆解与全量报错（H2）

当前 `_node()` 在 DNS 解析 `_endpoint(...)` **之后**才做静态字段校验（导致无网环境或域名错误掩盖后面的 cipher/TLS/UUID/password/Reality/Hysteria2 错误）。本方案将节点验证拆分为严格的 **Phase 1（零 DNS 纯静态校验）** + **Phase 2（DNS 解析与规范化装配）**：

- **Phase 1 — 零 DNS 静态全量采集**（对每个节点顺序执行所有可检查项，将每项错/警 append 到 `issues`，绝不在首错返回）：
  1. 节点类型检查（必须为 mapping、`type` 为受支持闭集枚举）；
  2. 未知配置项键检查（白名单对比，未知键报 `unsupported_proxy_option`；若 `key_path` 回退为 `proxies[{idx}]`）；
  3. 通用基础字段：`name` 非空安全文本、`server` 语法合法（主机名/IPv4/IPv6 格式合法；若是直接 IP 字面量则同步做私网/环回/保留网段检查，不发起 DNS）、`port` 为严格 `int` 且 `1..65535`（支持 `ports`/`mport` 时校验 Hysteria2 端口段语法）；
  4. **全量协议静态校验（全部从原 `_endpoint()` 之后前移至此阶段）**：
     - `anytls`：`password` 非空、`tls`/ALPN/fingerprint/`client-fingerprint`/`skip-cert-verify`（含 TLS 关闭告警 `insecure_tls_skip_verify`）、`dialer-proxy` 引用名格式；
     - `ss` / `shadowsocks`：`cipher` 白名单（AEAD / 2022-blake3 系列）、`password`（含 2022 base64 长度检查）、`udp-over-tcp`/`plugin` 限制；
     - `vless`：`uuid` 格式、`flow` 枚举、`network`（`tcp`/`ws`/`grpc` 及 `ws-opts`/`grpc-opts`）、`tls`/`reality-opts`（`public-key`/`short-id`）、`packet-encoding`、`fingerprint`、`skip-cert-verify`；
     - `trojan`：`password`、`network`、`ws-opts`/`grpc-opts`、`tls`/`sni`/`servername`/`fingerprint`/`skip-cert-verify`；
     - `hysteria2`：`password`、`ports`/`mport`、`up`/`down` 带宽格式、`obfs`/`obfs-password`、`sni`/`alpn`/`fingerprint`/`skip-cert-verify`；
     - `tuic`：`uuid`、`password`、`congestion-controller`、`udp-relay-mode`、`version`、`alpn`/`sni`/`disable-sni`/`reduce-rtt`/`skip-cert-verify`；
  5. **跨节点静态一致性与链式 DAG 检查**（`_plan_chain` / `dialer-proxy`）：
     - 全集内重复 `name` 报错（定位到重复节点的 `proxies[{idx}].name`）；
     - `dialer-proxy` 目标缺失（含选集外缺失）、自引用、环路、`>2` 跳限制均产生独立结构化 issue。

- **Phase 2 — DNS 解析与 Mihomo/策略产物生成**：
  - 仅在 Phase 1 产生 **0 个 `error` 级 issue** 且 `allow_resolve=True` 时执行 `_endpoint(...)` 解析 `server`；若 `allow_resolve=False`（`inspect` 预检），**跳过任何外网/系统 DNS 解析**。
  - 若 `_endpoint(...)` 遇到 DNS 解析失败或解析结果为私网/环回地址，收集所有节点 DNS 错误为统一 `VPNValidationIssue` 后抛出聚合 `VPNConfigurationError(message, issues=...)`。
  - 通过后应用 `default_name`（`proxy-1 .. proxy-k`）组装输出。
  - **等价不变式**：任何在 `v1.7.17` 校验通过的合法输入，经 Phase 1 + Phase 2 生成的 `private_json`、`endpoints`、`summary`、`vpn_store.store_saved` 与 `load_configuration` 回放结果与 `v1.7.17` **逐字节完全一致**。

### 1.5 `>16` 节点选择与执行流水线（H3, L3）

1. **严格载荷 schema**：
   - `POST /api/preinstall/vpn/inspect` 仅接受与 `validate` 相同的输入模式，但允许 `yaml` / `yaml_path` 最高解析 `MAX_INSPECT_NODES = 128` 个节点，`allow_resolve` 固定 `False`。禁止传 `input_mode='vm'`。
   - `POST /api/preinstall/vpn/validate` 与 `POST /api/debian/vms/<name>/vpn` 在 `input_mode in ('yaml', 'yaml_path')` 时允许附加可选参数 `selected_indices`（仅前端勾选时发送；未勾选时请求体不带该字段以保持既有回归测试 `deepEqual` 契约）及可选 `inspect_token`。
   - `input_mode == 'fields'` 禁止 `selected_indices`；`input_mode == 'vm'` 禁止任何多余键，保持 `_reuse_vpn()` 单一通用错误响应。
2. **三段式明确执行流水线**：
   - **Step A（全文件解析与顶层校验）**：解析完整 YAML（上限 128 节点）；采集顶层规范化警告（如自动忽略 `proxy-groups`/`rules`/`dns` 等 Clash 规则段），检测全文件节点重名映射。
   - **Step B（严格筛选 `selected_indices`）**：若传入 `selected_indices`，校验其必须为 `list[int]`（排除 `bool`）、非空、`1 <= len <= 16`、严格递增（`selected_indices[i] < selected_indices[i+1]`）且全在 `1..total_nodes` 内。**不传 `selected_indices` 且 `total_nodes > 16` 时**：若为 `inspect` 返回全量诊断及 `over_limit=True`；若为 `validate` 返回含 `over_limit=True, node_count=N, max_nodes=16` 与 `too_many_nodes` error 的聚合错误，不截断、不默认前 16 条。
   - **Step C（子集重编号与两阶段校验）**：按 `selected_indices` 抽出子集，将内部生成序号重编号为 `1..k`（`proxy-1 .. proxy-k`）并**保留 Step A 的顶层规范化 warning**；诊断报错中 `issue.node_index` 与 `key_path` 使用**原 YAML 1-based 序号**以便用户回文件定位，而输出 Mihomo JSON 与 `summary` 使用规范化 `1..k` 序号，确保 `vpn_store.store_saved` 和 `_check_policy` 回放完全一致。若选中节点通过 `dialer-proxy` 引用了**未被选中**的节点，报 `dialer_proxy_unselected`。
3. **TOCTOU 防护 `inspect_token`（L3）**：
   - 仅当 `input_mode == 'yaml_path'` 且走 `inspect` 时，由 `manager.py` 进程启动随机 `secrets.token_bytes(32)` 密钥对 `(resolved_path, st_dev, st_ino, st_size, st_mtime_ns)` 计算 HMAC-SHA256 十六进制标签返回为 `inspect_token`（不泄露任何路径或文件内容）。
   - 用户后续带着 `yaml_path` + `selected_indices` + `inspect_token` 调用 `validate` 或绑定 VM 时，核对当前文件 `stat` 与原 HMAC 是否一致；若文件已被修改则拒绝并返回 HTTP `409` `yaml_file_changed`（提示用户重新点击检查后再导入）。

### 1.6 API 边界与前端适配（M3, M4）

- `manager.py`：
  - `is_vpn_wire_route` 纳入 `'/api/preinstall/vpn/inspect'`。
  - `VPNStoreError` 增加 `code: str = 'vpn_store_error'` 与 `issues: tuple[VPNValidationIssue, ...] = ()`；`_check_policy` 内部回放失败时转为固定结构化 error `code='store_replay_failed'`。
  - `validate_vpn`（`595-609`）与 `POST /api/debian/vms/<name>/vpn` 在捕获 `VPNConfigurationError`/`VPNStoreError` 时**保留原顶层安全错误文案** `'节点或 YAML 未通过校验；请检查本地文件路径、权限及模板中的协议和节点字段。'` 与 error code `'vpn_validation_failed'`，并通过现有 `AppError(..., details=...)`（`1857-1859` 已自动序列化 `details`）挂载脱敏结构化字段 `{'issues': [...], 'error_count': int, 'warning_count': int, 'over_limit': bool, 'node_count': int | None, 'max_nodes': int}`。
- `static/debian.js` & `static/preinstall.js`：
  - `debian.js` 的 `req()` 抛出错误时附加 `err.details = data.details || null`；
  - `preinstall.js` 与 `debian.js` 的 VPN 弹窗在收到 `err.details?.issues` 或调用 `/api/preinstall/vpn/inspect` 后，使用 `document.createElement` + `textContent` 纯 DOM 渲染可折叠多行诊断列表（序号、行号、字段位置、封闭中文提示与建议；**始终忽略 `err.message`，绝不使用 `innerHTML`**）；当节点总数 `17..128` 时显示节点勾选面板，全选/勾选最多 16 个后即可绑定与保存。

---

## 2. G06：磁盘空间预检、HTTP `Range` 断点续传与下载缓存清理

### 2.1 磁盘空间双层预检（M7）

在 `debian_artifacts.py` 新增 `check_disk_space(target_dir: Path, required_bytes: int, *, purpose: str, allow_macos_important_usage: bool = False) -> dict`：

1. **解析目标卷**：解析 `target_dir`（若尚不存在则向上回溯至首个存在的祖先目录，要求非 symlink/reparse），确认对应真实挂载卷。
2. **明确容量计算公式**：
   - 下载单制品（`ensure_debian_base_tar` / `ensure_mihomo_linux` / `ensure_debian_gvproxy`）：
     $$\text{required} = \max(0, \text{expected\_size} - \text{valid\_partial\_bytes}) + 512\,\text{MiB}$$
   - 母镜像构建（`build_golden_template` 在 `preparing_tools` 之前与解压前执行，统一核对 `debian_root(state_dir)` 所在卷，跨卷传入 `staged_tar` 时仅计入临时工作区目标卷开销）：
     $$\text{required} = \text{tar\_dl\_remaining} + \text{work\_disk\_peak}\,(5\,\text{GiB}) + \text{import\_copy\_peak} + \text{safety\_headroom}\,(2\,\text{GiB})$$
     其中：
     - macOS APFS 同一文件系统支持 `clonefile` 写时复制导入：`import_copy_peak = 0.5 GiB`（约 `7.5 GiB` 总下限）；
     - Windows（`qemu-img convert` 复制为 `qcow2`）或非 CoW 跨卷场景：`import_copy_peak = 5 GiB`（约 `12.5 GiB` 总下限）。
3. **macOS 可清除空间处理策略（Hard-block vs Warn）**：
   - 基线用 `os.statvfs(ancestor).f_bavail * f_frsize` 得 `strict_free_bytes`。
   - 当 `sys.platform == 'darwin'` 且 `allow_macos_important_usage=True` 且 `strict_free_bytes < required_bytes` 时：若 `GoldDebianVM` CLI 可执行（支持 `--volume-important-bytes <path>` 基于 `NSURLVolumeAvailableCapacityForImportantUsageKey` 查询，1s 超时降级），读取 `important_free_bytes`；
   - 若 `important_free_bytes >= required_bytes`：**不阻断**，置 `warning = True` 并向构建进度与日志汇报提示「可用物理空间紧张，依赖 macOS 回收可清除空间」；
   - 若两者均 `< required_bytes`（或非 macOS / helper 不可用时 `strict_free_bytes < required_bytes`）：**强阻断**，抛出 `DebianArtifactError('insufficient_disk_space', ...)`（HTTP `409`，含 `available_mib` 与 `required_mib`）。

### 2.2 按源隔离的 HTTP `Range` / `If-Range` 断点续传（M5, M6, L1）

1. **`pinned_urlopen` 扩展（`debian_artifacts.py:402`）**：
   - 新增可选参数 `extra_headers: dict[str, str] | None = None`，严格白名单仅允许 `Range` 与 `If-Range`；
   - `_PinnedHTTPSRedirectHandler.redirect_request()` 在固定端口/HTTPS/SSRF 校验通过后，显式保留原始请求中的 `Range` 与 `If-Range` 头部，防止 GitHub Releases / 清华镜像等重定向到对象存储后丢失断点区间。
2. **断点续传源选择策略（M5：方案 a「按源文件名隔离 + 优先续传同源」）**：
   - 每个镜像源使用独立确定性临时文件：`.debian13-{arch}-{source_key}.tar.xz.part`（工具件为 `.mihomo-{version}-{arch}.gz.part` / `.gvproxy-{version}-{plat}.part`）及同目录私有元文件 `{part}.json`（`0o600`，字段 `{source_key, expected_sha256, expected_size, etag, last_modified, downloaded_bytes, updated_at}`）。
   - 在 `ensure_debian_base_tar` 选择候选列表时，若存在校验合法（非 symlink、单硬链 `nlink==1`、属主一致、`expected_sha256` 一致、`0 < size <= expected_size`）的 `.part` 文件且其 `source_key` 在本次允许的候选列表中，将对应 `source_key` 重排为首选；若该源本次续传失败，降级切换到下一候选源各自的 `.part` 文件，**从根源杜绝两个镜像源向同一个 `.part` 文件混写字节**。任意镜像源完成 SHA-256 全量校验并通过 `os.replace` 原子落盘为正式镜像后，立即清理同制品其他 `.part`/`.part.json` 残余文件。
3. **HTTP 状态码前置处理与安全打开写回（M6, L1）**：
   - 调用 `pinned_urlopen(..., extra_headers=...)` 时，必须在捕获通用 `OSError` 前单独捕获 `urllib.error.HTTPError`：
     - **`206 Partial Content`**：严格正则解析 `Content-Range: ^bytes (\d+)-(\d+)/(\d+|\*)$`：验证 `start == offset`、`end >= start`、若 total 非 `*` 则必须等于 `expected_size` 且 `offset + remaining <= expected_size`。若校验失败（如服务器返回错位范围），立即关闭并删除 `.part`/`.part.json` 后重试全量。
     - **`200 OK`**：镜像站不支持或忽略 `Range`；立即对已打开的 `fd` 执行 `os.lseek(fd, 0, os.SEEK_SET)` + `os.ftruncate(fd, 0)` 从字节 `0` 覆写，重置 `.part.json`。
     - **`416 Range Not Satisfiable`**：核对当前已 `fstat` 确认的 `offset`：若 `offset == expected_size`，**跳过下载直接进入 SHA-256 校验**；若 `offset != expected_size`（过长或失效），立即关闭并清理 `.part`/`.part.json` 后重头下载（每次尝试最多 1 次）。
   - **单 FD 原子校验写回与 Checkpoint（L1）**：打开 `.part` 时用 `pcompat.open_nofollow(..., os.O_RDWR | os.O_CREAT, 0o600)`；续传前检查 `os.fstat(fd)` 的 `(st_dev, st_ino, st_size == offset, st_nlink == 1)`（Windows 同步做 `verify_windows_owner`）。流式写入每满 `16 MiB` 执行 `os.fsync(fd)` 并原子替换 `.part.json`（`mkstemp` + `fsync` + `os.replace`）。`cancel_check()` 或 `_MIRROR_SLOW_WINDOW_SECONDS`（60 秒慢镜触发）中断前先刷新当前 `downloaded_bytes` 至磁盘再退出循环，确保已落盘字节可继续复用。
4. **`.part` 保留 vs 删除精确语义表**：

| 场景 | `.part` 与 `.part.json` 处理 | 理由 |
|---|---|---|
| 网络超时 / 读中断 / 慢镜像触发 | **保留**（fsync 当前字节） | 下次同源优先从断点续传 |
| 用户取消构建 (`cancel_check`) | **保留**（fsync 当前字节） | 用户重点构建无需重下已获数据 |
| HTTP `416` 且 `offset == expected_size` | **保留并直跳 SHA-256 校验** | 本地可能已完整，避免白丢几百 MiB |
| HTTP `200` | **原地 `ftruncate(0)` 覆盖** | 上游忽略 `Range`，回退全量 |
| HTTP `416` 且 `offset != expected_size` | **立即删除**后从 0 重下 | 本地断点失配 |
| `Content-Range` 头格式/边界不符 | **立即删除**后从 0 重下 | 防区间漂移损坏产物 |
| `verify_digest` SHA-256 不匹配 | **立即删除** | 断点数据存在比特损坏或上游被替换 |
| `.part.json` 损坏 / 哈希变更 / 非法 symlink / `nlink!=1` | **立即删除** | 拒绝不信任断点状态 |

### 2.3 受控下载缓存查看与清理（H4, L2）

1. **接口与返回格式**：
   - `GET /api/debian/cache`（复用或通过 `POST /api/debian/cache/clear` with `{"dry_run": true}`）：返回统计数字 **不含任何路径或文件名**：
     `{'ok': True, 'dry_run': bool, 'part_files_count': int, 'part_bytes': int, 'stale_dirs_count': int, 'stale_dirs_bytes': int, 'total_reclaimable_bytes': int, 'cleared_bytes': int}`。
2. **并发锁层次防死锁契约（H4）**：
   - 在 `debian_engine.py` 修复既有锁覆盖面：`prepare_golden('import')` 与 `prepare_golden('ensure-tools')` 也在检查完 `self.lock` / 登记 `operations['__golden__']` 之后取得 `_acquire_build_lock(self.state_dir)`（或在释放 `self.lock` 后立即获取 `build.lock`）；
   - 定义严格加锁偏序：**`Controller.lock`（仅内存态短暂检查） → 释放 `Controller.lock` → `_acquire_build_lock(state_dir, blocking=False)`**；严禁任何函数在持有 `build.lock` 时获取 `Controller.lock`；
   - `clear_download_cache` 执行步骤：
     1. 获取 `Controller.lock`：检查 `'__golden__' in self.operations`、任何 VM 处于 `'starting'`/存在运行操作、`golden_build_status().get('active')`；任一为真立即抛出 `409 busy`；若非 `dry_run` 则临时登记 `self.operations['__golden__'] = {'action': 'cache-clear', ...}`；释放 `Controller.lock`。
     2. 非阻塞尝试 `_acquire_build_lock(state_dir)`（`dry_run` 也尝试，若被占则返回 `409 build_in_progress`），在 `finally` 中解锁释放 `build.lock` 与 `operations['__golden__']`。
3. **绝对精准的文件清理白名单与非跟随统计（H4, L2）**：
   - `downloads/` 目录仅扫描直属文件，且**必须**满足严格正则表达式：
     - `^\.debian13-(?:arm64|amd64)(?:-[a-z0-9_-]+)?\.tar\.xz\.part(?:\.json)?$`
     - `^\.(?:mihomo|gvproxy)-[a-z0-9._-]+\.part(?:\.json)?$`
   - 删除前强制 `lstat()` 检查：`S_ISREG`、`nlink == 1`、`not is_reparse_or_symlink`、POSIX `st_uid == os.getuid()` 或 Windows `verify_windows_owner`。
   - `tmp/` 目录仅针对**无锁的** `gold-deb-builder-*` 过期工作目录调用 `_cleanup_stale_builder_dirs`（统计大小采用 `os.scandir` 显式 `follow_symlinks=False` + 条目与深度上限保护，防止恶意深度目录遍历 L2）。
   - **明确永不触碰名单**：已验签落盘的 `debian13-*.tar.xz`、`golden/`、`vms/`、`bin/`、`tmp/run-*`、`build.lock`。

---

## 3. G12：诊断单源脱敏故障摘要（M8, L4）

### 3.1 单一构建源与 Zero-Side-Effect 路径（M8）

在 `diagnostics.py` 抽离纯粹静态聚合函数：

```python
def _build_summary_obj(
    state_dir: Path,
    *,
    registry_snapshot: dict | None = None,
    macos_snapshot: dict | None = None,
    debian_snapshot: dict | None = None,
    proxy_port: int | None = None,
    dns_probe: bool = False,
) -> dict
```

- `export_diagnostics_bundle(...)` 调用 `_build_summary_obj(..., dns_probe=True)` 生成包内 `summary.json`（行为与现有测试兼容，保留桌面导出路径逻辑）；
- 新增 `collect_redacted_summary_only(state_dir, ...)` 固定传入 **`dns_probe=False`**，从根源上保证：
  1. **绝不**调用 `_check_dns_fake_ip_suspected()`（零外部/系统 DNS 探测，零端口等待）；
  2. **绝不**调用 `_resolve_desktop_dir()`（避免在 macOS 弹出或触发 Desktop 目录 TCC 权限检查）；
  3. **绝不**调用 `_ensure_private_diagnostics_dir()` 或 `_write_exclusive_zip()`（零磁盘写入）。

### 3.2 严格脱敏格式与限流（L4, M8）

- **单行 / 多行简短复制文本 `copy_text`**（固定 5 行左右，约 350 字符内）：
  - 包含：App 版本、OS 大类与架构（如 `macOS arm64` / `Windows amd64`，**省略具体系统小版本号、用户名与主机名**）、VM 统计总数与状态分布、Debian 母镜像/组件就绪标记、近条异常代码（`error_codes`）；
  - **字段安全门控**：所有放入 `copy_text` 的错误/原因代码必须经 `_clean_code(val)`（`^[a-z0-9_-]{1,48}$`）再映射为固定短代码/标签；**严格剔除** `proxy_port`、本地磁盘路径、IP、节点名与日志行原文（L4）。
- **端点与并发限流**：
  - 在 `manager.py` 注册 `GET /api/diagnostics/summary`（遵循现有回环地址与 `Authorization` token 鉴权）；
  - 通过模块级 `threading.Lock` 保护，配合 `1.0s` 单调时钟微缓存（`TTL = 1.0s`），防止前端频繁刷新或恶意高频请求打爆 `ps`/磁盘扫描线程。
- **前端界面（`static/index.html` + `static/diagnostics.js`）**：
  - 在 `#diagnostics-dialog` 内新增「查看脱敏故障摘要」卡片及「复制简短故障摘要」按钮（与既有「导出完整诊断包」按钮并列），使用 `textContent` 显示摘要并通过剪贴板 API 一键复制。

---

## 4. G07：Debian 无桌面共享目录协同运行模式

### 4.1 B1 决策与定位：无桌面共享目录协同模式（方案 a）

**明确选型方案（a）—— 零图形界面、零入站网络端口、基于宿主机共享目录与预置服务的自动化执行模式**：

1. **命名与 UI 如实告知文案（B1 要求 #1、#2）**：
   - UI 名称统一为**「纯 CLI 无桌面运行（共享目录协同 · 无 SSH / 无图形界面）」**；
   - 在启动确认说明与卡片提示明确告知用户：
     > *“本模式不启动桌面环境（Xtigervnc / Openbox / fcitx5 / Chromium / Claude Desktop），可显著降低内存与耗电；同时**不开放 VNC 与 SSH 端口，无法通过远程终端登录交互**。请在桌面模式下提前配置好客机自启服务/脚本，启动后通过挂载的 `/mnt/shared/<共享名>` 交换任务与产物，或查看串口启动日志。”*
2. **安全边界**：
   - 保持 `ssh_host_*` 删除状态（零 SSH daemon、零公钥注入面）；
   - `DebianPacketPolicy(..., vnc_port=None)` 对**所有**入站 TCP 端口实现零放行；`gv.yaml` 完全省略 `forwards:` 段；
   - **绝不**自动执行宿主机共享目录 `/mnt/shared/<name>` 中的任意文件（防止读写共享目录成为宿主机命令注入提权通道）；
   - 无需重构已有 `golden` 母镜像即可直接支持现有已完成构建的 Debian 13 镜像。

### 4.2 双端底层对称改造与凭证闭环（H5, H6, L6）

1. **`debian_policy.py`（H6，同时确保 `packet_policy.py` 保持 0 改动）**：
   - `DebianPacketPolicy.__init__(..., vnc_port: int | None = 5901, ...)`:
     - 若 `vnc_port is not None`，仍要求 `type(vnc_port) is int and 1 <= vnc_port <= 65535 and vnc_port != 53`；
     - `host_share_port` 校验仅在 `vnc_port is not None` 时排除 `vnc_port`；
     - `_data()` 第 173 行调整为：
       `management = (self._vnc_port is not None and p.protocol == 6 and peer == self.gateway_ip and local_port == self._vnc_port)`
     - 当 `vnc_port is None` 时，所有网关转发来的入站 TCP SYN 包均被策略直接 Fail-Closed 拦截（非 DHCP/ARP 一概丢弃）。
2. **`debian_launcher.py` 双端对称与凭证回执生命周期（H5, H6, L6）**：
   - CLI 参数新增 `--headless`（默认 `False`），同时作用于 macOS `run_vm(..., headless: bool = False)` 与 Windows `_run_vm_windows_qemu(..., headless: bool = False)`，并透传至 `_offline_policy(mac, vnc_port=None if headless else GUEST_VNC_PORT)`。
   - **统一 `secrets_nonce` 与 macOS VirtioFS 回执机制（H5）**：
     - 无论桌面模式还是无桌面模式，在 macOS `run_vm` 与 Windows `_run_vm_windows_qemu` 均生成 `secrets_nonce = secrets.token_hex(16)`（验证 `^[0-9a-f]{32}$`）；
     - 保持客机 `/dev/hvc0` 与 `/dev/ttyS0` 严格为 root 只写（不加 `chmod 0666`），非特权 `golduser` 无法伪造串口标记；
     - 在 `_guest_boot_script(..., headless=False, secrets_nonce=...)` 中：
       - **Secrets 消费后立即回执**：`virtiofs` 路径在完成 `/run/gold-vpn` 卸载（protected 成功/失败与 offline 分支均覆盖）以及（若非 headless）`/run/gold-vnc` 卸载后，立即由 root 向 `serial_dev` 写入 `GVM_SECRETS_CONSUMED=<secrets_nonce>`；`qemu-iso-davfs` 路径继续在卸载 `/run/gold-secrets` 后写入同一 `GVM_SECRETS_CONSUMED=<secrets_nonce>`；
       - **取消竞争性固定时间清理（消除 120s 误删风险）**：移除一切固定超时强删未消费凭证的逻辑；宿主轮询若在 120s 内未收到回执或 `vnc_ready` / `GVM_HEADLESS_READY`，仅写 `status['secrets_wipe_warning'] = 'consumption_receipt_missing'` 告警，而正常销毁仅发生在：(a) 收到匹配的 `GVM_SECRETS_CONSUMED=<secrets_nonce>`（Windows QMP 弹出 `dev-secrets` + `_secure_unlink`；macOS 擦除暂存 `vnc-pass`/`vpn-config.yaml`），(b) 桌面模式 `vnc_ready` 成立，或 (c) `finally` 退出清场。
   - **`headless=True` 在引导脚本及启动器内的精确行为**：
     - **跳过资源**：不生成/不挂载 `gvm-vnc`（macOS）或不在 `GVMSECRETS` ISO 写入 `vnc-pass`（Windows；若为 offline + 无共享目录 + headless，完全不创建与挂载 `GVMSECRETS` ISO，`has_secrets_media=False`）；
     - **跳过网络转发与剪贴板转发**：`gv.yaml` 完全省略 `forwards:` 节（L6，与 `debian_builder.py` 一致）；`DebianPacketPolicy` 传 `vnc_port=None`；Windows 分支跳过禁用剪贴板时的 `golduser` 剪贴板状态 root 转发代码块（`debian_launcher.py:778-795`）；
     - **无桌面客机执行块**：仅执行挂载共享目录（`/mnt/shared/<share>`）与 Mihomo/离线时钟设置；写入非涉密环境文件 `/run/gold-headless.env`（`0644`，含 `GOLD_HEADLESS=1` 与 protected 模式代理变量，供后台服务读取）；跳过所有 `Xtigervnc`/`openbox`/`fcitx5`/`chromium`/`claude-desktop`/剪贴板守护启动步骤；最后输出 `GVM_HEADLESS_READY=<secrets_nonce>`；
     - **启动器就绪检测 & `--self-test`**：不再启动 VNC 端口探活循环，改为在串口日志监控循环中等待 `GVM_SECRETS_CONSUMED=<secrets_nonce>`（当存在暂存凭证介质时）与 `GVM_HEADLESS_READY=<secrets_nonce>`；`--self-test` 模式下即以二者成功作为通过判据并执行有序关机。

### 4.3 控制器状态机、接口门禁与 UI 闭环（M9, L5, L7）

1. **`status.json` 新字段**：双端启动器初始化及每次刷新 `status.json` 均写入：
   - `'headless': bool(headless)`
   - 若 `headless=True`：`'vnc_port': None`, `'vnc_ready': False`, `'clipboard_effective': None`, `'clipboard_guest_enforced': None`。
2. **`debian_engine.py` 状态与门禁（M9, L5, L7）**：
   - `action()` 参数白名单新增 `'headless'`：`type(headless) is bool`，默认 `False`；**仅当 `act == 'start'` 时允许传入**，其余 action 传入非缺省/任意 `headless` 均报 `400`；
   - `_spawn_launcher` 源码能力探测增加 `'--headless'` 标志检查：若请求 `headless=True` 且启动器脚本缺少 `--headless`，**Fail-Closed** 直接返回 `409 launcher_outdated`（与旧版辅助引擎报错风格一致），绝不降级成桌面启动；
   - **过渡态预约保留（L5）**：`self.operations[name] = {'action': 'start', 'headless': headless, ...}`；在 `state()` 中：
     - `vm_state == 'starting'` 且尚未读到本次 `status.json` 前，`headless_effective = bool(op.get('headless', False))`；
     - 有 live `status` 时，`headless_effective = bool(status.get('headless', False))`；停机时为 `False`；
     - 输出 `clipboard_applicable = not headless_effective`，当 `headless_effective=True` 时 `clipboard_effective=None`、`clipboard_guest_enforced=None`；
   - **桌面相关 action 严格阻断（M9, L7）**：在 `with self.lock:` 内部、抢占 `self.operations[name]` 与探测 gvproxy/VNC 之前，对 `open-vnc`、`copy-vnc-password`、`reveal-vnc-password` 检查 `if vm_state in ('starting', 'running', 'stopping') and headless_effective:` -> 抛出 `DebianControllerError('此虚拟机当前以纯命令行无桌面模式运行，未启动图形桌面', 'headless_mode_no_desktop', 409)`（停机状态下的 `copy-vnc-password`/`reveal-vnc-password` 保留既有行为不变）。
   - `debian_launcher.py` / `debian_engine.py` 在 `headless=True` 时完全跳过串口剪贴板强制标记扫描，节省无谓轮询并消除错配告警。
3. **`static/debian.js` 状态与操作渲染（M9）**：
   - `chipFor(vm)`（`1606`）：区分 `vm.headless_effective ? '运行中 · 纯 CLI（无桌面）' : (vm.vnc_ready ? '运行中' : '运行中 · 桌面还在启动')`；
   - `renderCard(vm)`（`1790`）：当 `vm.clipboard_applicable === false` 时显示 `剪贴板：纯 CLI 模式未启用`（避免触发“本次启动状态未知”及“强制状态未知”警告）；
   - `actionsFor(vm)`：停机状态下除主按钮「启动桌面」外，在操作菜单（或次按钮）提供「纯 CLI 无桌面启动…」，点击后给出不含 SSH/VNC 的明确说明；运行 `headless_effective=True` 时隐藏「打开桌面」「复制/显示桌面密码」；
   - `cardModel(vm)`（`1764`）与 `navSig`（`2095`）纳入 `Boolean(vm.headless_effective)` 与 `vm.clipboard_applicable !== false`。

---

## 5. 回滚策略与验收测试矩阵

### 5.1 回滚策略

- 所有改动严格限定在独立特性分支 `feat/p0-ux-headless`，不改动既有 `packet_policy.py`（macOS `PACKET_SHA256` 校验保持原样）及现有 `golden` 母镜像结构。
- 若发现单功能异常：
  - **G01**：可独立保留 `_node` Phase 1/2 重构或回退 `inspect` 路由与前端订阅筛选组件，不影响既有单节点/<=16节点 `validate` 语义；
  - **G06**：`.part` 续传可在 `ensure_debian_base_tar` 无断点时退化为全量直写，`clear_download_cache` 仅清理白名单 `.part` 文件，绝不影响已安装镜像；
  - **G12**：`/api/diagnostics/summary` 与既有诊断导出完全解耦；
  - **G07**：`headless` 默认 `False`，不影响既有桌面模式任何启动路径与数据结构。

### 5.2 验收与回归测试矩阵

| 领域 | 测试文件与关键用例 |
|---|---|
| **G01 解析器与全量报错** | `tests/test_vpn_config.py` & `tests/test_safe_yaml.py`：<br>1. 双解析器对齐矩阵测试（同一异常语料在 macOS Ruby `Psych` 与 Windows `safe_yaml` 返回同一 `code` 与物理 `line`，含 Tab、重复键精确行号、EOF 语法截断、锚点/别名、块标量、歧义标量 `yes`/`0x1F`/`1_000`/`1:30`）；<br>2. `_node()` Phase 1 前置验证：多节点混合坏端口/坏密码/坏 cipher/坏 UUID/缺失 `dialer-proxy`/`skip-cert-verify` 关闭 TLS + 私网 IP，**无 DNS 请求**即可一次性返回全部定位错误的 `VPNValidationIssue`；<br>3. `key_path` 闭集测试（未知键不泄漏键名）、`inspect` 未知 `type` 返回 `None`；<br>4. 合法输入与 `v1.7.17` 产物逐字节一致 + `vpn_store.store_saved` / `_check_policy` 回放全绿。 |
| **G01 >16 节点筛选与边界** | `tests/test_manager.py` & `tests/test_preinstall_ui.js`：<br>1. 30 节点订阅通过 `/api/preinstall/vpn/inspect` 成功汇总（仅返回脱敏摘要），`selected_indices=[2, 18, 25]` 通过重编号 `1..3` 保留顶层警告且正确报错引用未选中 `dialer-proxy`；<br>2. `yaml_path` + `inspect_token` 在原文件被修改后返回 `409 yaml_file_changed`；<br>3. `vm` 模式传 `selected_indices` 与其余非法参数保持**唯一相同单句错误**与 `details=None`；<br>4. `preinstall.js` 既有 `deepEqual`（默认无 `selected_indices`）与忽略 `err.message`、禁用 `innerHTML` 测试全数通过并新增多错展示测试。 |
| **G06 预检/续传/清理** | `tests/test_debian_artifacts.py` & `tests/test_debian_builder_and_launcher.py`：<br>1. 磁盘预检：正常通过、APFS clone vs non-CoW 阈值阻断（`409 insufficient_disk_space`）、macOS purgeable space 告警不误杀；<br>2. 本地 HTTP 测试桩：`206` 精确 `Content-Range` 分段续传、`200` 退回从头覆盖、`416` 已完成直跳 SHA-256 校验、`416` 错位清除重下、`Content-Range` 错位丢弃；<br>3. 多镜像不混写验证（source 1 失败 `.part` 隔离，优先续传匹配 source，成功后清理兄弟 `.part`）；<br>4. `clear_download_cache`：`build.lock` 持有或活跃任务报 `409`、保留已验签 `.tar.xz`/`golden`/`vms`/`bin`/`tmp/run-*`、仅删除正则匹配 `.part`/`.part.json` 与无锁旧工作目录、忽略 symlink/`nlink>1`、`dry_run` 无路径泄露。 |
| **G12 脱敏故障摘要** | `tests/test_diagnostics.py` & `tests/test_manager.py`：<br>1. `collect_redacted_summary_only` 验证不触碰 `_check_dns_fake_ip_suspected`、不触发 `_resolve_desktop_dir`（零 Desktop TCC）、不落盘 zip；<br>2. 断言 `copy_text` 不含文件路径、IP、用户名、节点名、`proxy_port`、系统详细小版本号，且动态异常文本经闭集码表过滤；<br>3. `GET /api/diagnostics/summary` 验证未鉴权 `401`/限流缓存命中。 |
| **G07 无桌面共享目录模式** | `tests/test_debian_policy.py` & `tests/test_debian_builder_and_launcher.py` & `tests/test_debian_engine.py` & `tests/test_debian_ui.js`：<br>1. `DebianPacketPolicy(..., vnc_port=None)` 丢弃含 `5901` 在内的一切入站 TCP 连接，`packet_policy.py` 保持不变；<br>2. macOS `virtiofs` 与 Windows `qemu-iso-davfs` 双端启动器测试：验证 `headless=True` 不生成 `vnc-pass`、不写入 `gv.yaml` `forwards:`、不触发 Windows 禁用剪贴板 root 转发、正确接收带 `secrets_nonce` 的 `GVM_SECRETS_CONSUMED` 与 `GVM_HEADLESS_READY` 后立即安全擦除暂存凭证、无竞争性 120s 删凭证；<br>3. **端到端共享目录协同验收用例（B1 要求 #3）**：通过模拟无桌面启动器 + 共享目录，在宿主机投递任务文件至挂载目录，模拟客机预置脚本读取并写回结果文件后正常收结果与关闭 VM，全程确认零 VNC 监听端口、零桌面进程指令、`headless_effective=True`；<br>4. 状态机与门禁：`open-vnc`/`copy-vnc-password`/`reveal-vnc-password` 在 headless 运行/启动/关机态均前置返回 `409 headless_mode_no_desktop`；旧版缺少 `--headless` 启动器 Fail-Closed 返回 `409 launcher_outdated`；`clipboard_applicable=false` 时 JS 卡片无状态未知误报、状态芯片显示「运行中 · 纯 CLI（无桌面）」。 |

---

## 6. 首轮独立评审意见响应对照表（`REVIEW_PLAN_010` 闭环追踪）

| 编号 | 级别 | 核心意见摘要 | 本版方案修订落点 |
|---|---|---|---|
| **B1** | 阻断 | 无桌面模式无 SSH/交互路径且缺明确选型、UI 说明与 E2E 用例 | §4.1（选用共享目录无端口模式并定名「纯 CLI 无桌面运行（共享目录协同 · 无 SSH / 无图形界面）」）、§5.2（增加共享目录任务投递取回 E2E 用例） |
| **H1** | 高危 | `inspect` 未约束 `type` 闭集枚举、边界缺响应校验 | §1.2（`KNOWN_SUPPORTED_TYPES`/`KNOWN_UNSUPPORTED_TYPES` 闭集映射，未知置 `None`） |
| **H2** | 高危 | `_node()` 多项静态校验位于 `_endpoint()` DNS 之后 | §1.4（全量静态协议字段前移至零 DNS Phase 1，DNS 仅留 Phase 2，保持字节等价） |
| **H3** | 高危 | `>16` 筛选与重编号、顶层警告保留及 `vm` 模式边界模糊 | §1.5（三段式全文件→校验升序 `selected_indices`→重编号 `1..k` 流水线，`vm` 禁用并保持单句错） |
| **H4** | 高危 | 缓存清理并发加锁顺序缺失、`dry_run` 泄露与误删风险 | §2.3（`Controller.lock` → `build.lock` 严格偏序、`prepare_golden` 补锁、严格白名单、`dry_run` 零路径） |
| **H5** | 高危 | macOS 缺 `secrets_nonce`、120s 定时删凭证存在竞争条件 | §4.2（双端统一 `secrets_nonce` + `GVM_SECRETS_CONSUMED`、移除 120s 删凭证改为告警、保留桌面与退出清场） |
| **H6** | 高危 | `debian_policy` 未设计 `vnc_port=None` 及 Windows QEMU 未对称参数化 | §4.2（`DebianPacketPolicy` 支持 `vnc_port=None`、Windows QEMU 全程支持 `headless` 与可选 `GVMSECRETS`） |
| **M1** | 中危 | Ruby 栈反转/行号/报错吞没及 Windows `safe_yaml` 缺物理行号对齐 | §1.3（Ruby 文档序递归/`start_line+1`/重复键精确行号/退出码 `3` 封闭令牌；`safe_yaml` 物理行跟踪；对照矩阵） |
| **M2** | 中危 | `key_path` 或泄露未知 YAML 键、数量元数据误放单条 issue | §1.2（`ALLOWED_ISSUE_KEYPATH_OPTIONS` 封闭模板与未知键回退 `proxies[i]`；上限置顶层 `details`） |
| **M3** | 中危 | `AppError.details` 已有机制未复用、`is_vpn_wire_route` 缺 `inspect`、`VPNStoreError` 无代码 | §1.6（直接复用 `AppError.details`、`is_vpn_wire_route` 纳入 `inspect`、`VPNStoreError` 增 `code` 与 `store_replay_failed`） |
| **M4** | 中危 | 前端 `preinstall.js` 既有 `err.message` 忽略与 `deepEqual` 兼容 | §1.6（保留忽略 `err.message`、未勾选不传 `selected_indices`、零 `innerHTML`） |
| **M5** | 中危 | 多镜像共享 `.part` 可能跨源混写字节 | §2.2（`source_key` 独立命名、同源优先排序续传、成功后清理其余 `.part`） |
| **M6** | 中危 | `pinned_urlopen` 重定向丢 `Range`/`If-Range`、`416` 处理与状态矩阵缺 | §2.2（重定向保头、`HTTPError 416` 前置分支、`206`/`200`/`416` 与保留删除精确表） |
| **M7** | 中危 | 构建总所需磁盘估算公式与 macOS purgeable 策略不明 | §2.1（APFS `clonefile` vs 非 CoW 复制精确公式；`important_free_bytes` 告警与 `statvfs` 阻断区分） |
| **M8** | 中危 | 诊断摘要与导出未单源解耦，有 DNS/Desktop TCC 副作用及缺限流 | §3.1–3.2（`_build_summary_obj(..., dns_probe=False)` 零 DNS/零 TCC/零写盘 + `1s` TTL 锁缓存） |
| **M9** | 中危 | 启动器缺 `headless` 状态上报、缺 `--headless` 降级保护、`open-vnc`/剪贴板/前端渲染未闭环 | §4.2–4.3（双端 `status.json`、`launcher_outdated` Fail-Closed、前置于 lock 内拦截 `open-vnc`、`clipboard_applicable`、卡片/芯片更新） |
| **L1–L7** | 低危 | 单 fd `fstat` 核对、`stale_dirs` 防递归符号链接、`inspect_token` 防 TOCTOU、`copy_text` 去 `proxy_port`/小版本号与代码闭集过滤、并发过渡态保留 `headless`、`gv.yaml` 省略 `forwards`、阻塞 `reveal-vnc-password` | 已分别并入 §2.2(L1)、§2.3(L2)、§1.5(L3)、§3.2(L4)、§4.3(L5,L7)、§4.2(L6) |
