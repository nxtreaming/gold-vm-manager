# PLAN_010: P0–P1 环境可靠性与无桌面轻量模式设计方案（v3 修订版）

> 版本：`v3.1`（对应 `REVIEW_PLAN_010_v3_p0_ux_headless_hardening.md` 最终清零版）
> 分支：`feat/p0-ux-headless`（基于 `origin/main` `v1.7.17` / `1aa6488`）
> 范围：**G01**（VPN/YAML 全量聚合体检与 >16 节点筛选）、**G06**（磁盘预检、按源 HTTP `Range` 续传与安全清理下载缓存）、**G12**（单源零副作用脱敏故障摘要）、**G07**（Debian 无桌面后台运行模式 · 不可交互）
> 涉及源码范围：`vpn_config.py`、`safe_yaml.py`、`vpn_store.py`、`manager.py`、`debian_artifacts.py`、`debian_builder.py`、`debian_policy.py`、`debian_launcher.py`、`debian_engine.py`、`GoldDebianVM.swift`、`diagnostics.py`、`static/index.html`、`static/debian.js`、`static/preinstall.js`、`static/diagnostics.js` 及配套单测/回归测试。

---

## 0. 背景与总目标

基于 `v1.7.17` 源码与问题分析，本方案在不突破既有任何安全边界与既有回归契约的前提下，解决以下 4 类用户高频痛点：
1. **G01**：订阅与 YAML 导入报错仅暴露第 1 处错误、无网环境被 DNS 阻断掩盖静态配置错误、`>16` 节点文件无可视化筛选；
2. **G06**：macOS/Windows 大文件下载无预检、无按源安全 `Range` 断点续传、缺少安全受控的缓存清理入口；
3. **G12**：导出完整诊断包过重且需触发系统目录检查，缺少轻量零副作用一键复制摘要；
4. **G07**：Debian 13 VM 在不需要图形界面的后台执行场景仍常驻 Xtigervnc/Openbox/Chromium，并保持开放入站管理端口与冗余内存开销。

**v3 核心承诺**：完整闭环二审全部 **1 条阻断（R-B1）、2 条高危（R-H1–H2）、8 条中危（R-M1–R-M8）、10 条低危（R-L1–R-L10）**，同时**本期不新增任何代理协议、传输方式或节点配置项**。

---

## 1. G01：VPN / YAML 全量聚合体检与 >16 节点筛选

### 1.1 安全红线

1. `input_mode == 'vm'` 的 `_reuse_vpn()` 路径保持**单一固定错误文本**且 `details=None`，禁止传入 `selected_indices`。
2. 任何响应字段（`message`、`hint`、`key_path`、`code`、`node_summaries[i].type`）**严禁**包含原始 YAML 键/值、未知配置项键名、节点名、服务器地址、密码、UUID、文件路径、OS 异常原文或越界索引值。
3. `preinstall.js` 与 `debian.js` 始终忽略 `err.message`，仅用 `document.createElement` + `textContent` 渲染经码表过滤的 `err.details.issues`，绝不使用 `innerHTML`。

### 1.2 闭集枚举与不可变诊断结构（R-H1, R-M2, R-L3）

在 `vpn_config.py` 从现行代码直接派生常量，禁止手写拼写分歧：

```python
KNOWN_SUPPORTED_TYPES = frozenset(SUPPORTED_TYPES)
# 实测 SUPPORTED_TYPES == ('anytls', 'http', 'hysteria2', 'socks5', 'ss', 'trojan', 'tuic', 'vless')

KNOWN_UNSUPPORTED_TYPES = frozenset({
    'vmess', 'wireguard', 'ssr', 'shadowsocksr', 'shadowsocks',
    'snell', 'hysteria', 'direct', 'reject',
})

ALLOWED_ISSUE_KEYPATH_OPTIONS = (
    frozenset().union(*_OPTIONS.values())
    | frozenset({'reality-opts.public-key', 'reality-opts.short-id'})
)

@dataclass(frozen=True)
class VPNValidationIssue:
    severity: Literal['error', 'warning', 'info']
    code: str
    key_path: str
    node_index: int | None
    line: int | None
    message: str
    hint: str | None = None
```

- **闭集与大小写严格对齐（R-H1）**：
  - 单元测试强制断言 `KNOWN_SUPPORTED_TYPES.isdisjoint(KNOWN_UNSUPPORTED_TYPES)`。
  - `inspect` 摘要中的 `node_summaries[k]` 字段严格限定为 `{'index': int, 'type': str | None, 'supported': bool, 'chain_exit_only': bool, 'status': 'ok' | 'warning' | 'error', 'issue_codes': list[str]}`。
  - `type` 检查**严格区分大小写精确匹配**（不转小写，保持与 `tests/test_vpn_config.py:146-149` 一致）：仅当 `raw_type in KNOWN_SUPPORTED_TYPES`（此时 `supported = True`）或 `raw_type in KNOWN_UNSUPPORTED_TYPES`（此时 `supported = False`）时输出该常量串；其余一切值（如 `'TUIC'`、`'sk-PRIVATE...'`、`'<img onerror>'`、4096 字节超长串或非字符串）一律输出 **`None`** 并附加 `unsupported_proxy_type`。
  - 对 `raw_type in CHAIN_ONLY_TYPES` 且无其他静态错误时，设定 `chain_exit_only = True` 并附加 `chain_only_proxy_type`（`severity='info'`），固定提示：「SOCKS5/HTTP 只能作为链路末跳出口：必须通过 `dialer-proxy` 指定一个加密节点作为上游，不能单独使用，也不能作为其他节点的上游」，避免用户单选或误作上游后在 `validate` 才失败。
- **封闭 `key_path` 与元信息放置（R-L3, M2）**：
  - `key_path` 只能取 `'root'`、`'yaml'`、`'proxies'`、`f'proxies[{idx}]'` 或 `f'proxies[{idx}].{opt}'`（其中 `idx >= 1` 且 `opt in ALLOWED_ISSUE_KEYPATH_OPTIONS`）；未知选项键固定归入 `f'proxies[{idx}]'` + `unsupported_proxy_option`。
  - 节点总数限制信息（`node_count`、`max_nodes=16`、`max_inspect_nodes=128`、`over_limit`、`truncated`、`issues_truncated`）仅存于顶层 `details` 字典，绝不混入单条 issue。

### 1.3 双平台 YAML 解析器行号与错误码对齐（R-M3, R-L5）

1. **macOS Ruby `Psych`（`_RUBY_YAML`）**：
   - 将 LIFO 栈改为确定性**递归文档序遍历**；
   - 使用 `node.start_line + 1`（1-based）；
   - 映射重复键定位到**重复出现的后键节点自身的 `key_node.start_line + 1`**；
   - `Psych::DisallowedClass` 映射为固定码 `yaml_disallowed_class`（行号 `None`）；
   - `Psych::SyntaxError` 行号裁剪到 `[[e.line.to_i, 1].max, total_lines].min`；
   - 错误时以**退出码 `3`** 输出 `stdout` 封闭单行令牌 `E:<code_token>:<0_or_line>`（继续保持 `stderr=DEVNULL`）；Python 端读取 `stdout` 限制 **<= 64 字节**，并以正则 **`^E:([a-z0-9_]{1,40}):(0|[1-9]\d{0,5})$`** 校验后查静态码表映射，`0` 转为 `line=None`。
2. **Windows 纯 Python `safe_yaml.py`**：
   - 解析器行结构改为保留 `(lineno, indent, content)`，跨行流式结构（`[...]`/`{...}`）保留起始物理 `lineno`；
   - `SafeYAMLError` 增加 `code: str` 与 `line: int | None`。
3. **双解析器对照矩阵与已知平台差异保留（R-M3 选方案 b）**：

| `code` | Ruby `Psych`（macOS） | `safe_yaml.py`（Windows） | 语义一致性 |
|---|---|---|---|
| `yaml_tab_indent` | 词法检测含前导 `\t` 物理行 | 逻辑行前导 `\t` 检查 | 两端一致（首 Tab 行） |
| `yaml_syntax_error` | `Psych::SyntaxError`（裁剪到 `1..N`） | 冒号/引号/缩进/流括号语法错 | 两端一致 |
| `yaml_duplicate_key` | mapping 后键 `key_node.start_line + 1` | mapping 后键记录物理行号 | 两端一致 |
| `yaml_anchor_unsupported` | 节点含 `anchor` | 行内 `&anchor` | 两端一致 |
| `yaml_alias_unsupported` | `Psych::Nodes::Alias` | 行内 `*alias` | 两端一致 |
| `yaml_block_scalar_unsupported` | `LITERAL`/`FOLDED` 标量 | `|`/`>` 块标量头 | 两端一致 |
| `yaml_disallowed_class` | `Psych::DisallowedClass`（line=`None`） | 若触发非标准标签时等价拦截 | 两端保留 |
| `yaml_ambiguous_scalar` | **不拒绝**（保留现有 Psych 对 `yes`/`on` 等输入兼容性） | 拦截未引号 `yes/no/on/off`、`0x1F`、`1_000`、`1:30` | **已知平台差异**：仅 Windows 拒绝，保证 macOS 现有配置等价性不被破坏（R-M3） |
| `yaml_size_limit` / `yaml_depth_limit` | 文本字节/行数/AST 深度超限 | `MAX_BYTES` / `MAX_LINES` / `MAX_DEPTH` | 两端一致 |

### 1.4 现行 `_node()` 逐项静态迁移清单与二阶段拆解（R-H2）

为保证与 `v1.7.17` 完全等价（包括保留**未被引用的重名节点可正常通过**），将原 `_plan_chain`（`438-529`）、`_node`（`532-627`）、`_tls`（`338-355`）、`_chain_only_static`（`384-413`）、`_anytls_static`（`416-435`）及 `_parse_submission`（`685-751`）拆分为严格的**Phase 1（零 DNS 静态全量采集）**与**Phase 2（DNS 解析、跨地址冲突检查与装配）**。

> **总括不变式**：`_plan_chain` 和 `_node` 中现有的每一条 `_fail` 分支都**原样保留**，前移至 Phase 1 时只改变其执行时机（使错项全量聚合暴露），绝不放宽或收紧任何判定条件。

- **Phase 1（零 DNS、每项检查独立收集进 `issues`，不遇首错中断）**：
  1. **顶层与节点容器**：`Mapping` 检查、`proxies` 非空且 `len <= max_nodes`（校验模式 `16`，`inspect` 预检模式 `128`）、`_plan_chain`（`438-529`）：
     - 各节点 `type` 精确匹配 `SUPPORTED_TYPES`、`name` 文本检查（`proxies[i].name`）；
     - 未知选项键检查 `set(raw) - _OPTIONS[ptype]`（报 `unsupported_proxy_option`，`key_path='proxies[i]'`）；
     - **chain-only UDP 检查**：`CHAIN_ONLY_TYPES` 显式写 `udp: true` 时拒绝（`:456-457`）；
     - **VLESS Reality 不安全 TLS 互斥**：`vless` 带 `reality-opts` 时禁止 `skip-cert-verify: true`（`:463-466`）；
     - 链式关系（仅当存在 `dialer-proxy` 时）：`dialer-proxy` 类型与长度检查（`:476-477`）、**禁止引用 Mihomo 内置保留出站名 `direct`/`reject` 等（`:478-479`，防绕过安全检查）**、目标必须存在（`dialer_proxy_missing` / `dialer_proxy_unselected`）、**仅当 `dialer-proxy` 目标在全文件 `name_counts` 中计数 > 1 时拒绝并报 `dialer_proxy_duplicate_target`（`:490-491`，不被任何 `dialer-proxy` 引用的重名节点照常放行！）**、禁止自指/成环/不得将 `CHAIN_ONLY_TYPES` 作为上游（`:497-500`）/链节点数上限 **`MAX_CHAIN_NODES = 4`**（`:18, :509-510`，超过 4 个节点报错）/启用 UDP 时上游不可为 `anytls` 且上游自身必须启用 UDP（`:512-522`）。
  2. **通用主机与端口静态检查**：
     - `server` 文本格式检查（`_text`）；仅接受 **公网 IPv4 字面量**或有效 DNS 主机名（若为 IPv4 字面量则同步做私网/环回/保留地址拒绝；**IPv6 字面量按现行 `_hostname` 规则继续拒绝**，不新增 IPv6 协议面，`:300-304`）；
     - `port` 整数校验 `_integer(port, 1, 65535)` **且显式拒绝 `port == 53`（`:298-299`）**；
     - `udp = _boolean(raw, 'udp', False)`（`CHAIN_ONLY_TYPES`，且不允许显式为 `True` `:454-458`）/ **`_boolean(raw, 'udp', True)`（加密类型默认 `True` `:460`）**。
  3. **协议静态字段（全数前移至 `_endpoint()` DNS 之前，严格对齐现行 `_OPTIONS`）**：
     - **`http` / `socks5`**：`_chain_only_static(raw)`（`384-413`，含 `username`/`password` 配对、`tls`/`sni`/`skip-cert-verify`）；
     - **`anytls`**：`_anytls_static(raw)`（`416-435`，`password` 非空、`idle-session-check-interval`/`idle-session-timeout`/`min-idle-session` 整数范围）+ `_tls(..., key='sni')`（含 `skip-cert-verify` 告警或阻断、`alpn`、`client-fingerprint`、`sni` 静态语法/IPv4 检查）；
     - **`ss`**：`cipher in SUPPORTED_SS_CIPHERS`（仅 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`，`:26`）、`password` 非空文本（`:376`）；
     - **`tuic`**：`uuid`（`_identity` `:358`）、`password`、`congestion-controller` 与 `udp-relay-mode` 枚举集合（`:567-572`）、`reduce-rtt`、`disable-sni` 显式拒绝（`:342-343`，唯一允许该选项的协议）、`request-timeout` / `heartbeat-interval` / `max-udp-relay-packet-size` 整数范围（`:574-579`）、`_tls(..., key='sni')`；
     - **`vless`**：`uuid`（`_identity`）、`tls` 必须开启（`:583-584`，`vless` 默认 `False`，缺省或 `False` 时拒绝）、`network == 'tcp'` 唯一合法（`:580-582`）、`flow` 与 `packet-encoding` 枚举取值（`:588-595`）、`reality-opts`（键集合必须**精确为** `{public-key, short-id}`；`public-key` 仅接受 43 字符 `[A-Za-z0-9_-]` 无填充 base64url，解码为非全零 32 字节且重编码一致；`short-id` 为 0–8 字节偶数位十六进制，`:600-609`）、`_tls(..., key='servername')`；
     - **`trojan`**：`password`、`tls` 必须开启（`:583-584`，`trojan` 默认 `True`）、`network == 'tcp'` 唯一合法（`:580-582`）、`_tls(..., key='sni')`；
     - **`hysteria2`**：`password`、`up`/`down`（范围 `1..100000` 整数 `:613-615`）、`obfs`（仅允许 `salamander`）及 `obfs-password`（`:616-619`）、`_tls(..., key='sni')`。

- **Phase 2（仅当 Phase 1 的 `error` 数为 0 且 `allow_resolve=True` 时执行 DNS）**：
  1. `_endpoint(raw, resolver, cache, warnings)`（`:295-319`）解析主机名为公网 IPv4（若任一失败，聚合所有节点 DNS 错误为统一 `dns_failed` 列表报错，Phase 1 有错误时 **DNS 调用次数严格为 0**）；
  2. `_tls` 默认 `servername`/`sni` 回退到 `default_name` 后的公网主机名/IP 检查（`:344-346`）；
  3. **`root_addrs & chained_addrs` 解析后端点冲突检查（`:741-742`）**（必须留在 Phase 2，因依赖解析后 IP）；
  4. `default_name` 补全与规范化产物装配（`private_json`、`endpoints`、`summary`、`_guest_policy`）。

### 1.5 `>16` 节点选择与 TOCTOU 防护（H3, R-M4, R-L4）

1. **三处严格键集合同步点（R-M4）**：
   - `manager.py`：
     - `POST /api/preinstall/vpn/inspect`：仅接受 `{'submission'}`（内部强制 `allow_resolve=False`），并将 `'/api/preinstall/vpn/inspect'` 加入 `is_vpn_wire_route`（`:1767`）；
     - `POST /api/preinstall/vpn/validate`（`:597`）：保持 `{'submission', 'allow_resolve'}` 不变。
   - `vpn_config.py`（`:697`）：`input_mode == 'yaml'` 允许 `{'input_mode', 'yaml_text'}` 或附加 `'selected_indices'`；`input_mode == 'fields'` 保持严格 `{'input_mode', 'nodes'}`。
   - `vpn_store.py`（`:591`）：`input_mode == 'yaml_path'` 允许 `{'input_mode', 'path'}` 或附加 `{'selected_indices', 'inspect_token'}`；`input_mode == 'vm'` 严格维持 `{'input_mode', 'vm'}`，传入 `selected_indices` 直接由 `_reuse_vpn()` 返回原唯一单句报错（`details=None`）。
2. **三段式流水线与约束（H3, R-M8, R-L4）**：
   - **Step 1**：对全文件（上限 `128` 节点）做顶层解析与全局 `name_counts` 统计，保留所有顶层规范化警告（忽略 `proxy-groups`/`rules` 等）。
   - **Step 2**：校验 `selected_indices` 必须为 `list[int]`（排除 `bool`）、`1 <= len <= 16`、严格递增、`1 <= x <= total_nodes`；**异常时不回显用户传入的索引数值**，仅返回固定文案与 `code='invalid_selection'`。当 `total_nodes > 16` 且未传 `selected_indices` 时，`validate` 拒绝对前 16 条自动截断，顶层返回 `over_limit=True, node_count=N, max_nodes=16`。
   - **Step 3**：抽取选中子集并按 `1..k` 生成规范 `proxy-1..proxy-k`，携带 Step 1 顶层警告与全集 `name_counts`（使引用全集中未选重名上游仍报 `dialer_proxy_duplicate_target`，而引用未选中单节点报 `dialer_proxy_unselected`，未被引用的重名节点放行），执行 Phase 1 + Phase 2。诊断报错 `key_path` 使用原 YAML 1-based 序号；输出产物使用 `1..k`，与 `store_saved` / `_check_policy` 回放完全兼容。
3. **`yaml_path` 强制 TOCTOU `inspect_token`（R-L4）**：
   - 使用 `yaml_path + selected_indices` 调用 `validate`/VM 绑定时，**`inspect_token` 为必填项**；
   - `_read_yaml_path` 在**实际打开并读取内容后的同一文件描述符 fd** 上执行 `os.fstat(fd)`，基于 `(resolved_path, st_dev, st_ino, st_size, st_mtime_ns)` 与进程启动随机 HMAC-SHA256 密钥生成/比对标签；文件变动或服务重启导致校验失效时返回 HTTP `409` `yaml_file_changed`（提示「文件已在检查后发生变动或服务曾重启，请重新检查订阅后再导入」）。

### 1.6 Manager 出口二次过滤与前端适配（R-M4, R-L6）

1. **Manager 第二道白名单与 32 条截断（R-M4）**：
   - `manager.py` 导出辅助函数 `_sanitize_validation_details(raw_details)`：逐条白名单验证 `code`（`^[a-z0-9_]{1,48}$`）、`severity`、`node_index`（`None | 1..128`）、`line`（`None | 0..65535`）、`key_path` 符合闭集语法，`message`/`hint` 二次查本地常量词典；超出 **32 条** 截断并置顶层 `issues_truncated=True`。
   - `VPNStoreError` 增加 `code: str` 与 `issues: tuple[VPNValidationIssue, ...] = ()`，并固定四个无路径错误码：**`yaml_path_invalid`**、**`yaml_file_unsafe`**、**`dns_failed`**、**`store_io_failed`**（另加回放失败固定 **`store_replay_failed`**），保持 `AppError` 顶层默认报错文案并用现有 `AppError.details` 字段承载。
2. **前端兼容与未知代码兜底（R-L6）**：
   - `debian.js:req()` 附加 `err.details = data.details || null`；
   - `preinstall.js` 与 `debian.js` 保持忽略 `e.message`，未勾选节点时**不发送 `selected_indices`** 字段（保持 `deepEqual` 契约）；当本地码表遇到未知 `code` 或未允许的 `key_path` 时一律渲染固定通用文案「字段未通过安全检查」，绝不把未知字符串放入 DOM。

---

## 2. G06：磁盘预检、按源 HTTP `Range` 续传与安全清理缓存

### 2.1 统一入口 `ensure_debian_base_image` 的磁盘双层预检（R-M6, M7）

1. **统一覆盖两端**：将磁盘预检同时挂载在 **`ensure_debian_base_image`**（按 `arch='arm64'|'amd64'` 覆盖 macOS 与 Windows 下载分支）、`ensure_mihomo_linux`、`ensure_debian_gvproxy` 以及 **`build_golden_template`** 入口，确保在一次下载或一次构建流程入口处各精确预检一次。
2. **容量估算公式（含可配置常量说明）**：
   - 定义可校准常量 `DEFAULT_WORK_DISK_PEAK_BYTES = 5 * 1024**3`（默认 5 GiB 临时解压/构建峰值，后续可基于两端实测峰值校准）及 `SAFETY_HEADROOM_BYTES = 2 * 1024**3`、`DOWNLOAD_HEADROOM_BYTES = 512 * 1024**2`。
   - **单制品下载**：$\text{required} = \max(0, \text{expected\_size} - \text{valid\_partial\_bytes}) + 512\,\text{MiB}$。
   - **母镜像构建**（核对 `debian_root(state_dir)` 所在卷，跨卷传入 `staged_file` 不重复计入源文件大小）：
     $$\text{required} = \text{image\_remaining} + \text{DEFAULT\_WORK\_DISK\_PEAK\_BYTES} + \text{import\_peak} + \text{SAFETY\_HEADROOM\_BYTES}$$
     - macOS APFS 同卷：`apfs_clone_file` 写时复制（`debian_artifacts.py:1479`），`import_peak = 0.5 GiB`；
     - Windows 或非 CoW 回退复制：`apfs_clone_file` / `shutil.copyfile` 复制磁盘与母镜像，取 `import_peak = 5 GiB`。
3. **macOS `GoldDebianVM.swift` 可清除空间双档判断与降级（R-M6, R3-L5）**：
   - `GoldDebianVM.swift` 在 `parseArgs` 入口（校验 `--disk`/`--efi-vars` 必填项之前 `:108-111`）先行处理 `--volume-important-bytes <dir_path>`，通过 `URLResourceKey.volumeAvailableCapacityForImportantUsageKey` 输出纯数字字节后立即退出（不创建不启动任何 VM）；
   - Python 端预检**只调用已就位的 helper 二进制**（绝不在预检阶段触发 `ensure_helper_binary` 编译/签名流程），设置 1 秒超时并严格按正则 `^\d{1,20}\n?$` 解析 stdout；
   - 首先读取 `os.statvfs(existing_ancestor)` 计算 `strict_free_bytes`。当 macOS 上 `strict_free_bytes < required_bytes` 且已就位 helper 成功返回 `important_free_bytes >= required_bytes` 时，**放行并产生告警**「可用物理空间紧张，依赖 macOS 回收可清除空间」；
   - 若无已就位 helper、退出非 0（如旧版本走 `default:` 返回退出码 `2` `GoldDebianVM.swift:102-104`）、输出不符合数字正则，或 `important_free_bytes < required_bytes`（及 Windows 上 `strict_free_bytes < required_bytes`），立即**强阻断**抛出 `DebianArtifactError('insufficient_disk_space', ...)`（HTTP `409`，只上报数值 `available_mib`/`required_mib`，不含本地路径）。

### 2.2 按源隔离的 HTTP `Range` / `If-Range` 断点续传（M5, R-L7）

1. **统一入口与按源文件名（M5 方案 a + R-M5/R-M6 + R-L7）**：
   - 在 `ensure_debian_base_image` 内按 `arch` 隔离 `.part` 命名，不使不同镜像源往同一 `.part` 混写：
     - `arm64`（macOS）：`.debian13-arm64-{source_key}.tar.xz.part` + `.part.json`
     - `amd64`（Windows）：`.debian13-amd64-{source_key}.qcow2.part` + `.part.json`
     - 工具件：`.mihomo-{version}-{arch}.gz.part` / `.gvproxy-{version}-{plat}.part` + `.part.json`
   - 元文件采用安全命名字段 **`expected_digest`**（对齐 AMD64 `sha512` 与 ARM64 `sha256`，`debian_artifacts.py:97`）、`expected_size`、`source_key`、`etag`、`last_modified`、`downloaded_bytes`、`updated_at`（原子写盘 `mkstemp` + `fsync` + `os.replace`）。
   - 存在合法 `.part` 且其 `source_key` 在本次候选中时，重排候选列表将该源置首；若该源失败，切换到次选源独立 `.part`；任一源整包验证通过落盘后删除所有同制品兄弟 `.part` / `.part.json`。
2. **`pinned_urlopen` 重定向保头与 `416`/`206`/`200` 前置校验（M6, R-L7）**：
   - `pinned_urlopen(..., extra_headers=..., suppress_diag_http_statuses=(416,))` 仅允许 `Range`、`If-Range` 白名单头部，在 `_PinnedHTTPSRedirectHandler.redirect_request` 校验通过后保留；对已列入 `suppress_diag_http_statuses` 的 `416` 状态不误记为 `stage='error'` 故障诊断。
   - 使用重定向完成后的**最终响应头**提取强验证器 `If-Range`（显式拒绝 `W/` 弱 `ETag`）。
   - `urllib.error.HTTPError` 在 `OSError` 前单独捕获：
     - **`206 Partial Content`**：拒绝 `multipart/byteranges`，严格正则校验 `Content-Range: ^bytes (\d+)-(\d+)/(\d+)$`（**拒绝 `/*`**），校验 `start == offset`、`end == expected_size - 1`、`total == expected_size` 与 `Content-Length == expected_size - offset`；不符则删 `.part`/`.part.json` 重下；
     - **`200 OK`**：同一 `fd` 上 `lseek(0)` + `ftruncate(0)` 原地覆写并清零 `.part.json`；
     - **`416 Range Not Satisfiable`**：若当前 `fstat.st_size == expected_size` 直接跳过下载进入 `verify_digest`；否则删除失效 `.part` 重下（每次尝试至多重试 1 次）。
3. **单 FD 原子读写、崩溃截断恢复与保留/删除矩阵（L1, R-L7）**：
   - 打开 `.part` 使用 `open_nofollow(..., O_RDWR | O_CREAT, 0o600)` 并校验 `os.fstat(fd)`（`S_ISREG`、`nlink==1`、属主匹配）。若上次崩溃导致 `fstat.st_size > checkpoint`，**`os.ftruncate(fd, checkpoint)` 回退到已落盘 `fsync` 的 `checkpoint` 后继续续传**（不直接删重下）。每 `16 MiB` 及中断退出前执行 `os.fsync(fd)` + 更新 `.part.json`。

| 场景 | `.part` 与 `.part.json` 动作 |
|---|---|
| 超时 / 慢镜像中断 / 用户 `cancel_check` / 进程崩溃 | **保留**（先 `fsync` 当前 checkpoint；重启时若实际大小略超 checkpoint 则 `ftruncate` 回退再续） |
| `416` 且本地 `size == expected_size` | **保留**并直跳 `verify_digest` |
| `200 OK` | **原地 `ftruncate(0)` 覆写** |
| `416` 且 `size != expected_size` / `Content-Range` 不合规 / `multipart` | **删除**后重下 |
| `verify_digest` 校验失败 / symlink / `nlink!=1` / `expected_digest` 版本变化 | **删除** |

### 2.3 受控下载缓存查看与清理（H4, R-M5）

1. **目录与接口**：目录严格限定在 **`debian_artifacts.cache_dir(state_dir)`**（`debian/cache`，非不存在的 `downloads/`）与 `tmp_root(state_dir)`（`debian/tmp`）；提供 `GET /api/debian/cache` 与 `POST /api/debian/cache/clear`（含 `dry_run: bool`）。`dry_run=true` 只返回计数字与字节数，绝不返回路径或文件名。
2. **严格锁序与既有缺口补齐（H4）**：
   - 规定全局加锁偏序：**`Controller.lock`（短持检测与状态登记）→ 释放 `Controller.lock` → `_acquire_build_lock(state_dir)`（非阻塞）**；严禁反向加锁。
   - 同步为 `debian_engine.py` 中的 `prepare_golden('import')` 与 `prepare_golden('ensure-tools')` 补全 `_acquire_build_lock`（在 `self.operations['__golden__']` 登记并释放 `Controller.lock` 后获取）。
   - `clear_download_cache` 在 `Controller.lock` 下拒绝 `'__golden__' in self.operations`、任何 VM 启动中或 `golden_build_status().active`，接着尝试非阻塞 `_acquire_build_lock`，持锁失败返回 `409 build_in_progress`。
3. **双架构清理正则与永不删除白名单（R-M5）**：
   - `cache_dir(state_dir)` 直属规则文件必须匹配以下之一，且满足 `lstat` 四重校验（`S_ISREG`、`nlink == 1`、非 symlink/reparse、属主一致）：
     - 分源新格式：`^\.debian13-(?:arm64|amd64)-[a-z0-9_-]+\.(?:tar\.xz|qcow2)\.part(?:\.json)?$`
     - 兼容 `v1.7.17` 旧版 `mkstemp`（`:691-692`）随机后缀：`^\.debian13-[a-z0-9_]{6,16}\.(?:tar\.xz|qcow2)\.part$`
     - 工具暂存：`^\.(?:mihomo|gvproxy)-[a-z0-9._-]+\.part(?:\.json)?$`
   - `tmp_root(state_dir)` 仅复用 `_cleanup_stale_builder_dirs`（统计目录体积使用 `os.scandir` + `follow_symlinks=False` + 深度/条目上限，避免符号链接穿越）。
   - **永不删除白名单**：`DEBIAN_13_IMAGE.filename`、`DEBIAN_13_IMAGE_AMD64.filename`、已验签 `mihomo-*`、`gvproxy-*`、`golden/`、`vms/`、`bin/`、`tmp/run-*`、`build.lock`。

---

## 3. G12：单源零副作用脱敏故障摘要（M8, R-L10）

1. **函数签名精确对齐现有 `diagnostics.py:1253-1272`（R-L10）**：

```python
def _build_summary_obj(
    state_dir: Path,
    *,
    app_version: str,
    debian_readiness: dict,
    recent_dl_errors: list[dict],
    entries_truncated: int | None,
    budget_exhausted: bool | None,
    golden_summary: dict | None,
    include_runtime_logs: bool,
    dns_probe: bool = False,
    deadline: float | None = None,
) -> dict
```

   - `export_diagnostics_bundle(...)` 传入 `dns_probe=True`、导出阶段剩余 `deadline`（供 `:1265` `_check_dns_fake_ip_suspected` 限时约束）及导出包收集计数，保持现有产物与行为完全兼容；
   - 新增 `collect_redacted_summary_only(state_dir)` 固定传入 `dns_probe=False`、`deadline=None`、`entries_truncated=None`、`budget_exhausted=None`、`include_runtime_logs=False`，且**绝不调用 `_check_dns_fake_ip_suspected()`、`_resolve_desktop_dir()`（零 macOS Desktop TCC）、`_ensure_private_diagnostics_dir()` 与 `_write_exclusive_zip()`**。
2. **脱敏裁剪与 1s TTL 限流**：
   - `copy_text` 仅保留 App 版本、OS 大类与架构（如 `macOS arm64` / `Windows amd64`，剔除系统小版本号、主机名、用户名、路径、IP 与 `proxy_port`）、Debian 就绪标记及 `_clean_code`（`^[a-z0-9_-]{1,48}$`）白名单字典转换的近条错误短码。
   - `GET /api/diagnostics/summary` 受既有鉴权/回环约束，并加线程锁 + **`1.0s` 单调时钟微缓存**（同时覆盖摘要内的 `_check_system_proxy_configured()` 调用开销）。
   - `#diagnostics-dialog` 内新增「查看脱敏故障摘要」与「一键复制」纯 `textContent` 控件。

---

## 4. G07：Debian 无桌面后台运行模式（不可交互）

### 4.1 B1 决策闭环：固定客机本机钩子（防符号链接提权与无交互说明）（R-B1, R3-H1, R3-M1, R3-L1, R3-L2）

1. **模式定位与唯一受支持的用户代码运行机制**：
   - 模式名称统一为**「无桌面后台运行（不可交互）」**（去掉误导性的「纯 CLI」字样）。
   - 无图形桌面、无 TigerVNC、无 SSH、零入站开放端口，提供**唯一受支持的固定客机本地启动钩子**：
     - 钩子路径（必须位于客机本地盘）：`/home/golduser/.config/gold-headless/autostart`（由用户在桌面模式下放入）。
     - **`absent` vs `rejected` 精确语义（R3-L1）**：若钩子文件（或任一上级目录 `.config` / `.config/gold-headless`）不存在且非悬空 symlink，串口发送 **`GVM_HEADLESS_HOOK=absent`**；若目录/文件存在（含 symlink）但任一安全校验未通过（路径含 symlink、`realpath -e` 不一致、不在 `/home` 同文件系统或落入 `/mnt` 下、目录属主非 `golduser`/`root` 或含组/他人写权限、目标非普通文件/`-x`/非 `golduser` 属主/含组他人写权限），立即拒跑并发送 **`GVM_HEADLESS_HOOK=rejected`**；校验通过后降权后台运行并发送 **`GVM_HEADLESS_HOOK=started`**。
     - **零 root 写家目录防提权边界（R3-H1, R3-M1）**：无头分支中 **root 严禁对 `/home/golduser` 下任何路径执行 `>`/`>>`/`mkdir`/`touch`/`chown`/`chmod`**（只执行只读 `realpath`/`stat`/`test` 检查）；日志目录创建与日志文件重定向全部在降权为 `golduser` 之后于子 shell 内完成，并由 `setsid -f` 脱离 cloud-init `runcmd` 进程组（protected 模式下置于 `GOLD_MIHOMO_FAILED` 存活检查 `debian_launcher.py:410-414` 之后执行）：
       ```sh
       HOOK="/home/golduser/.config/gold-headless/autostart"
       HOOK_PARENT="/home/golduser/.config/gold-headless"
       HOOK_CFG="/home/golduser/.config"
       HOOK_HOME="/home/golduser"
       if [ ! -e "$HOOK" ] && [ ! -L "$HOOK" ]; then
         echo "GVM_HEADLESS_HOOK=absent" > {serial_dev} 2>/dev/null || true
       else
         GOLD_UID="$(id -u golduser 2>/dev/null || echo 1000)"
         CANON_HOOK="$(realpath -e -- "$HOOK" 2>/dev/null || echo '')"
         HOME_DEV="$(stat -Lc '%d' /home 2>/dev/null || echo h)"
         HOOK_DEV="$(stat -Lc '%d' "$HOOK" 2>/dev/null || echo x)"
         _dir_ok() {
           [ -d "$1" ] && [ ! -L "$1" ] || return 1
           _m="$(stat -c '%u:%a' "$1" 2>/dev/null || echo '')"
           _u="${_m%%:*}"; _p="${_m#*:}"
           [ "$_u" = "0" ] || [ "$_u" = "$GOLD_UID" ] || return 1
           [ $(( (8#$_p) & 8#022 )) -eq 0 ]
         }
         _file_ok() {
           [ -f "$HOOK" ] && [ ! -L "$HOOK" ] && [ -x "$HOOK" ] || return 1
           [ "$CANON_HOOK" = "$HOOK" ] && [ "$HOME_DEV" = "$HOOK_DEV" ] || return 1
           case "$CANON_HOOK" in /mnt/*) return 1;; esac
           _m="$(stat -c '%u:%a' "$HOOK" 2>/dev/null || echo '')"
           _u="${_m%%:*}"; _p="${_m#*:}"
           [ "$_u" = "$GOLD_UID" ] && [ $(( (8#$_p) & 8#022 )) -eq 0 ]
         }
         if _dir_ok "$HOOK_HOME" && _dir_ok "$HOOK_CFG" && _dir_ok "$HOOK_PARENT" && _file_ok; then
           runuser -u golduser -- /usr/bin/setsid -f /bin/sh -c '
             [ -r /run/gold-headless.env ] && . /run/gold-headless.env
             umask 077
             mkdir -p "$HOME/.local/state/gold-headless" || exit 0
             exec >>"$HOME/.local/state/gold-headless/autostart.log" 2>&1 </dev/null
             exec "$HOME/.config/gold-headless/autostart"
           ' </dev/null >/dev/null 2>&1
           echo "GVM_HEADLESS_HOOK=started" > {serial_dev} 2>/dev/null || true
         else
           echo "GVM_HEADLESS_HOOK=rejected" > {serial_dev} 2>/dev/null || true
         fi
       fi
       ```
     - **安全性质说明**：root 做完上述检查后已立即通过 `runuser -u golduser` 彻底降权执行；检查与 `exec` 之间即使存在极短时间窗 TOCTOU，也仅在非特权 `golduser` 权限域内发生，不构成权限提升；protected 环境变量由 root 以 `install -m 0644 -o root` 写于 `/run/gold-headless.env`（不含密钥，仅 `GOLD_HEADLESS=1` 与回环代理地址）。
     - **严禁直接执行共享目录 `/mnt/shared` 下任何文件**；此外备注既有桌面分支 `:420-426`/`:478-482`（root 写 `/home/golduser/.vnc`）属于旧路径问题，无头分支完全跳过，不阻塞本方案。
2. **如实 UI 提示文案**：
   - *“无桌面后台运行（不可交互）：不启动桌面、Chromium 与 Claude Desktop，也不开放 VNC 或 SSH 登录端口（无法交互输入命令）。仅会以 `golduser` 身份自动运行您此前在桌面模式下放到客机 `/home/golduser/.config/gold-headless/autostart` 的脚本；需要与宿主机交换文件请在脚本内读写已挂载的 `/mnt/shared/<共享名>`。”*

### 4.2 策略工厂、双端对称改造与串口/凭证安全边界（R-M1, R-M2, R-H5/H6, R-L8/L9）

1. **统一网络策略工厂 `_vm_policy`（`debian_policy.py` + `debian_launcher.py`，R-M1）**：
   - `packet_policy.py` 保持 **0 改动**。
   - `debian_policy.py` 中 `DebianPacketPolicy(..., vnc_port: int | None = 5901, ...)` 参数校验明确改为 `if vnc_port is not None and (type(vnc_port) is not int or not 1 <= vnc_port <= 65535 or vnc_port == 53)`（校验 `host_share_port` 时仅在 `vnc_port is not None` 时排除该端口；`_data()` 第 173 行调整为 `management = (self._vnc_port is not None and ...)`，当 `vnc_port is None` 时 100% 丢弃所有网关入站管理连接）。
   - `debian_launcher.py` 新增统一工厂函数（显式传入 `host_ip=HOST_IP`，与 Windows/macOS 对齐，R3-L4）：
     ```python
     def _vm_policy(mac, endpoints=(), *, offline: bool, host_share_port: int | None = None, headless: bool = False):
         return debian_policy.DebianPacketPolicy(
             mac,
             endpoints,
             vnc_port=None if headless else GUEST_VNC_PORT,
             offline=offline,
             guest_ip=GUEST_IP,
             gateway_ip=GATEWAY_IP,
             gateway_mac=GATEWAY_MAC,
             host_ip=HOST_IP,
             host_share_port=host_share_port,
         )
     ```
     同时替换掉 **Windows protected（`:1163-1173`）、macOS protected（`:1641-1649`）以及 `_offline_policy`（`:1019-1031`）** 全部三处构造点。
2. **收紧 `virtiofs` 串口权限与隔离独立 Nonce（R-M2, R-H5, R-L8, R3-L3）**：
   - `build_seed_iso`（`:823`）将 `/usr/local/bin/gold-start-gui.sh` 权限从 `0755` 收紧为 **`0700`**，防止非特权用户 `golduser` 读取脚本内的回执/就绪 nonce；**且引导脚本严禁开启 `set -x` 或将任何 nonce 输出到 stdout/stderr**（避免泄漏进全局可读的 `/var/log/cloud-init-output.log`，R3-L3）；
   - `virtiofs` 引导分支开头增加 `chown root:root /dev/hvc0 2>/dev/null || true; chmod 0600 /dev/hvc0 2>/dev/null || true`，移除 `su - golduser -c '...'` 内所有直写 `{serial_dev}` 语句，将原 Windows 的 root 侧剪贴板状态转发代码段统一提升到两端共享块（桌面关闭剪贴板时同样由 root 读取状态后转写串口），做到双端串口同等防伪造；
   - 双端每轮启动生成两个互相独立的 128-bit 随机令牌：**`secrets_nonce = secrets.token_hex(16)`**（用于 `GVM_SECRETS_CONSUMED=<secrets_nonce>`）与 **`ready_nonce = secrets.token_hex(16)`**（用于无桌面就绪 `GVM_HEADLESS_READY=<ready_nonce>`）；
   - **取消 120s 固定时间删凭证逻辑**（超时仅置 `status['secrets_wipe_warning'] = 'consumption_receipt_missing'`），确保 `_cleanup_stage_secrets` 在「收到 `GVM_SECRETS_CONSUMED` / 桌面 `vnc_ready` / 退出 `finally`」多次触发时严格幂等（R-L8）。
3. **无桌面两端对称参数 `--headless`（H6, R-L6, R-L9）**：
   - CLI 新增 `--headless`，对称作用于 macOS `run_vm` 与 Windows `_run_vm_windows_qemu`；
   - `headless=True` 时：不生成/不挂载 `vnc-pass`（Windows 若 offline 且无 shares 且 headless 时不创建 `GVMSECRETS` ISO 並记 `has_secrets_media=False`）；`gv.yaml` 完全省略 `forwards:` 节；**跳过 macOS VNC 端口被占检查（`1890-1907`）**与 Windows 禁用剪贴板转发；不启动 VNC 探活；`--self-test` 改为等待 `GVM_SECRETS_CONSUMED=<secrets_nonce>`（如有凭证介质）与 `GVM_HEADLESS_READY=<ready_nonce>` 并更新无桌面超时提示文案（`:1419`、`:1944`）。

### 4.3 `headless` 非持久化契约、过渡态预约与界面适配（R-M7, M9, R-L1）

1. **`headless` 不持久化声明（R-L1 / L7）**：`headless` 作为每次 `start` action 的临时运行时选择，不写入 VM 注册表，故**不新增** `create_vm` 字段、`set_debian_headless` 及 `/headless` 路由。
2. **预约字典同步与状态优先序（R-M7）**：
   - `debian_engine.py:_spawn_launcher` 探测启动器包含 `'--headless'`，缺失则 **Fail-Closed**（`409 launcher_outdated`）；
   - 将 `'headless': bool(headless)` 与 `'vnc_port': None if headless else vnc_port` 直接写入 `status_reservation`（`debian_engine.py:1820-1835`，先于 `operations[name]` 弹出而持久化在启动期的 `status.json` 中）；
   - `state()` 读取优先序：**live launcher `status.json` `'headless'`** → **启动预约 `status.json` `'headless'`** → `operations[name]` 兜底 → 停机默认 `False`。
3. **门禁与渲染**：
   - `action()` 白名单新增 `'headless'`（严格 `bool`，只允许 `act == 'start'`）；
   - `open-vnc`、`copy-vnc-password`、`reveal-vnc-password` 在 `with self.lock:` 最前（抢占 `operations` 与探测端口之前）拦截 `vm_state in ('starting', 'running', 'stopping') and headless_effective`，返回 `409 headless_mode_no_desktop`；
   - `headless=True` 跳过串口剪贴板扫描并向前端提供 `clipboard_applicable = not headless_effective`；
   - `static/debian.js`：`chipFor`、卡片状态行、`actionsFor`、卡片签名 `cardModel`（`:1764`）与导航签名 `navSig`（`:2095`）全面接入 `headless_effective` 与 `clipboard_applicable`，停机提供「无桌面后台启动…」，运行无桌面时隐藏桌面与 VNC 密码动作。

---

## 5. 测试契约保护、回滚策略与验收矩阵

### 5.1 既有测试契约不可破坏声明与回滚策略（R-L2）

- **既有测试契约保护（严禁放宽或删改断言以迎合实现）**：
  1. `tests/test_debian_builder_and_launcher.py:1057-1217`（「`vnc_ready` 之前暂存凭证仍保留」相关断言）：桌面模式下只能**扩展**为「未收到 `GVM_SECRETS_CONSUMED` 且未 `vnc_ready` 之前保留」，原存在性断言与安全性门禁不得删弱；
  2. `tests/test_vpn_config.py:140-144`、`146-149` 与 `tests/test_vpn_store.py:391-395`（精确错误契约与 `'TUIC'` 大小写拒绝）保持原样；
  3. `tests/test_preinstall_ui.js`（忽略 `e.message`、未操作勾选时不传 `selected_indices` 的 `deepEqual` 断言）保持原样。
- **回滚策略**：特性限定于独立工作分支 `feat/p0-ux-headless`，未修改 `packet_policy.py` 与现有母镜像格式；任意模块可按特性切换或单文件回滚；`GoldDebianVM.swift` 回退或旧版无新标志时自动退化至纯 `statvfs` 检查。

### 5.2 验收与回归测试矩阵（含新增文件标注及 E2E）

| 领域 | 测试文件与关键用例 |
|---|---|
| **G01 解析与静态检查** | `tests/test_vpn_config.py` & **新增** `tests/test_safe_yaml.py`：<br>1. `KNOWN_SUPPORTED_TYPES == frozenset(SUPPORTED_TYPES)`、`isdisjoint(KNOWN_UNSUPPORTED_TYPES)`、`ALLOWED_ISSUE_KEYPATH_OPTIONS` 与 `_OPTIONS` 并集一致；<br>2. 恶意 `type`（`"sk-PRIVATE..."`、`"<img onerror>"`、`4096` 长串、`'TUIC'`）在 `inspect` 返回 `None` 且零泄漏；`http`/`socks5` 返回 `chain_only_proxy_type`，**且当 `http` 被其他节点作 `dialer-proxy` 目标时 `inspect` 与 `validate` 双双报错**（R3-M2）；<br>3. 双解析器对齐测试：Tab、重复键精准行号、`DisallowedClass`（line `None`）、锚点/别名、块标量、macOS `yes`/`on` 等价放行 vs Windows 拦截、`stdout <= 64B` 与正则约束；<br>4. `_node()` Phase 1 前置全量报错测试（零 DNS 调用，覆盖 `port==53`、`disable-sni`、ss cipher、tuic 枚举/整型、Reality 43 字符 base64url/非全零 32B/重编码一致、hysteria2 `salamander`/范围、`vless` `tls`/TCP/flow/packet-encoding、`direct`/`reject` 禁连）；<br>5. 逐字节等价回归：含**未被引用的重名节点夹具**、**省略 `udp` 的 `ss`/`vless` 节点**、**3 跳与 4 跳（`MAX_CHAIN_NODES=4`）合法链**、**IPv6 字面量继续拒绝**、**含 `+/` 标准 base64 Reality 公钥继续拒绝**、**缺省 `tls` 的 `vless` 继续拒绝**（R3-H2）。 |
| **G01 筛选与前端回归** | `tests/test_manager.py` & `tests/test_preinstall_ui.js`：<br>1. 30 节点 `inspect` → `selected_indices` 筛选重编号，保留顶层警告；<br>2. **重名上游子集测试（R-M8）**：全文件两个 `HK`，仅选中其中 1 个并被 `dialer-proxy` 引用时仍报 `dialer_proxy_duplicate_target`；引用未选中节点报 `dialer_proxy_unselected`；<br>3. 错误索引不回显原数字、`yaml_path + selected_indices` 缺 `inspect_token` 或文件被换/重启均报 `409 yaml_file_changed`、`vm` 传 `selected_indices` 保持原单句错；<br>4. Manager 出口二级过滤与 `issues_truncated`（`32` 条上限）、4 个固定无路径 `VPNStoreError` code；<br>5. `preinstall.js` 恶意 `details`（含 `<script>`、恶意 `code`/`key_path`）注入返回通用文案且 DOM 零泄漏。 |
| **G06 预检/续传/清理** | **新增** `tests/test_debian_artifacts.py` & `tests/test_debian_builder_and_launcher.py`：<br>1. 磁盘预检：统一通过 `ensure_debian_base_image`（`arm64` & `amd64`）与 `build_golden_template` 触发；`statvfs` 不足阻断、`GoldDebianVM` important space 告警放行与旧 helper 降级回退；<br>2. HTTP 本地桩：`206` 严格 `Content-Range` 与 `Content-Length`、拒绝 `/*` 与 `multipart/byteranges`、最终响应强 `ETag` `If-Range`、`200` 回退截断、`416` 已完成直跳校验且不记误诊断、崩溃 `st_size > checkpoint` 执行 `ftruncate` 回退、`.part.json` 使用 `expected_digest`（含 `amd64` `sha512`）；<br>3. M5 具体序列：「慢镜像降级 → 官方源中断 → 第二次运行续传官方源独立 `.part` → 完成后清理兄弟 `.part`」；<br>4. 清理白名单与锁序：`Controller.lock → build.lock` 防并发冲突、保留正式镜像与无锁外全部资产、清除 `.tar.xz.part` / `.qcow2.part` / 旧 `.debian13-<rand>.*.part`、`dry_run` 无路径。 |
| **G12 脱敏摘要** | `tests/test_diagnostics.py` & `tests/test_manager.py`：`collect_redacted_summary_only` 强制 `dns_probe=False`、`entries_truncated=None`、`budget_exhausted=None`、零桌面 TCC/零写盘、`copy_text` 无 `proxy_port`/小版本号/路径/IP、`1.0s` 限流命中。 |
| **G07 无桌面与端到端** | **新增** `tests/test_debian_policy.py`；扩展（既有）`tests/test_debian_builder_and_launcher.py`、`tests/test_debian_engine.py`、`tests/test_debian_ui_regressions.js`：<br>1. `_vm_policy` 在 **protected + headless** 及 **offline + headless** 下均拒绝网关发往 `5901` SYN；`packet_policy.py` SHA 未变；<br>2. 双端引导脚本与启动器扩展测试：`build_seed_iso` `0700`、禁止 `set -x`/stdout 泄露 nonce、macOS `/dev/hvc0` `0600` + root 剪贴板转发、双 nonce 隔离、幂等 `_cleanup_stage_secrets`（含先收 `GVM_SECRETS_CONSUMED` 后 `vnc_ready`）、跳过 VNC 端口占用检查；<br>3. **R-B1 / R3-H1 / R3-M1 真实路径与 E2E 验收**：(a) 断言无头引导脚本无任何 root 执行的 `/home/golduser` 下 `>`/`>>`/`mkdir`/`touch`/`chown`/`chmod`、日志重定向与 `mkdir` 位于 `runuser` 子 shell 内、包含 `realpath -e` 与 `stat -Lc '%d'` 同设备校验与三级目录属主/权限校验、不含自动执行 `/mnt/shared`；(b) 手工/实机整机验证：桌面模式写入 `autostart` 脚本（并测试 `autostart.log -> /etc/passwd` 符号链接反向用例确认 `/etc/passwd` 内容与 mtime 不变）→ 无头启动 → 宿主机向共享目录投递输入文件 → 客机脚本写回产物 → 宿主机读取并关机；<br>4. 状态机：`status_reservation['headless']` 过渡态保真、先于 lock 检查阻断 `open-vnc`/`copy-vnc-password`/`reveal-vnc-password`、`launcher_outdated`、`test_debian_ui_regressions.js` 验证无桌面标签与剪贴板不适用展示。 |

---

## 6. 两轮评审意见完整闭环追踪表

### 6.1 首轮问题（B1、H1–H6、M1–M9、L1–L7，按原议题精确对照）

| 首轮编号 | 原核心意见 | 本版最终状态 | 落点位置 |
|---|---|---|---|
| **B1** | 明确无桌面访问/任务模型与安全设计，如实命名与 E2E 验证 | **已修订闭环**（见 R-B1） | §4.1, §5.2 |
| **H1** | `type` 区分大小写闭集、manager 二次白名单、恶意反向用例 | **已修订闭环**（见 R-H1, R-M4） | §1.2, §1.6, §5.2 |
| **H2** | 完整静态迁移清单、Phase 2 留解析与冲突检查、逐字节等价 | **已修订闭环**（见 R-H2） | §1.4, §5.2 |
| **H3** | 三段式筛选流水线、3 处严格键集合、子集重名上游、不回显索引 | **已修订闭环**（见 R-M4, R-M8, R-L4） | §1.5, §5.2 |
| **H4** | 非阻塞 `build.lock`、`prepare_golden` 补锁、双格式与旧残留白名单、`cache_dir` | **已修订闭环**（见 R-M5） | §2.3 |
| **H5** | macOS nonce 回执、去掉 120s 擦除、收紧 `hvc0` root 只写与扩展测试 | **已修订闭环**（见 R-M2, R-L8） | §4.2, §5.1 |
| **H6** | Windows 与 macOS 全项并列、含 protected+headless 策略、跳过端口占检 | **已修订闭环**（见 R-M1, R-L9） | §4.2, §5.2 |
| **M1** | Ruby 文档序/行号/退出码 `3`、`safe_yaml` 物理行、差异对照矩阵 | **已修订闭环**（见 R-M3, R-L5） | §1.3 |
| **M2** | 从 `_OPTIONS` 派生封闭 `key_path`、上限置顶层 `details` | **已修订闭环**（见 R-L3） | §1.2 |
| **M3** | `AppError.details`、manager 二次过滤（32 条）、4 固定 code、`replay` 码 | **已修订闭环**（见 R-M4） | §1.6 |
| **M4** | `debian.js` 透传、`preinstall.js` 未知 code 兜底与恶意 DOM 测试 | **已修订闭环**（见 R-L6） | §1.6, §5.2 |
| **M5** | 按来源独立 `.part` 续传 + 具体降级续传测试序列 | **已闭环**（见 R-L7） | §2.2, §5.2 |
| **M6** | `pinned_urlopen` 保头、终响应强 `ETag`、`416`/`200`/`206` 严格处理 | **已修订闭环**（见 R-L7） | §2.2 |
| **M7** | 下载/构建入口预检（含 Windows）、公有常量/实测、Swift helper 范围与降级 | **已修订闭环**（见 R-M6） | §2.1 |
| **M8** | 精确签名 `_build_summary_obj(..., dns_probe=False)`、无副作用与 TTL 缓存 | **已修订闭环**（见 R-L10） | §3.1, §3.2 |
| **M9** | `status_reservation` 写 `headless`、`launcher_outdated`、门禁、UI 签名 | **已修订闭环**（见 R-M7） | §4.3 |
| **L1** | 原子 `.part.json`、`fsync`、同 fd `fstat`、崩溃 `ftruncate` 与 `expected_digest` | **已修订闭环**（见 R-L7） | §2.2 |
| **L2** | 续传单遍哈希计算（首轮明确为可选项） | **本期暂缓（已明确）** | 按 L2 定位继续两遍校验，保持 `verify_digest` 解耦 |
| **L3** | `yaml_path + selected_indices` 强制 `inspect_token` + 同 fd `fstat` | **已修订闭环**（见 R-L4） | §1.5 |
| **L4** | 固定码表文案、`copy_text` 去 `proxy_port` 与小版本号 | **已闭环** | §3.2 |
| **L5** | 文档术语准确性（`cache_dir`、`.qcow2`、`ensure_debian_base_image`、`apfs_clone_file`、状态对齐） | **已修订闭环**（见 R-M5, R-M6） | 全文 |
| **L6** | 既有测试契约不可削弱承诺（builder/launcher、vpn_config、vpn_store、preinstall UI） | **已修订闭环**（见 R-L2） | §5.1 |
| **L7** | `headless` 不持久化（无需 `create_vm` 改白名单、`set_debian_headless` 及 `/headless` 路由） | **已明确闭环**（见 R-L1） | §4.3 |

### 6.2 二轮新增分级问题（R-B1, R-H1–H2, R-M1–M8, R-L1–L10）处置索引

| 二轮编号 | 摘要 | 本版落点 |
|---|---|---|
| **R-B1** | 增客机本地 `autostart` 钩子（`runuser` + 属主权限校验）+「无桌面后台运行（不可交互）」定名与双路 E2E | §4.1, §5.2 |
| **R-H1** | `KNOWN_SUPPORTED_TYPES = frozenset(SUPPORTED_TYPES)`、区分大小写、`http/socks5` 提示码、恶意 `type` 测试 | §1.2, §5.2 |
| **R-H2** | 逐行对齐 `_OPTIONS` 与 `SUPPORTED_SS_CIPHERS`、`port==53`/`disable-sni`/`tuic`/`Reality`/`salamander`、Phase 2 endpoint 冲突、仅 `dialer-proxy` 目标重名拒绝 | §1.4, §5.2 |
| **R-M1** | 统一 `_vm_policy` 覆盖 protected（Windows + macOS）与 offline 三处构造点 | §4.2, §5.2 |
| **R-M2** | `build_seed_iso` 改为 `0700`、macOS `/dev/hvc0` `chown/chmod 0600` + root 剪贴板转发、双独立 nonce | §4.2 |
| **R-M3** | Ruby 保持兼容 `yes/on` 等输入，对照矩阵标注为仅 Windows 拦截的已知差异 | §1.3 |
| **R-M4** | Manager 二级过滤 + `32` 条截断、4 固定 `VPNStoreError` code、三处严格键集合 exact schema | §1.5, §1.6 |
| **R-M5** | 改用 `cache_dir(state_dir)`、增 Windows `.qcow2.part` 与旧 `.debian13-<rand>.*.part`、明确正式镜像文件名不删 | §2.3 |
| **R-M6** | 预检与续传下沉至 `ensure_debian_base_image` 覆盖两端、常量标注、导入写回 `apfs_clone_file`、`GoldDebianVM.swift` 纳范围含降级 | §2.1, §2.2, §5.1 |
| **R-M7** | `status_reservation` 同步写入 `headless` 与 `vnc_port` 并明确 `state()` 优先级 | §4.3 |
| **R-M8** | 补充「两 `HK` 仅选 1 仍拒 `dialer_proxy_duplicate_target`」与未引用重名通过测试 | §5.2 |
| **R-L1 – R-L10** | §6 按首轮重映射 + L2/L7 声明、§5.1 测试契约、`_OPTIONS` 派生、`inspect_token` 必填/同 fd `fstat`/不回显索引、Ruby `DisallowedClass`/`<=64B`/正则、JS `test_debian_ui_regressions.js` 与恶意 `details`、终响应强 `ETag`/禁 `/*`/`416` 静默/崩溃截断/`expected_digest`/M5 序列、幂等清理与时序测试、跳过 VNC 端口占检与无头自检文案、`diagnostics` 对齐签名及 1s 缓存 | §§1.2–1.6, 2.2, 3.1–3.2, 4.2–4.3, 5.1–5.2 |

### 6.3 三轮终局复核意见（R3-H1–H2, R3-M1–M2, R3-L1–L7）最终清零表

| 三轮编号 | 摘要 | 本版落点 |
|---|---|---|
| **R3-H1** | 钩子无头分支 root 禁写 `/home/golduser`，日志目录/重定向全部下沉至 `runuser` 降权子 shell 并补正反向测试 | §4.1, §5.2 |
| **R3-H2** | §1.4 总括原样保留全部 `_fail`、修正 `udp` 分类型默认/`MAX_CHAIN_NODES=4`/IPv4 拒绝 IPv6/Reality 严格 43 字符 base64url、并补全所有现行 `_plan_chain`/`_node` 规则与等价夹具 | §1.4, §5.2 |
| **R3-M1** | `realpath -e` 全分量非符号链接、`stat -Lc %d` 同设备与排除 `/mnt/*`、三级父目录权限检查 + 降权 TOCTOU 安全边界说明 | §4.1, §5.2 |
| **R3-M2** | `chain_only_proxy_type` 改用 `CHAIN_ONLY_TYPES` 与精准出口文案，并补 `http` 被作上游的失败回归用例 | §1.2, §5.2 |
| **R3-L1 – R3-L7** | 明确 `setsid -f` / Mihomo 存活后启动 / `absent` vs `rejected` 边界、备注旧桌面分支不阻塞、禁 `set -x`/stdout 泄 nonce、`_vm_policy` 显式 `host_ip=HOST_IP` 与 `debian_policy:47` 类型检查、`GoldDebianVM` 先行处理参数/不触发编译/正则解析、`_build_summary_obj` 接 `deadline`、精确逐文件标注新增与既有测试 | §§1.2, 2.1, 3, 4.1–4.2, 5.2 |

