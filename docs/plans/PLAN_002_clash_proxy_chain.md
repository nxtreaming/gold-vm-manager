# PLAN_002 (v1.0): Clash / Mihomo 链式代理（`dialer-proxy`）安全导入支持方案

- **版本**：v1.0（待 `court` Step 2 独立方案审查）
- **日期**：2026-12-07
- **主干基线**：`origin/main` @ `6354078`（`v1.7.11`）
- **工作分支**：`feat/clash-proxy-chain`（独立 worktree `/Users/mima0000/project2026/cc/gold-vm-manager-proxy-chain`）
- **`packet_policy.py` 基线 SHA-256（不可变更）**：`3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`

---

## 1. 背景、目标与非目标

### 1.1 背景
当前用户在导入 Clash / Mihomo YAML（macOS Tart 一键预装、macOS Debian VZ 引擎、Windows Debian QEMU 引擎均共用 `vpn_config.py`）时，常见做法是“高速中转加密节点 → 静态住宅/家宽落地节点”的**链式代理（Proxy Chain）**。目前导入会因以下四重限制失败或失效：
1. `vpn_config.py` 的节点白名单未包含 `dialer-proxy`，遇到即报 `Unsupported proxy options; no permissive fallback`；
2. 原始节点 `name` 被匿名重写为 `proxy-1..N` 时没有重映射 `dialer-proxy` 引用；
3. 落地节点最常用的 `socks5` / `http` 协议不在白名单内；
4. 现有 `_guest_policy` 将全部节点按原顺序放进 `PROXY` 选择器，若中转节点写在落地节点之前，无 GUI 的 Debian 客机（或首次打开 Clash Verge 的 macOS 客机）会默认选中中转节点而非落地节点；同时若用户 YAML 使用传统 `proxy-groups` 的 `type: relay`，当前逻辑会静默丢弃 `proxy-groups` 导致流量绕过链式代理。

### 1.2 目标
1. **原生支持 Mihomo 标准节点级链式代理（`dialer-proxy`）**：支持 2 跳至最多 4 跳（`MAX_CHAIN_HOPS = 4`）的无环链路，支持任意节点书写顺序（包括前向引用）以及多条落地共享同一中转入口。
2. **受控支持 `socks5` / `http` 作为“仅限末端落地节点”协议**：满足住宅/静态 ISP 落地刚需，同时严格禁止无 `dialer-proxy` 直连出网、禁止被其他节点作为中转上游引用，保证客机到公网每一跳均受强安全约束。
3. **收紧出口网络围栏（gvproxy / `DebianPacketPolicy` / `packet_policy.py`）**：`endpoints` **仅包含根入口节点（无 `dialer-proxy` 的节点）**，下游/落地节点的 IP 与端口**绝不加入**宿主机围栏白名单，杜绝客机绕过第一跳直连落地节点。
4. **自动对齐 `PROXY` 默认出口**：`_guest_policy` 仅将**末端出口节点**（未被其他节点引用的节点）暴露在 `PROXY` 选择器中，纯中转节点仅保留在顶层 `proxies` 供 `dialer-proxy` 拨号，确保 Debian 与 macOS 客机启动后默认即走落地节点且无法误选纯中转节点。
5. **Fail-Closed 拦截静默降级**：显式拒绝旧式 `proxy-groups` 中的 `type: relay`（不静默忽略），显式拒绝引用 `proxy-groups` 或内置出站名（`DIRECT`/`REJECT`/`PROXY`/`PASS`/`COMPATIBLE`），显式拒绝重复节点名、自环、环路、超跳数和 UDP 不兼容链路。
6. **保持跨平台与存量票据 100% 兼容**：`_check_policy` / `store_saved` / `preinstall_runtime._private_config` 保持无 DNS 逐字节幂等；`summary` 保持原有 5 键契约不变；macOS（Ruby/Psych）与 Windows（`safe_yaml.py`）解析行为完全一致。

### 1.3 非目标
- **绝不修改 `packet_policy.py`** 与 `debian_policy.py`（围栏语义通过 `vpn_config.py` 输出的 `endpoints` 自然收紧）。
- **不支持**传统 Clash `proxy-groups` 中的 `type: relay` 自动改写（Mihomo 已弃用，且与多组复用/选择器语义冲突；统一 fail-closed 报错引导改用 `dialer-proxy`）。
- **不支持** `dialer-proxy` 指向代理组名（如 `select`/`url-test` 组）或 `proxy-providers`。
- **不放开** `socks5`/`http` 作为独立直连节点或中转上游节点；不新增 VMess/WS/gRPC/Shadowsocks-2022 等新传输协议。
- **不改造**前端单节点手工表单为多节点可视化编排器（链式代理通过本地 YAML 文件、粘贴 YAML 或多节点 `fields` API 提交；手工表单保持单节点 5 种加密协议不变）。
- **不修改**已废弃的 `provisioning.py`。

---

## 2. 数据结构、协议规范与状态机

### 2.1 协议分层与选项白名单（`vpn_config.py`）

```python
MAX_CHAIN_HOPS = 4
ENTRY_TYPES = ('hysteria2', 'ss', 'trojan', 'tuic', 'vless')
CHAIN_ONLY_TYPES = ('http', 'socks5')
SUPPORTED_TYPES = ('http', 'hysteria2', 'socks5', 'ss', 'trojan', 'tuic', 'vless')
_RESERVED_OUTBOUNDS = frozenset({'direct', 'reject', 'reject-drop', 'pass', 'compatible', 'proxy'})
```

- `_COMMON = {'name', 'type', 'server', 'port', 'udp', 'dialer-proxy'}`
- 各协议允许选项：
  - `tuic`, `vless`, `trojan`, `ss`, `hysteria2`：在现有选项集上通过 `_COMMON` 新增可选 `dialer-proxy`。
  - `socks5`：`_COMMON | {'username', 'password', 'tls', 'skip-cert-verify'}`
  - `http`：`_COMMON | {'username', 'password', 'tls', 'sni', 'skip-cert-verify'}`

#### `socks5` 与 `http` 协议细化校验规则
| 校验项 | `socks5` | `http` |
|---|---|---|
| 是否允许省略 `dialer-proxy` | **禁止**（fail-closed） | **禁止**（fail-closed） |
| 是否允许被其他节点作为 `dialer-proxy` 上游 | **禁止**（仅限末端落地） | **禁止**（仅限末端落地） |
| `username` / `password` | 可同时省略；若提供其一则必须两者均为 1..4096 非空无控制字符字符串 | 同左 |
| `udp` | 布尔值，默认 `True`（不产生入口端点） | 仅允许省略或 `False`；若为 `True` 立即拒绝；规范化输出 `udp: False` |
| `tls` | 布尔值，默认 `False`；规范化显式写出 `tls` | 布尔值，默认 `False`；规范化显式写出 `tls` |
| `skip-cert-verify` | 仅允许省略或 `False`；若为 `True` 立即拒绝；当 `tls: True` 时显式写出 `skip-cert-verify: False` | 同左 |
| `sni` / 域名 Pin 与 TLS | Mihomo `socks5` 出站无 `sni` 字段：若 `tls: True` 且原始 `server` 为域名（Pin 后变成 IPv4 会导致证书校验失败），**fail-closed 拒绝**（提示改用 IPv4 证书匹配的直连 IP 或改用 `http`+`sni`/`vless`/`trojan`） | 当 `tls: True` 时按 `_tls` 校验 `sni`（默认取原始域名/IPv4），显式输出 `sni` 与 `skip-cert-verify: False`；当 `tls: False` 且出现 `sni` 时拒绝 |

> 注：未开启 TLS 的 `socks5`/`http` 落地节点，规范化输出 `tls: False` 且不输出 `skip-cert-verify`（或显式输出 `skip-cert-verify: False` 保持幂等；为统一幂等，约定当 `tls: False` 时只输出 `tls: False`，不写 `skip-cert-verify`/`sni`；若输入写了 `skip-cert-verify: False` 则合法通过并在规范化时省略，复验时同样得到 `tls: False`，完全幂等！）。

### 2.2 两阶段解析与图校验状态机

```text
Input (fields or yaml)
  │
  ├─[YAML 模式预检]
  │   ├─ _safe_yaml (macOS: Ruby/Psych; Windows: safe_yaml.py)
  │   ├─ _reject_directives (脚本/provider/path/file/url 等零容忍)
  │   ├─ 顶层白名单检查 (_IGNORED_TYPES)
  │   └─ proxy-groups 专项检查:
  │        每项须为 dict；若 group.get('type') 忽略大小写为 'relay' -> FAIL-CLOSED 拒绝
  │
  ├─[Phase 1: 节点骨架与链式图校验 (resolve_chain_graph)]
  │   ├─ 校验 raw_nodes 为 list 且 1 <= len <= MAX_NODES (16)
  │   ├─ 逐项校验 dict、type ∈ SUPPORTED_TYPES、选项键 ⊆ _OPTIONS[kind]
  │   ├─ 原始名称表 name_to_index:
  │   │    若存在 'name'：_text(name, 256)，若重复 -> FAIL-CLOSED 拒绝；记录 _NAME_WARNING
  │   ├─ 逐项解析 'dialer-proxy'（若存在）：
  │   │    ├─ _text(dp, 256)
  │   │    ├─ dp.lower() ∈ _RESERVED_OUTBOUNDS -> FAIL-CLOSED 拒绝
  │   │    ├─ dp ∉ name_to_index -> FAIL-CLOSED 拒绝（禁止悬空引用/代理组引用）
  │   │    └─ upstream[i] = name_to_index[dp]
  │   ├─ 角色与传输兼容性约束：
  │   │    ├─ 若 kind ∈ CHAIN_ONLY_TYPES 且 upstream[i] is None -> FAIL-CLOSED 拒绝
  │   │    ├─ 若上游节点类型 ∈ CHAIN_ONLY_TYPES -> FAIL-CLOSED 拒绝（禁止非加密落地做中转）
  │   │    └─ 图遍历（对每个节点 i）：
  │   │         ├─ 检测自环 (upstream[i] == i) 与任意环路 -> FAIL-CLOSED 拒绝
  │   │         ├─ 计算跳数 hops (入口=1, 2跳=2, ...)；若 hops > MAX_CHAIN_HOPS (4) -> FAIL-CLOSED 拒绝
  │   │         └─ 若节点类型为 UDP-only ('tuic', 'hysteria2') 且 upstream[i] is not None：
  │   │              校验整条上游链每个前置节点的有效 udp 为 True，否则 FAIL-CLOSED 拒绝
  │   └─ 断言至少存在 1 个入口节点 (upstream[i] is None) 且至少存在 1 个末端出口节点 (未被引用)
  │
  ├─[Phase 2: 逐节点规范化、DNS Pinning 与围栏计算]
  │   ├─ 逐节点执行 _node(...)：
  │   │    ├─ 所有节点（含落地节点）统一校验公网单播 IPv4（禁止 port 53、私网/保留/Fake-IP/IPv6）；
  │   │    │   域名仅在显式提供 resolver 时解析并钉死为最小公网 IPv4（避免 proxy-server-nameserver 递归死锁与上游内网 SSRF）
  │   │    ├─ 节点名统一重写为 'proxy-{index}'
  │   │    └─ 若 upstream[i] is not None：写入 node['dialer-proxy'] = f'proxy-{upstream[i]}'
  │   ├─ endpoints 集合：
  │   │    └─ 仅当 upstream[i] is None（根入口节点）时，合并 node_endpoints 到 endpoints
  │   └─ 告警集合 warnings：
  │        ├─ 若存在任意链式节点：添加 _CHAIN_WARNING
  │        └─ 若存在任意未开启 TLS 的 socks5/http 落地节点：添加 _CHAIN_PLAINTEXT_HOP_WARNING
  │
  └─[Phase 3: _guest_policy(nodes) 输出]
      ├─ transit = {n['dialer-proxy'] for n in nodes if 'dialer-proxy' in n}
      ├─ exit_names = [n['name'] for n in nodes if n['name'] not in transit]
      ├─ 断言 len(exit_names) >= 1 且 len(endpoints) >= 1
      └─ proxy-groups = [{'name': 'PROXY', 'type': 'select', 'proxies': exit_names}]
```

### 2.3 固定告警文案与 `summary` 契约

- `summary` 保持现有 5 个键不变：`{'node_count', 'endpoint_count', 'protocols', 'warnings', 'normalization_required'}`（100% 兼容存量票据与 `vpn_store._SUMMARY_KEYS`）。
- 新增 2 条固定常量告警（同步注册至 `vpn_store._SAFE_WARNINGS`、`static/preinstall.js` `WARNINGS` 与 `static/debian.js` `WARNINGS`）：
  1. `_CHAIN_WARNING = 'Chained proxy dependencies were preserved; only entry nodes are allowed through the guest fence and only exit nodes appear in PROXY.'`
     - 中文翻译：`'已保留链式代理跳转关系：网络围栏仅放行入口节点，PROXY 选择器仅列出末端出口节点。'`
  2. `_CHAIN_PLAINTEXT_HOP_WARNING = 'Chained SOCKS5/HTTP exit nodes without TLS send credentials unencrypted from the upstream proxy to the exit server.'`
     - 中文翻译：`'未启用 TLS 的 SOCKS5/HTTP 落地节点将在中转服务器到落地服务器之间明文传输节点凭据（客机到中转仍走加密隧道）。'`

---

## 3. 安全边界、不变量与威胁模型分析

| 威胁/风险场景 | 防护机制与硬不变量 |
|---|---|
| **T1. 绕过第一跳直连落地节点** | `endpoints` 严格只收集无 `dialer-proxy` 的根入口节点；落地节点 IP/端口不写入 gvproxy / `DebianPacketPolicy` 白名单，客机物理网卡无法与落地服务器直连。 |
| **T2. 明文 `socks5`/`http` 直接出公网或做中转** | `CHAIN_ONLY_TYPES` 强制要求存在 `dialer-proxy` 且禁止被其他节点引用；客机到公网第一跳 100% 为已审加密协议（`tuic`/`vless`/`trojan`/`ss`/`hysteria2`），且多跳链中所有非末端节点均为加密协议。 |
| **T3. `relay` 代理组静默降级** | YAML `proxy-groups` 含 `type: relay` 时直接 fail-closed 报错，绝不静默丢弃；避免用户以为走链式落地、实际直连中转或落地。 |
| **T4. `dialer-proxy` 指向 `DIRECT` / 代理组 / 不存在节点** | `dialer-proxy` 强制精确匹配 `proxies` 中唯一的原始 `name`，且禁止匹配保留出站名；最终输出恒为 `proxy-<k>`，绝不可能逃逸到 `DIRECT`。 |
| **T5. 环路 / 自环 / 过深链耗尽资源** | 图遍历强校验无自环、无环路、`hops <= 4`，且节点总数仍受 `MAX_NODES = 16` 限制。 |
| **T6. 落地域名引发 Mihomo DNS 死锁或上游 SSRF** | 落地节点与入口节点同样禁止私网/环回/CGNAT/链路本地/Fake-IP/IPv6，同样强制公网 IPv4 或经用户显式授权的宿主机 DNS Pinning（最小公网 IPv4），彻底消除 `proxy-server-nameserver#PROXY` 递归死锁与针对中转机内网（`127.0.0.1` / `169.254.169.254`）的 SSRF。 |
| **T7. 无 GUI 的 Debian 客机默认错选纯中转节点** | `PROXY` 选择器自动排除纯中转节点，只列末端出口节点，默认第一项即为落地出口。 |
| **T8. 敏感凭据与节点名泄露到日志/报错/UI** | 所有新增 `VPNConfigurationError` 均为固定常量字符串，不插值任何用户输入；原始节点名不进入输出配置、日志或 `summary`；`socks5`/`http` 的 `username`/`password` 仅存于私有 `private_config`。 |
| **T9. `_check_policy` / `store_saved` / `preinstall_runtime` 复验破坏或篡改** | 规范化输出对 `parse_submission({'input_mode': 'fields', 'nodes': config['proxies']})` 100% 逐字节幂等（含前向引用、多跳、多落地）；篡改 `dialer-proxy` 或将落地端点塞入 `endpoints` 会立刻触发 `_INVALID_RECORD` / `endpoint-config-mismatch`。 |
| **T10. 前端校验拒绝合法链式返回或误放开单节点明文表单** | `static/preinstall.js` 区分 `PROTOCOLS`（单节点手工表单 5 种加密协议）与 `SUMMARY_PROTOCOLS`（校验后端返回 7 种协议）；`static/debian.js` 手工表单同样仅提供 5 种加密协议。 |

### 3.1 特别说明：重复 `name` 与向后兼容性
- **无 `dialer-proxy` 的提交**：保留节点 `name` 可选的既有行为；若出现两个显式完全相同的 `name` 亦统一拒绝（Mihomo 本身即拒绝重复节点名，避免潜伏运行时启动失败）。
- **无任何链式节点的提交**：输出的 `private_config`、`endpoints`、`summary`（含 `warnings`）与当前 `v1.7.11` **逐字节 100% 一致**。
- **已有已保存的 VM / Ticket**：`_SUMMARY_KEYS`、`vpn-bundle.json` 结构、`_VERSION = 2` 均不变，无缝兼容。

---

## 4. 受影响文件清单

| 文件 | 变更内容 |
|---|---|
| `vpn_config.py` | 新增 `MAX_CHAIN_HOPS`、`ENTRY_TYPES`、`CHAIN_ONLY_TYPES`、扩展 `SUPPORTED_TYPES`、新增 `_CHAIN_WARNING` / `_CHAIN_PLAINTEXT_HOP_WARNING`、`proxy-groups` 的 `relay` 拒绝检查、两阶段链式图校验与匿名化重映射、`socks5`/`http` 落地协议解析、入口专用 `endpoints` 与末端专用 `PROXY` 组生成。 |
| `vpn_store.py` | 将 `_CHAIN_WARNING` 与 `_CHAIN_PLAINTEXT_HOP_WARNING` 加入 `_SAFE_WARNINGS`（其余逻辑与 `_check_policy` 保持零结构变动，确认幂等兼容）。 |
| `static/preinstall.js` | 区分 `PROTOCOLS`（单节点表单 5 协议）与 `SUMMARY_PROTOCOLS`（校验返回 7 协议）；`WARNINGS` 新增两条链式告警中文翻译；YAML 说明文案补充支持 `dialer-proxy` 链式代理。 |
| `static/debian.js` | `WARNINGS` 同步新增两条链式告警中文翻译；YAML 粘贴提示补充支持 `dialer-proxy` 链式代理及 `socks5`/`http` 落地节点。 |
| `examples/vpn/clash.yaml` | 保持 `proxies: []` 默认空模板不变，在末尾增加 `dialer-proxy` 链式代理（加密入口 + `socks5` 落地）注释示例块。 |
| `VPN_CONFIG.md` | 更新支持协议表、链式代理规范（`dialer-proxy`、最多 4 跳、无环、仅入口进围栏、仅出口进 `PROXY`、`relay` 组拒绝）及新增固定告警说明。 |
| `API_CONTRACT.md` | 更新 `/api/preinstall/vpn/validate` 的 `summary.protocols` 与 `warnings` 契约说明。 |
| `tests/test_vpn_config.py` | 更新 `SUPPORTED_TYPES` 相关基础用例为 `ENTRY_TYPES` + `CHAIN_ONLY_TYPES` 分类验证；新增完整链式代理正反向单元测试（见 §5）。 |
| `tests/test_vpn_store.py` | 新增链式代理票据存储、`_check_policy` 幂等、篡改拦截（向 `endpoints` 注入落地节点 / 修改 `dialer-proxy`）、`store_saved` 复用回归测试。 |
| `tests/test_preinstall_ui.js` | 新增链式代理 `summary`（含 `socks5`/`http` 协议与新增告警）前端校验通过、单节点表单不含 `socks5`/`http` 的单测。 |
| `tests/test_windows_debian.py` | 新增经 `safe_yaml.py` 解析含 `dialer-proxy` + `socks5`/`http`（及中文节点名、前向引用、`relay` 组拒绝）的端到端兼容单测。 |

---

## 5. 验收测试矩阵

| 类别 | 编号 | 测试用例 | 预期结果 |
|---|---|---|---|
| **正常链式** | T-01 | 2 跳：`vless` 入口 + `socks5` 落地（带认证/无认证、无 TLS） | 解析成功；`dialer-proxy` 重写为 `proxy-1`；`endpoints` 仅含 `vless` 入口；`PROXY` 仅含 `['proxy-2']`；含 `_NAME_WARNING` + `_CHAIN_WARNING` + `_CHAIN_PLAINTEXT_HOP_WARNING`。 |
| **正常链式** | T-02 | 2 跳：`trojan` 入口 + `http` 落地（`tls: true`, `sni`） | 解析成功；`udp: False`；无明文告警，含 `_CHAIN_WARNING`；`endpoints` 仅含 `trojan`。 |
| **正常链式** | T-03 | 2 跳加密链：`ss` 入口 + `vless` Reality 落地；`tuic` 入口 + `hysteria2` 落地 | 均成功；`endpoints` 仅含入口节点；`PROXY` 仅含落地节点；无明文告警。 |
| **正常链式** | T-04 | 3 跳与 4 跳边界链（`A -> B -> C -> D`，4 节点 3 跳） | 4 跳成功；`endpoints` 仅含 `A`；`PROXY` 仅含 `D`。 |
| **正常链式** | T-05 | 前向引用（YAML 中落地节点排在入口节点之前） | 解析成功且 `dialer-proxy` 正确映射到入口 `proxy-2`；`PROXY` 仅含 `['proxy-1']`；`_check_policy` 复验逐字节幂等。 |
| **正常链式** | T-06 | 多落地共享同一入口（`A <- B1`, `A <- B2`）+ 独立节点 `C` | `endpoints` 含 `A` 和 `C`（不含 `B1`/`B2`）；`PROXY` 含 `B1`, `B2`, `C`（不含 `A`）。 |
| **正常链式** | T-07 | 域名 Pinning（入口与落地均为域名 + 显式 resolver） | 入口与落地均被钉死为最小公网 IPv4，保留 TLS SNI/servername；`endpoints` 仍只含入口 IPv4。 |
| **拒绝/安全** | T-08 | `dialer-proxy` 悬空引用（目标不存在 / 指向 `proxy-groups` 组名） | 拒绝，固定报错，不泄露输入值。 |
| **拒绝/安全** | T-09 | `dialer-proxy` 引用保留名（`DIRECT`/`REJECT`/`PROXY`/`PASS`/`COMPATIBLE`，大小写变体） | 拒绝。 |
| **拒绝/安全** | T-10 | 自环（`A -> A`）、2 节点环（`A -> B -> A`）、3 节点环（`A -> B -> C -> A`） | 均拒绝。 |
| **拒绝/安全** | T-11 | 超最大跳数（5 节点串联 `A -> B -> C -> D -> E`） | 拒绝。 |
| **拒绝/安全** | T-12 | 重复节点 `name`（两个节点同名，无论是否被引用） | 拒绝。 |
| **拒绝/安全** | T-13 | `socks5` 或 `http` 缺少 `dialer-proxy`（企图直连） | 拒绝。 |
| **拒绝/安全** | T-14 | 任意节点将 `socks5` 或 `http` 作为 `dialer-proxy` 上游 | 拒绝。 |
| **拒绝/安全** | T-15 | `http` 设置 `udp: true`；`socks5`/`http` 设置 `skip-cert-verify: true`；`http` `tls: false` 但带 `sni`；`socks5` `tls: true` 但 `server` 为域名；仅提供 `username` 或仅提供 `password` | 全部拒绝。 |
| **拒绝/安全** | T-16 | `tuic` 或 `hysteria2` 节点的上游（直接或间接）设置 `udp: false` | 拒绝。 |
| **拒绝/安全** | T-17 | YAML `proxy-groups` 含 `type: relay`（含大小写 `RELAY`）或非 dict 元素 | 拒绝，绝不静默丢弃。 |
| **拒绝/安全** | T-18 | 落地节点 `server` 为私网/环回/Fake-IP（如 `127.0.0.1`, `10.0.0.1`, `198.18.0.1`）或 `port: 53` | 拒绝（防上游 SSRF）。 |
| **存储/复验** | T-19 | `vpn_store.store_submission` → `load_configuration` → `claim_configuration` → `store_saved` 全流程；篡改已存票据（向 `endpoints` 加入落地 IP 或修改 `dialer-proxy`） | 正常流程全通过；篡改均被 `_check_policy` 拦截。 |
| **跨平台/前端** | T-20 | `safe_yaml.py` 解析链式 YAML 与 Ruby/Psych 输出一致性；`static/preinstall.js` 校验含 `socks5`/`http` 的 `summary` 通过且表单下拉不含 `socks5`/`http`；`static/debian.js` 翻译新告警；`examples/vpn/clash.yaml` 取消链式注释后可通过校验。 | 全部通过。 |
| **回归保护** | T-21 | 全量 Python 单测 + JS 单测 + `node --check` + `windows/build_windows_bundle.py --verify-only` + `packet_policy.py` SHA-256 校验 + 商业闭源隔离核查。 | 零失败、零残留。 |

---

## 6. 回滚策略

1. 所有修改限定在独立功能分支 `feat/clash-proxy-chain`，主干 `main` 在最终确认合并前零改动；
2. 即使合并后如需回滚，因 `vpn_store` 票据格式版本、`_SUMMARY_KEYS`、`vpn-bundle.json` 与 `packet_policy.py` 均无破坏性 schema 变更，直接 `git revert` 该功能提交即可恢复至 `v1.7.11` 行为（唯一影响：使用 `dialer-proxy`/`socks5`/`http` 新特性的 VM 在回滚后重新校验配置时需更换为单节点配置）。
