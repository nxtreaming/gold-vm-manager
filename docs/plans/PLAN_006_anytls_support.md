# PLAN_006 (v1.1): AnyTLS 代理协议安全导入支持方案

- **版本**：v1.1（Step 2 `court` 独立方案审查 `O20261209-16` 结论 **`APPROVE WITH REVISIONS`**，0 P0 / 2 P1 / 7 P2 / 6 Nit；本版已逐条闭环全部 P1-1..P1-2、P2-1..P2-7 与 N-1..N-6，冻结为 Step 3 编码与 Step 4 代码审查基线）
- **日期**：2026-12-09
- **主干基线**：`origin/main` @ `fabfbec`（`v1.7.15`）
- **工作分支**：`feat/anytls-support`（独立 worktree 隔离开发）
- **审查报告**：`docs/reviews/REVIEW_PLAN_006_anytls_support.md`
- **`packet_policy.py` 基线 SHA-256（不可变更）**：`3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`
- **核实 Mihomo 核心版本与源码证据（P1-2 / P2-2）**：
  - Debian VZ / Windows QEMU 钉住 `Mihomo v1.19.34`（`debian_artifacts.py:100-118`，实测本地缓存 `mihomo-linux-arm64-v1.19.34.gz` SHA-256 = `daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f`，二进制符号表确认编入 `github.com/metacubex/mihomo/adapter/outbound.NewAnyTLS` 及 `idle-session-check-interval`/`idle-session-timeout`/`min-idle-session` tag）；
  - macOS Tart 一键预装钉住 `Clash Verge Rev v2.5.10`（`guest_app_pins.py:39-50`），本机实测内置 `verge-mihomo` 为 `Mihomo Meta v1.19.33 darwin arm64 (with_gvisor)`，已用 `verge-mihomo -t` 实测通过本方案生成的单节点与链式 `anytls` 配置；
  - 上游源码逐行核对（`MetaCubeX/mihomo` tag `v1.19.33` 与 `v1.19.34` 对 `adapter/outbound/anytls.go`、`transport/anytls/client.go`、`transport/anytls/session/client.go` 的 `diff -u` 均为 **0 行差异**）：
    - `adapter/outbound/anytls.go:27-51`：`AnyTLSOption` 结构体字段清单（`password`、`alpn`、`sni`、`client-fingerprint`、`skip-cert-verify`、`udp`、`idle-session-check-interval`、`idle-session-timeout`、`min-idle-session` 等；无 `tls`/`network`/`disable-sni` 字段）；
    - `adapter/outbound/anytls.go:61-80, 102, 111-112` 与 `transport/anytls/client.go:68-99`：AnyTLS 通过 TCP 拨号上游（`c.dialer.DialContext(ctx, N.NetworkTCP, c.server)`），`ListenPacketContext` 经 UoT v2（`uot.RequestDestination(2)`）承载 UDP，`SupportUOT() == true`；
    - `transport/anytls/session/client.go:50-55`：`if idleSessionCheckInterval <= time.Second*5 { idleSessionCheckInterval = time.Second * 30 }`，`if c.idleSessionTimeout <= time.Second*5 { c.idleSessionTimeout = time.Second * 30 }`（因此 `<= 5` 秒会被静默重置为 30 秒，有效下界为 **6 秒**）；
    - `transport/anytls/session/client.go:192-196`：`minIdleSession` 在 `idleCleanupExpTime` 中决定至少**保留**多少条空闲会话不被超时关闭（而非预开连接）。

---

## 1. 背景、目标与非目标

### 1.1 背景
Gold VM Manager 的所有客机引擎（macOS Tart 一键预装、macOS Debian VZ、Windows Debian QEMU）均共用 `vpn_config.py` 对用户提交的 Clash / Mihomo 节点配置做 fail-closed 严格校验与端点提取，以便宿主机网络围栏（`PacketPolicy`）仅放行已校验的公网节点端点。

目前 `vpn_config.py` 的加密协议白名单仅包含 5 种协议：`tuic`、`vless`、`trojan`、`ss`、`hysteria2`（及链式末端落地专用的 `socks5`、`http`）。随着服务端广泛采用 **AnyTLS**（基于标准 TCP + TLS 的防 TLS-in-TLS 指纹代理协议，已为 Mihomo v1.19.x 原生支持），用户导入 `type: anytls` 节点时会被 `vpn_config.py` 直接拒绝，无法进入受保护启动流程。

### 1.2 目标
1. **在 `vpn_config.py` 受审加密协议白名单中新增 `anytls`**：支持作为独立入口节点、链式代理入口（转发 TCP 下游）、中转（转发 TCP 下游）或链式出口节点（挂在任意加密上游之后）。
2. **严格 fail-closed 字段校验与 Phase 1 零 DNS 静态预检（P2-1 / P2-2）**：仅放行经过审核的 AnyTLS 必需与安全可选字段（`password`、`sni`、`skip-cert-verify: false`、`alpn`、`client-fingerprint`、`udp`、`dialer-proxy` 以及有界会话池参数 `idle-session-check-interval` ∈ `[6, 3600]`、`idle-session-timeout` ∈ `[6, 3600]`、`min-idle-session` ∈ `[0, 64]`），并在 Phase 1 新增 `_anytls_static(raw)`，确保任何非法字段或越界值在调用 `resolver` 之前即 fail-closed 拒绝。
3. **精确传输层与围栏端点映射**：AnyTLS 底层恒为 TCP + TLS，作为根入口节点时仅向 `endpoints` 注册 `('tcp', public_ipv4, port)`（不注册 UDP 端点）；作为链式非根节点时不进入 `endpoints`，并受既有同址防绕过校验约束。
4. **防独立与链式 `anytls(udp=False)` 的 UDP 回落 `DIRECT`（P1-1，采纳方案 A）**：当 `_guest_policy` 检测到任一链式出口 `udp is False`，**或**任一独立出口 `type == 'anytls'` 且 `udp is False` 时，输出 `rules: ['MATCH,PROXY', 'MATCH,REJECT']`，避免 macOS Tart 首次设置无围栏期间 UDP 流量经 `DIRECT` 泄露真实 IP；同时保持不含 `anytls` 的全部存量非链式配置逐字节兼容。
5. **保守 Fail-Closed 链式 UDP 策略（P1-2 / CR-L2）**：在未完成端到端运行时 UoT 冒烟验证前，v1 **不把 `anytls` 加入 UoT 停止列表**，且显式**拒绝** UDP 依赖型下游节点（`tuic`、`hysteria2`、`ss(udp=True)`，含省略 `udp` 默认为 `True` 的 `ss`）把 `anytls` 作为承载其 UDP 的上游（若中间经 `vless`/`trojan(udp=True)` UoT 节点隔开则允许，因 `anytls` 此时仅承载 TCP）；而 `anytls` 作为上游承载 TCP 下游（`socks5`/`http`/`vless`/`trojan`/`anytls`/`ss(udp=False)`）以及作为下游挂在任意加密上游之后均完整支持。
6. **前后端、模板与文档全链路对齐**：同步更新 `static/preinstall.js`、`static/debian.js`、`examples/vpn/clash.yaml`、`VPN_CONFIG.md` 与 `API_CONTRACT.md`，确保 YAML 导入、文件导入、手工单节点表单、已保存 VM 节点复用（`vpn_store.store_saved`）全路径一致可用。
7. **存量与跨平台逐字节兼容**：现有 5 种加密协议与链式 `socks5`/`http` 的解析结果、`vpn_store` 票据 schema、`_SUMMARY_KEYS` 与 `packet_policy.py` 保持零破坏性变更。

### 1.3 非目标
- **绝不修改 `packet_policy.py`** 与 `debian_policy.py`。
- **不修改** `vpn_store.py` 票据结构（`vpn_store.py` 直接导入 `vpn_config.SUPPORTED_TYPES`，无需改动其 schema）。
- **不修改** `safe_yaml.py` 词法规则或已废弃的 `provisioning.py`。
- **不支持** `anytls` 的 `shadow-tls-opts`、`restls-opts`、`jls-opts`、`ech-opts`、`name-cert-verify`、`fingerprint`（SHA-256 证书钉扎，安全性高于 `skip-cert-verify`，登记为后续单独审查候选，见 P2-5）、`ca`/`ca-str`、`certificate`/`private-key`、`client-metadata`、`disable-reuse`、`smux`、`tfo`、`mptcp`、`ip-version`、`interface-name`、`routing-mark`、`skip-cert-verify: true`、`disable-sni`、`tls` 或 `network` 字段（均保持 fail-closed 拒绝）。
- **v1 不支持**将 `anytls` 作为承载 UDP 依赖型链式下游（`tuic`/`hysteria2`/`ss(udp=True)`）UDP 流量的 `dialer-proxy` 上游（经 `vless`/`trojan` UoT 节点隔开时仅承载 TCP，允许；待后续补齐运行时 UoT 冒烟证据后再独立评估放开）。
- **不在手工单节点表单中堆砌高级会话池调优参数**（`idle-session-check-interval`、`idle-session-timeout`、`min-idle-session`）：手工表单保持简洁（`preinstall.js` 为密码/SNI/ALPN/TLS 指纹/UDP，`debian.js` 为密码/SNI/TLS 指纹/UDP），高级会话池参数在 YAML 与 `fields` API 中完整支持，未填时沿用 Mihomo 默认值（`30/30/0`），与现有 `tuic` 高级定时参数的设计一致。

---

## 2. 数据结构、协议规范与状态机

### 2.1 协议集合与选项白名单（`vpn_config.py`）

```python
# Keep ENCRYPTED_TYPES strictly alphabetically sorted (tests assert exact list equality).
ENCRYPTED_TYPES = ('anytls', 'hysteria2', 'ss', 'trojan', 'tuic', 'vless')
CHAIN_ONLY_TYPES = ('http', 'socks5')
SUPPORTED_TYPES = tuple(sorted(ENCRYPTED_TYPES + CHAIN_ONLY_TYPES))
# => ('anytls', 'http', 'hysteria2', 'socks5', 'ss', 'trojan', 'tuic', 'vless')
```

- `_OPTIONS['anytls']` 定义：
  ```python
  'anytls': _COMMON | _TLS | {
      'password', 'sni',
      'idle-session-check-interval', 'idle-session-timeout', 'min-idle-session',
  },
  ```
  其中：
  - `_COMMON = {'name', 'type', 'server', 'port', 'udp', 'dialer-proxy'}`
  - `_TLS = {'skip-cert-verify', 'alpn', 'client-fingerprint'}`

#### `anytls` 字段级校验与规范化输出表（已整合 P2-1、P2-2、N-1）

> 注（N-1）：所有字符串均先经 `_bounded_tree`（`vpn_config.py:134`）拦截控制字符（`ord < 32` 或 `127`）与超长（`> 4096`），再由 `_text`（`:237-240`）校验非空字符串类型与上限长度，两者分工不变。

| 字段 | 是否必填 | 允许类型与范围 | 规范化输出行为 | 违规行为（Fail-Closed） |
|---|---|---|---|---|
| `type` | 必填 | 精确字符串 `'anytls'`（区分大小写） | `'anytls'` | Phase 1 拒绝 |
| `name` | 可选 | `1..256` 字符串（无控制字符由 `_bounded_tree` 保障） | 重写为 `'proxy-<index>'`，触发 `_NAME_WARNING` | Phase 1 拒绝 |
| `server` | 必填 | 公网单播 IPv4，或显式 opt-in `resolver` 下合法域名（禁私网/CGNAT/Fake-IP/IPv6） | 固定为最小公网 IPv4；域名触发 `_PIN_WARNING` | Phase 2 拒绝 |
| `port` | 必填 | 严格 `int`（非 bool），`1..65535` 且 `!= 53` | 原整数 | Phase 2 拒绝 |
| `password` | 必填 | `1..4096` 非空字符串（无控制字符由 `_bounded_tree` 保障，绝不 trim） | 原字符串 | Phase 1 (`_anytls_static`) 拒绝，不回显密文 |
| `udp` | 可选 | 严格 `bool`，默认 `True` | 显式输出 `bool` | Phase 1 拒绝非 bool |
| `sni` | 可选 | 合法域名或公网单播 IPv4；省略时默认取原始 `server`（域名或公网 IPv4） | 显式输出 `sni` | 显式提供非法 `sni` 时 Phase 1 (`_anytls_static`) 拒绝 |
| `skip-cert-verify` | 可选 | 严格 `bool`，仅允许 `False`（默认 `False`） | 显式输出 `False` | Phase 1 (`_anytls_static`) 拒绝 `True` 或非 bool |
| `alpn` | 可选 | `list[str]`，1..8 项，每项匹配 `^[A-Za-z0-9./_-]{1,32}$` | 浅拷贝 `list` | Phase 1 (`_anytls_static`) 拒绝 |
| `client-fingerprint` | 可选 | `chrome` / `firefox` / `safari` / `ios` / `android` / `edge` | 原字符串 | Phase 1 (`_anytls_static`) 拒绝其他值（含 `random`） |
| `idle-session-check-interval` | 可选 | 严格 `int`（非 bool），**`6..3600`**（秒；Mihomo `<= 5` 会静默回退 30s） | 若提供则原样输出；省略则不输出 | Phase 1 (`_anytls_static`) 拒绝 `< 6`、`> 3600`、bool、字符串 |
| `idle-session-timeout` | 可选 | 严格 `int`（非 bool），**`6..3600`**（秒；Mihomo `<= 5` 会静默回退 30s） | 若提供则原样输出；省略则不输出 | Phase 1 (`_anytls_static`) 拒绝 `< 6`、`> 3600`、bool、字符串 |
| `min-idle-session` | 可选 | 严格 `int`（非 bool），**`0..64`**（空闲清理时至少保留的会话数） | 若提供则原样输出；省略则不输出 | Phase 1 (`_anytls_static`) 拒绝 `< 0`、`> 64`、bool、字符串 |
| `dialer-proxy` | 可选 | 1..256 非空白字符串，指向 `proxies` 中唯一存在的加密节点原始名，非保留出站名 | 重写为 `'proxy-<upstream_index>'` | Phase 1 按既有 DAG 规则拒绝 |

### 2.2 解析状态机与现有流程集成（已整合 P1-1、P1-2、P2-1、N-6）

```text
Phase 1 (_plan_chain, 零 resolver 调用)
  ├─ 校验 raw['type'] ∈ SUPPORTED_TYPES
  │    （固定报错更新为: 'Unsupported proxy type; supported types are tuic, vless, trojan, ss, hysteria2, anytls, and chained socks5 or http'）
  ├─ 校验 set(raw) ⊆ _OPTIONS[kind]（拦截 tls/network/disable-sni/fingerprint/shadow-tls-opts 等）
  ├─ anytls ∈ ENCRYPTED_TYPES => 默认 udp = True
  ├─ 若 kind == 'anytls'：调用 _anytls_static(raw) 在零 DNS 阶段完成全部静态校验（P2-1）：
  │    ├─ password = _text(raw.get('password'))
  │    ├─ skip-cert-verify 为 True 或非 bool -> 拒绝
  │    ├─ 若提供 sni：必须满足 _hostname(sni) 或 _public_ipv4(sni)
  │    ├─ 若提供 alpn：校验 1..8 个合法协议名字符串
  │    ├─ 若提供 client-fingerprint：校验 ∈ 6 个已知浏览器指纹
  │    ├─ 若提供 idle-session-check-interval / idle-session-timeout：_integer(v, 6, 3600)
  │    └─ 若提供 min-idle-session：_integer(v, 0, 64)
  ├─ DAG / 环路 / 最大链长(4) / 保留出站名 / 重名歧义检查（复用既有逻辑）
  └─ 精确 UDP 链路兼容性检查（P1-2 v1 fail-closed）：
       - anytls 自身底层为 TCP（needs_udp = False），允许挂在任意加密上游（含 ss udp=False）之后；
       - 当下游 UDP 节点（tuic / hysteria2 / ss udp=True）向上追溯上游链时：
           - 若 types[curr] == 'anytls' -> FAIL-CLOSED 拒绝
             （'UDP-dependent chained proxy cannot use AnyTLS as a dialer-proxy upstream'）；
           - 若 not udps[curr] -> FAIL-CLOSED 拒绝；
           - 若 types[curr] in ('vless', 'trojan') -> 停止向上要求 UDP（保持既有行为不变）。

Phase 2 (_node, DNS Pinning 与围栏端点提取)
  ├─ _endpoint：公网 IPv4 校验或显式 resolver Pinning
  ├─ transports = ['tcp']（不注册 UDP 端点）
  ├─ _tls(raw, node, 'sni', default_name)：强制 skip-cert-verify=False，设置 sni/alpn/client-fingerprint
  ├─ 写入已于 Phase 1 校验通过的 password 及可选会话池整数（idle-session-check-interval / idle-session-timeout / min-idle-session）
  └─ 根节点加入 endpoints & root_addrs；非根节点加入 chained_addrs（与既有同址冲突检查整合）

Phase 3 (_guest_policy, 已整合 P1-1 方案 A)
  ├─ 保持既有出口优先排序（链式出口在前、独立出口在后）与 PROXY 选择器策略
  ├─ reject_udp = any((not node['udp']) and ('dialer-proxy' in node or node['type'] == 'anytls') for node in exit_nodes)
  ├─ rules = ['MATCH,PROXY', 'MATCH,REJECT'] if reject_udp else ['MATCH,PROXY']
  └─ 无新增 warning 常量（保持既有 _SAFE_WARNINGS 与 5 键 summary 契约不变）
```

### 2.3 幂等性验证
对规范化后的 `anytls` 节点（含所有可选字段、链式入口/中转/出口形态），以 `{'input_mode': 'fields', 'nodes': saved_nodes}` 无 `resolver` 再次调用 `parse_submission`：
- 输出所有键均属于 `_OPTIONS['anytls']`；
- `server` 已为公网单播 IPv4，`sni`/`skip-cert-verify`/`udp`/`password` 及可选字段全部保持原值；
- `private_json` 与 `endpoints` 100% 逐字节幂等，确保 `vpn_store.store_saved`、`_check_policy` 及 `preinstall_runtime._private_config` 全链路通过。

---

## 3. 安全边界、不变量与威胁模型分析

| 威胁/风险场景 | 防护机制与安全边界 |
|---|---|
| **S1. 证书校验绕过 / SNI 关闭 / 自定义 CA 注入** | `_anytls_static` 与 `_tls` 双重强制 `skip-cert-verify: False` 并拒绝 `True` 或非 bool；`disable-sni`、`fingerprint`、`ca`、`ca-str`、`certificate`、`private-key` 均不在 `_OPTIONS['anytls']`（且后四项额外被 `_DANGEROUS_KEYS` 全局拦截）。同时在 `VPN_CONFIG.md` 与模板注释明示：服务端须持与 `sni` 匹配的受信任证书，不支持自签证书或关闭校验（P2-5）。 |
| **S2. 空闲连接池资源滞留（P2-2 修正）** | 依据 Mihomo `transport/anytls/session/client.go:50-55, 192-196`，限制 `idle-session-check-interval` 与 `idle-session-timeout` 在 `6..3600` 秒（避免 `<= 5` 被静默回退至 30s 及负数/超大值），限制 `min-idle-session` 在 `0..64`（限制空闲清理时强制**保留**不关闭的空闲 TLS 会话上限，防止长期滞留海量空闲连接）。 |
| **S3. 围栏端点泄露 / UDP 回落 `DIRECT`（P1-1 方案 A 修正）** | AnyTLS 仅向 `PacketPolicy` 注册 `('tcp', ip, port)`，绝不放行未使用的 UDP 端口；仅根入口节点进入 `endpoints`，非根节点禁止与任何根节点共享 `(ip, port)`（跨传输层亦禁止）。无论 `anytls` 作为**独立出口**还是**链式出口**，只要 `udp is False`，`_guest_policy` 一律生成 `rules: ['MATCH,PROXY', 'MATCH,REJECT']`，即使在 macOS Tart 首次设置无围栏阶段也能阻止客机 UDP 回落 `DIRECT` 泄露宿主机真实 IP；且不含 `anytls` 的既有非链式配置规则保持 `['MATCH,PROXY']` 逐字节不变。 |
| **S4. 凭据与节点名泄露** | 密码经 `_bounded_tree` + `_text` 校验（1..4096、无控制字符、不 trim），所有报错使用固定常量文本，绝不插值密码、SNI、IP 或节点名；`summary` 仅暴露协议名 `'anytls'` 及计数；`diagnostics.py:102` 已内置 `anytls://` 脱敏。 |
| **S5. 前端手工表单误发非法字段（N-2 修正）** | `static/preinstall.js` 与 `static/debian.js` 均将 `client-fingerprint` 从 `vless`/`trojan` 的 `node.tls = true; node.network = 'tcp'` 分支拆离：`preinstall.js` 手工表单发送 `type`/`server`/`port`/`udp`/`password`/`skip-cert-verify`/`sni`（及可选 `alpn`/`client-fingerprint`/`name`），`debian.js` 手工表单发送 `type`/`server`/`port`/`udp`/`password`/`skip-cert-verify`/`sni`（及可选 `client-fingerprint`，无 `alpn` 控件）；两者绝不附带 `tls`/`network`/`uuid`/`cipher`。 |
| **S6. 票据完整性与跨平台一致性（P2-3 修正）** | `vpn_store.py` 复用 `SUPPORTED_TYPES` 校验 `summary.protocols`，篡改票据或端点仍触发 `_INTEGRITY` / `_INVALID_RECORD`。macOS Ruby/Psych 与 Windows `safe_yaml.py` 对**规范十进制整数**（无前导零/十六进制/二进制/下划线/六十进制）与双引号字符串解析完全一致；非规范整数写法（如 `030`/`0x1E`/`1_0`/`1:30`/`0b11`）在 Windows 端更严格拒绝，在 T-13 固化差异并在 `VPN_CONFIG.md` 提示。 |
| **S7. Phase 1 零 DNS 静态预检与保守 UoT 边界（P1-2 / P2-1）** | 所有 `anytls` 字段白名单、密码、TLS 选项（`skip-cert-verify`/`sni`/`alpn`/`client-fingerprint`）、会话池整数边界与链式 DAG 错误均在 Phase 1 拒绝，触发零 `resolver` 调用；v1 保守拒绝 UDP 依赖型节点以 `anytls` 为上游。 |

---

## 4. 受影响文件清单与有意修改的既有测试登记

### 4.1 生产代码、模板、文档与发布同步（已整合 P2-6、P2-7）
| 文件 | 变更内容 |
|---|---|
| `vpn_config.py` | `ENCRYPTED_TYPES` 字典序新增 `'anytls'`（加排序注释，N-4）；`_OPTIONS` 增加 `'anytls'`；新增 `_anytls_static(raw)` 并在 Phase 1 `_plan_chain` 调用（P2-1）；`:395` 报错追加 `anytls`（N-6）；`_plan_chain` UDP 链路检查显式拒绝 UDP 依赖型节点以 `anytls` 为上游（P1-2）；`_node` 写入 `password` 与会话池参数（`6..3600` / `0..64`）；`_guest_policy` 将 `MATCH,REJECT` 条件扩展至独立 `anytls(udp=False)`（P1-1 方案 A）。 |
| `static/preinstall.js` | `PROTOCOLS` 末尾增加 `'anytls'`（`SUMMARY_PROTOCOLS` 自动继承）；下拉显示名显式映射为 `'AnyTLS'`（N-3）；`fieldSubmission` 拆离 `client-fingerprint` 分支使 `anytls` 不误发 `tls`/`network`；`visibility()` 中 `fingerprint` 纳入 `'anytls'`。 |
| `static/debian.js` | YAML 粘贴提示文案（`:1048`）补充 `anytls`；`protoSel` 增加 `['anytls', 'AnyTLS']`；`syncProtocolFields()` 将 `fpSel` 纳入 `isAnytls`；`buildSubmission()` 拆离 `client-fingerprint` 分支使 `anytls` 不误发 `tls`/`network`。（测试直接通过 `tests/test_debian_ui_regressions.js` 既有 `createFakeDomHarness` 驱动真实弹窗交互，无需重构导出生产函数，P2-6。） |
| `examples/vpn/clash.yaml` | 在 `# Hysteria2` 块之后、`# 链式代理示例` 之前，按 `#   - type: anytls` 注释格式新增 AnyTLS 模板块（显式包含 `sni: vpn.example.com`、`skip-cert-verify: false`，并在注释说明服务端须持受信任证书、不支持自签或关闭校验，P2-5；保持 `proxies: []` 默认零启用节点）。 |
| `VPN_CONFIG.md` | 更新 `endpoints`、协议支持表（新增 `anytls` 行，含 `6..3600`/`0..64` 边界、受信任证书要求、十进制整数提示）、链式代理说明（v1 不支持 UDP 依赖型下游以 `anytls` 为上游）与 `MATCH,REJECT` 规则说明（含独立 `anytls(udp=False)`）。 |
| `API_CONTRACT.md` | 更新 `/api/preinstall/vpn/validate` 的 `summary.protocols` 列表，补充 `anytls`。 |

- **确认无需改动的文件（P2-7）**：`vpn_store.py`（自动继承 `SUPPORTED_TYPES`）、`packet_policy.py`（SHA-256 保持不变）、`debian_policy.py`、`safe_yaml.py`、`provisioning.py`、`ONE_CLICK_PREINSTALL.md`、`DEVELOPMENT_HANDOFF.md`、`windows/build_windows_bundle.py`。
- **发版同步清单（P2-7）**：下个 GitHub Release 发布时，同步将更新后的 `examples/vpn/clash.yaml` 作为 `clash.template.yaml` 上传至发布页资产，确保 `README.md:87` / `README.en.md:87` 外链模板与界面内下载模板一致。

### 4.2 有意修改的既有测试清单（显式登记）
1. **`tests/test_vpn_config.py`**：
   - `node()` 辅助函数为 `'anytls'` 填充默认 `password` 与 `sni`；
   - `test_all_supported_protocols_and_transports`：`ENCRYPTED_TYPES` 增至 6 项，预期 `node_count == 6`、`len(proxies) == 6`（`endpoint_count` 仍为 `2`）；
   - `test_no_insecure_tls_or_disabled_sni`、`test_passwords_require_nonempty_plain_text` 与 `test_alpn_and_browser_fingerprints_are_typed`（P2-6）协议循环纳入 `'anytls'`；
   - `test_filling_each_documented_node_block_is_accepted_by_the_upload_parser`：预期块列表更新为 `['trojan', 'tuic', 'vless', 'vless', 'ss', 'hysteria2', 'anytls']`，占位符替换增加 `'ANYTLS'`。
2. **`tests/test_preinstall_ui.js`** (`:1032`, `:1049`)：
   - `ui.SUMMARY_PROTOCOLS` 同步为 `['tuic', 'vless', 'trojan', 'ss', 'hysteria2', 'anytls', 'socks5', 'http']`；
   - `formProtocols` 同步为 `['tuic', 'vless', 'trojan', 'ss', 'hysteria2', 'anytls']`。
3. **新增测试覆盖**：在 `tests/test_vpn_config.py`、`tests/test_vpn_store.py`、`tests/test_preinstall_ui.js` 与 `tests/test_debian_ui_regressions.js` 按 §5 矩阵 T-01..T-20 补齐专项回归测试。

---

## 5. 验收测试矩阵（T-01 ~ T-20）

| 类别 | 编号 | 测试用例 | 预期结果 |
|---|---|---|---|
| **基础解析** | T-01 | 最小合法 `anytls`（`server` IPv4、`port`、`password`，省略 `sni`/`udp`/会话参数） | 成功；输出 `udp: True`、`sni == server`、`skip-cert-verify: False`、不含会话池可选键；`endpoints == (('tcp', ip, port),)`；`rules == ['MATCH,PROXY']`；`summary['protocols'] == ['anytls']`；`normalization_required is False`。 |
| **基础与 P1-1** | T-02 | 全量合法 `anytls`（含 `name`、`sni`、`alpn`、`client-fingerprint: 'chrome'`、`idle-session-check-interval: 30`、`idle-session-timeout: 30`、`min-idle-session: 0`、`udp: False`）；对比独立 `anytls(udp=True)` 与独立 `trojan(udp=False)` | 全量 `anytls(udp=False)` 成功且 `rules == ['MATCH,PROXY', 'MATCH,REJECT']`（P1-1）；独立 `anytls(udp=True)` 与独立 `trojan(udp=False)` 保持 `rules == ['MATCH,PROXY']`；`endpoints` 仅为 TCP。 |
| **边界与类型** | T-03 | 会话池参数合法边界：`idle-session-check-interval` = `6`/`3600`、`idle-session-timeout` = `6`/`3600`、`min-idle-session` = `0`/`64` | 全部通过。 |
| **边界与零 DNS** | T-04 | 会话池参数越界或错类型（`server='edge.example.com'` + `resolver=Mock(side_effect=AssertionError)`）：`interval`/`timeout` 为 `0`/`5`/`-1`/`3601`/`'30'`/`True`/`False`/`None`/`1.5`；`min-idle-session` 为 `-1`/`65`/`'0'`/`True`/`None` | 全部在 Phase 1 fail-closed 拒绝，`resolver` 零调用（P2-1），报错不含密码。 |
| **TLS 安全与零 DNS** | T-05 | `anytls`（域名 + `resolver=Mock(side_effect=AssertionError)`）设置 `skip-cert-verify: True`/非 bool、`disable-sni: True`/`False`、非法 `sni`（`localhost`/`127.0.0.1`/`*.example.com`）、非法 `alpn`、非法 `client-fingerprint`（`'random'` 等） | 全部在 Phase 1 fail-closed 拒绝，`resolver` 零调用（P2-1）。 |
| **未知选项拦截** | T-06 | `anytls` 携带 `tls: True`、`network: 'tcp'`、`fingerprint`、`shadow-tls-opts`、`restls-opts`、`jls-opts`、`ech-opts`、`name-cert-verify`、`client-metadata`、`disable-reuse`、`smux`、`tfo`、`ca`、`uuid`、`flow`、`type: 'AnyTLS'` | 全部在 Phase 1 fail-closed 拒绝，零 DNS 调用。 |
| **域名 Pinning** | T-07 | `anytls` `server` 为域名 + 显式 `resolver`（省略 `sni` 与显式 `sni` 两种情况） | 均固定至最小公网 IPv4，保留原始域名或显式 `sni`，触发 `_PIN_WARNING`；无 `resolver` 时拒绝。 |
| **链式入口** | T-08 | `anytls` 作为链式入口（`anytls -> socks5`、`anytls -> http(tls=True)`、`anytls -> vless`、`anytls -> ss(udp=False)`） | 成功；`endpoints` 仅含 `anytls` 的 TCP 端点；`PROXY` 仅含落地节点；`socks5`/`http`/`ss(udp=False)` 落地触发 `rules == ['MATCH,PROXY', 'MATCH,REJECT']`。 |
| **链式落地** | T-09 | `anytls` 作为链式落地（`trojan -> anytls`、`ss(udp=False) -> anytls(udp=True)`、`trojan -> anytls(udp=False)`、`tuic -> anytls`） | 均通过；`endpoints` 仅含入口；当 `anytls` 链式落地 `udp=False` 时 `rules == ['MATCH,PROXY', 'MATCH,REJECT']`；当 `udp=True` 时 `rules == ['MATCH,PROXY']`。 |
| **保守 UDP 链路（P1-2）** | T-10 | UDP 依赖型下游以 `anytls` 为上游：`anytls(udp=True) -> hysteria2`、`anytls(udp=True) -> tuic`、`anytls(udp=True) -> ss(udp=True)`、`anytls(udp=False) -> hysteria2`、`vless -> anytls(udp=True) -> hysteria2` | v1 全部 fail-closed 拒绝（P1-2）。 |
| **同址防绕过（P2-6）** | T-11 | ① 链式 `anytls` 与根 `tuic`(UDP) 同 `(ip, port)`；② 根 `anytls` 与链式 `hysteria2` 同 `(ip, port)`；③ 两个根节点 `anytls` + `tuic` 同 `(ip, port)` | ①② 均拒绝；③ 通过且 `endpoints` 同时含 `('tcp', ip, port)` 与 `('udp', ip, port)`。 |
| **存储与篡改（P2-6）** | T-12 | `vpn_store.store_submission` → `load_configuration` → `claim_configuration` → `store_saved`（单节点全量 `anytls` 及 `anytls -> socks5` 链）；篡改检测：① 改配置不改 digest → `_INTEGRITY`；② 重算 digest 后分别给根 `anytls` 追加 `('udp', ip, port)`、改 `min-idle-session: 65`、改 `skip-cert-verify: true`、加 `tls: true`、改 `summary.protocols` 为未知协议 → 均 `_INVALID_RECORD` | 全部精确符合。 |
| **跨平台 YAML（P2-3）** | T-13 | 同一份规范十进制整数与中文引号节点名的 `anytls` YAML 经 macOS Ruby/Psych 与 Windows `safe_yaml.py` 解析一致；并固化非规范整数写法（`030`、`0x1E`、`1_0`、`1:30`、`0b11`）在 Windows `safe_yaml.py` 下 fail-closed 拒绝 | 全部通过。 |
| **模板验证** | T-14 | `examples/vpn/clash.yaml` 原模板零节点拒绝 + 取消注释 `#   - type: anytls` 块（含 `sni`）后通过 `parse_submission` | 通过，且 `endpoints == (('tcp', '8.8.8.8', 443),)`。 |
| **前端 preinstall（N-3）** | T-15 | `static/preinstall.js`：`PROTOCOLS`/`SUMMARY_PROTOCOLS` 含 `anytls`；下拉选项文本为 `'AnyTLS'`；选 `anytls` 时可见性（显示密码/SNI/ALPN/指纹，隐藏 UUID/Cipher/TUIC/VLESS/Hy2）；`fieldSubmission` 输出不含 `tls`/`network` 且通过校验；`validateResponse` 接受 `protocols: ['anytls']` | 全部通过。 |
| **前端 debian（P2-6）** | T-16 | `tests/test_debian_ui_regressions.js` 使用既有 `createFakeDomHarness` 打开真实「设置代理节点」弹窗，切至手动填写并选择 `anytls`：断言下拉含 `anytls`/`AnyTLS`、字段显隐正确（显示密码/SNI/`fpSel`，隐藏 UUID/Cipher/VLESS/TUIC/Hy2）、提交到 `/api/preinstall/vpn/validate` 的载荷含 `type: 'anytls'`、`password`、`sni`、`skip-cert-verify: false`、`client-fingerprint`（如已选）且不含 `tls`/`network` | 全部通过。 |
| **Mihomo 实测（P1-2）** | T-17 | 本地存在 `verge-mihomo`（macOS v1.19.33）或 `mihomo`（Linux v1.19.34）时，对单节点（最小/全量 `udp=False`）及链式（`anytls -> socks5`、`trojan -> anytls`）规范化输出执行 `-t` 校验；发布前必测报告记录实测结果（含已核实 v1.19.33 与 v1.19.34 源码零差异与 Linux 二进制符号表证据） | 全部返回 0。 |
| **存量回归** | T-18 | 现有 5 种加密协议与链式 `socks5`/`http` 金样本（`private_json`/`endpoints`/`summary`，含独立 `ss(udp=False)` 与 `trojan(udp=False)` 保持单条 `['MATCH,PROXY']`）无回归 | 逐字节一致。 |
| **全量套件** | T-19 | 全量 Python 单测 + JS 单测 + `node --check` + `windows/build_windows_bundle.py --verify-only` | 零失败。 |
| **安全与隔离** | T-20 | `packet_policy.py` SHA-256 校验与基线完全一致 + 商业闭源词零命中核查 | 零偏差、零残留。 |

---

## 6. 回滚策略与具体影响说明（已整合 P2-4）

1. **开发期隔离**：所有改动位于独立功能分支 `feat/anytls-support` 与独立 worktree，获用户确认前不改动主干 `main`。
2. **合并后回滚**：因 `vpn_store` 票据格式版本、`_SUMMARY_KEYS`、`vpn-bundle.json` 与 `packet_policy.py` 均无 schema 变更，直接 `git revert` 即可无痛回退至 `v1.7.15`。
3. **回滚后对各类既有状态的具体影响与恢复指引（P2-4 精确核实）**：
   - **已发布的 Debian VM 启动（`debian_registry.read_vpn_bundle`）**：只校验结构与端点，不重跑 `vpn_config`，已绑定的 AnyTLS Debian VM 仍可正常受保护启动（围栏依然仅放行其 TCP 根入口端点）；仅重新配置 VPN 时不再接受 `anytls` 提交。
   - **已发布的 macOS Tart VM 启动（`preinstall_runtime.validate_environment:477+`）**：同样只核对摘要与端点格式，不重新解析节点，**已建好的 AnyTLS Tart VM 回滚后仍可正常受保护启动**，无需用户重建或重新导入。
   - **新建 VM / 复用已有 AnyTLS VM 节点（`preinstall_runtime.prepare_environment:405`、`saved_private_config:1001`、`vpn_store.store_saved`）**：会调用 `parse_submission` 复验，回滚后因不识别 `anytls` 抛出 `VPNConfigurationError` / `VPNStoreError('网络配置记录无效；请重新校验上传')`；新建 VM 时改用其他已支持协议导入即可。
   - **回滚时正在进行中的一键预装任务（`oneclick.py:1214, 1263`）**：已认领 AnyTLS 票据的任务在 `load_configuration` 会得到 `_INVALID_RECORD`；用户重新校验一份非 AnyTLS 配置后继续（或放弃该未完成任务）即可。
   - **回滚时未认领的 AnyTLS 票据（1 小时内）**：读取校验失败并由既有 `purge` 自动清理，无残留影响。
