# PLAN_006 (v1.0): AnyTLS 代理协议安全导入支持方案

- **版本**：v1.0（待 Step 2 `court` 独立方案审查）
- **日期**：2026-12-09
- **主干基线**：`origin/main` @ `fabfbec`（`v1.7.15`）
- **工作分支**：`feat/anytls-support`（独立 worktree `/Users/mima0000/project2026/cc/gold-vm-manager-anytls`）
- **`packet_policy.py` 基线 SHA-256（不可变更）**：`3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`
- **核实 Mihomo 核心版本**：
  - Debian VZ / Windows QEMU 钉住 `Mihomo v1.19.34`（见 `debian_artifacts.py`）；
  - macOS Tart 一键预装钉住 `Clash Verge Rev v2.5.10`（见 `guest_app_pins.py`），本机实测内置 `verge-mihomo` 为 `Mihomo Meta v1.19.33 darwin arm64 (with_gvisor)`，已用 `verge-mihomo -t` 实测通过本方案生成的单节点与链式 `anytls` 配置。

---

## 1. 背景、目标与非目标

### 1.1 背景
Gold VM Manager 的所有客机引擎（macOS Tart 一键预装、macOS Debian VZ、Windows Debian QEMU）均共用 `vpn_config.py` 对用户提交的 Clash / Mihomo 节点配置做 fail-closed 严格校验与端点提取，以便宿主机网络围栏（`PacketPolicy`）仅放行已校验的公网节点端点。

目前 `vpn_config.py` 的加密协议白名单仅包含 5 种协议：`tuic`、`vless`、`trojan`、`ss`、`hysteria2`（及链式末端落地专用的 `socks5`、`http`）。随着机场和自建服务端广泛采用 **AnyTLS**（基于标准 TCP + TLS 的防 TLS-in-TLS 指纹代理协议，已为 Mihomo v1.19.x 原生支持），用户导入 `type: anytls` 节点时会被 `vpn_config.py` 直接拒绝，无法进入受保护启动流程。

### 1.2 目标
1. **在 `vpn_config.py` 受审加密协议白名单中新增 `anytls`**：支持作为独立入口节点、链式代理入口/中转/出口节点（与现有 `dialer-proxy` 机制无缝融合）。
2. **严格 fail-closed 字段校验与资源边界**：仅放行经过审核的 AnyTLS 必需与安全可选字段（`password`、`sni`、`skip-cert-verify: false`、`alpn`、`client-fingerprint`、`udp`、`dialer-proxy` 以及有界会话池参数 `idle-session-check-interval`、`idle-session-timeout`、`min-idle-session`），任何未审核/危险选项一律拒绝。
3. **精确传输层与围栏端点映射**：AnyTLS 底层恒为 TCP + TLS，作为根入口节点时仅向 `endpoints` 注册 `('tcp', public_ipv4, port)`（不注册 UDP 端点）；作为链式非根节点时不进入 `endpoints`，并受既有同址防绕过校验约束。
4. **精确链式 UoT（UDP-over-TCP）兼容性**：Mihomo 的 AnyTLS 在 `udp: true` 时通过其 TCP+TLS 隧道承载 UDP（UoT），因此在链式 UDP 依赖检查中与 `vless`、`trojan` 保持一致（上游有 `anytls` 且 `udp: true` 即可满足下游 UDP 节点需求，无需再向上穿透要求底层 UDP）。
5. **前后端、模板与文档全链路对齐**：同步更新 `static/preinstall.js`、`static/debian.js`、`examples/vpn/clash.yaml`、`VPN_CONFIG.md` 与 `API_CONTRACT.md`，确保 YAML 导入、文件导入、手工单节点表单、已保存 VM 节点复用（`vpn_store.store_saved`）全路径一致可用。
6. **存量与跨平台逐字节兼容**：现有 5 种加密协议与链式 `socks5`/`http` 的解析结果、`vpn_store` 票据 schema、`_SUMMARY_KEYS` 与 `packet_policy.py` 保持零破坏性变更。

### 1.3 非目标
- **绝不修改 `packet_policy.py`** 与 `debian_policy.py`。
- **不修改** `vpn_store.py` 票据结构（`vpn_store.py` 直接导入 `vpn_config.SUPPORTED_TYPES`，无需改动其 schema）。
- **不修改** `safe_yaml.py` 词法规则或已废弃的 `provisioning.py`。
- **不支持** `anytls` 的 `shadow-tls-opts`、`ech-opts`、`fingerprint`（证书指纹钉扎）、`ca`/`ca-str`、`smux`、`tfo`、`mptcp`、`ip-version`、`interface-name`、`routing-mark`、`skip-cert-verify: true`、`disable-sni: true`、`tls` 或 `network` 字段（均保持 fail-closed 拒绝）。
- **不在手工单节点表单中堆砌高级会话池调优参数**（`idle-session-check-interval`、`idle-session-timeout`、`min-idle-session`）：手工表单保持简洁（密码、SNI、ALPN、TLS 指纹、UDP），高级会话池参数在 YAML 与 `fields` API 中完整支持，未填时沿用 Mihomo 默认值（`30/30/0`），与现有 `tuic` 高级定时参数（`request-timeout`/`heartbeat-interval`）的设计一致。

---

## 2. 数据结构、协议规范与状态机

### 2.1 协议集合与选项白名单（`vpn_config.py`）

```python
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

#### `anytls` 字段级校验与规范化输出表

| 字段 | 是否必填 | 允许类型与范围 | 规范化输出行为 | 违规行为（Fail-Closed） |
|---|---|---|---|---|
| `type` | 必填 | 精确字符串 `'anytls'`（区分大小写） | `'anytls'` | 拒绝 |
| `name` | 可选 | `1..256` 无控制字符字符串 | 重写为 `'proxy-<index>'`，触发 `_NAME_WARNING` | 拒绝 |
| `server` | 必填 | 公网单播 IPv4，或显式 opt-in `resolver` 下合法域名（禁私网/CGNAT/Fake-IP/IPv6） | 固定为最小公网 IPv4；域名触发 `_PIN_WARNING` | 拒绝 |
| `port` | 必填 | 严格 `int`（非 bool），`1..65535` 且 `!= 53` | 原整数 | 拒绝 |
| `password` | 必填 | `1..4096` 非空无控制字符字符串（绝不 trim） | 原字符串 | 拒绝（不回显密文） |
| `udp` | 可选 | 严格 `bool`，默认 `True` | 显式输出 `bool` | 拒绝非 bool |
| `sni` | 可选 | 合法域名或公网单播 IPv4；省略时默认取原始 `server`（域名或公网 IPv4） | 显式输出 `sni` | 拒绝私网/非法域名/通配符/空串 |
| `skip-cert-verify` | 可选 | 严格 `bool`，仅允许 `False`（默认 `False`） | 显式输出 `False` | `True` 或非 bool 拒绝 |
| `alpn` | 可选 | `list[str]`，1..8 项，每项匹配 `^[A-Za-z0-9./_-]{1,32}$` | 浅拷贝 `list` | 拒绝 |
| `client-fingerprint` | 可选 | `chrome` / `firefox` / `safari` / `ios` / `android` / `edge` | 原字符串 | 拒绝其他值（含 `random`） |
| `idle-session-check-interval` | 可选 | 严格 `int`（非 bool），`1..3600`（秒） | 若提供则原样输出；省略则不输出 | `<= 0`、`> 3600`、bool、字符串拒绝 |
| `idle-session-timeout` | 可选 | 严格 `int`（非 bool），`1..3600`（秒） | 若提供则原样输出；省略则不输出 | `<= 0`、`> 3600`、bool、字符串拒绝 |
| `min-idle-session` | 可选 | 严格 `int`（非 bool），`0..64`（条） | 若提供则原样输出；省略则不输出 | `< 0`、`> 64`、bool、字符串拒绝 |
| `dialer-proxy` | 可选 | 1..256 非空白字符串，指向 `proxies` 中唯一存在的加密节点原始名，非保留出站名 | 重写为 `'proxy-<upstream_index>'` | 按既有一致 DAG 规则拒绝 |

> **说明**：`anytls` 在 Mihomo 中原生始终走 TCP + TLS，无 `network` 与 `tls` 开关字段；因此 `_OPTIONS['anytls']` **不包含** `tls`、`network`、`disable-sni`，提交这些字段按未知选项 fail-closed 拒绝（同时避免用户误将 Trojan/VLESS 字段照搬到 AnyTLS）。

### 2.2 解析状态机与现有流程集成

```text
Phase 1 (_plan_chain, 零 resolver 调用)
  ├─ 校验 raw['type'] ∈ SUPPORTED_TYPES（固定报错补充 anytls）
  ├─ 校验 set(raw) ⊆ _OPTIONS['anytls']（拦截 tls/network/disable-sni/fingerprint/shadow-tls-opts 等）
  ├─ anytls ∈ ENCRYPTED_TYPES => 默认 udp = True；可作为独立入口、链式入口、中转或出口节点
  ├─ DAG / 环路 / 最大链长(4) / 保留出站名 / 重名歧义检查（复用既有逻辑）
  └─ 精确 UDP 链路兼容性检查：
       - anytls 自身底层为 TCP（needs_udp = False），允许挂在任意支持 TCP 的上游（如 ss udp=False）之后；
       - 当下游 UDP 节点（tuic / hysteria2 / ss udp=True）向上追溯遇到 anytls 时：
           - 若 anytls.udp is False -> FAIL-CLOSED 拒绝；
           - 若 anytls.udp is True  -> anytls 通过 TCP+TLS 承载 UoT，满足需求并停止继续向上要求 UDP
             （types[curr] in ('vless', 'trojan', 'anytls')）。

Phase 2 (_node, DNS Pinning 与围栏端点提取)
  ├─ _endpoint：公网 IPv4 校验或显式 resolver Pinning
  ├─ transports = ['tcp']（不注册 UDP 端点）
  ├─ _tls(raw, node, 'sni', default_name)：强制 skip-cert-verify=False，校验 sni/alpn/client-fingerprint
  ├─ node['password'] = _text(raw.get('password'))
  ├─ 校验可选有界整数：
  │    idle-session-check-interval ∈ [1, 3600]
  │    idle-session-timeout        ∈ [1, 3600]
  │    min-idle-session            ∈ [0, 64]
  └─ 根节点加入 endpoints & root_addrs；非根节点加入 chained_addrs（与既有同址冲突检查整合）

Phase 3 (_guest_policy)
  ├─ 保持既有出口优先排序（链式出口在前、独立出口在后）与 PROXY 选择器策略
  ├─ 若存在链式 anytls 出口且 udp is False -> 自动触发 rules: ['MATCH,PROXY', 'MATCH,REJECT']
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
| **S1. 证书校验绕过 / SNI 关闭 / 自定义 CA 注入** | `_tls` 强制 `skip-cert-verify: False` 并拒绝 `True` 或非 bool；`disable-sni`、`fingerprint`、`ca`、`ca-str`、`certificate`、`private-key` 均不在 `_OPTIONS['anytls']`（且后四项额外被 `_DANGEROUS_KEYS` 全局拦截）。 |
| **S2. 空闲连接池资源耗尽（DoS）** | 限制 `min-idle-session` 在 `0..64`、`idle-session-check-interval` 与 `idle-session-timeout` 在 `1..3600`（严格 `int`，拒绝 `bool`/负数/超大整数），防止恶意或笔误配置（如 `min-idle-session: 100000` 或 `idle-session-check-interval: -1`）在客机内预开海量 TLS 连接或导致异常调度行为。 |
| **S3. 围栏端点泄露 / UDP 绕过** | AnyTLS 仅向 `PacketPolicy` 注册 `('tcp', ip, port)`，绝不放行未使用的 UDP 端口；仅根入口节点进入 `endpoints`，非根节点禁止与任何根节点共享 `(ip, port)`；当链式 `anytls` 出口禁用 `udp` 时，`_guest_policy` 生成 `['MATCH,PROXY', 'MATCH,REJECT']` 防止 Mihomo 回落 `DIRECT`。 |
| **S4. 凭据与节点名泄露** | 密码经 `_text` 校验（1..4096、无控制字符、不 trim），所有报错使用固定常量文本，绝不插值密码、SNI、IP 或节点名；`summary` 仅暴露协议名 `'anytls'` 及计数，不暴露私密字段。 |
| **S5. 前端手工表单误发非法字段** | `static/preinstall.js` 与 `static/debian.js` 必须把 `client-fingerprint` 从 `vless`/`trojan` 的 `node.tls = true; node.network = 'tcp'` 分支拆离，确保 `anytls` 手工表单只发 `type`/`server`/`port`/`udp`/`password`/`skip-cert-verify`/`sni`（以及可选 `alpn`/`client-fingerprint`/`name`），绝不附带 `tls`/`network`/`uuid`/`cipher`。 |
| **S6. 票据完整性与跨平台一致性** | `vpn_store.py` 复用 `SUPPORTED_TYPES` 校验 `summary.protocols`，篡改票据或端点仍触发 `_INTEGRITY` / `_INVALID_RECORD`；macOS Ruby/Psych 与 Windows `safe_yaml.py` 对同一份 AnyTLS YAML（含整数参数、布尔值、引号名称）解析结果完全一致。 |
| **S7. 未知/非法类型与超限参数** | Phase 1 未知键与图错误严格先于任何 `resolver` 调用（零 DNS 泄露）；`type: 'AnyTLS'` 等非小写写法 fail-closed 拒绝；禁止 `shadow-tls-opts` / `ech-opts` / `smux` / `tfo` 等未审核扩展。 |

---

## 4. 受影响文件清单与有意修改的既有测试登记

### 4.1 生产代码、模板与文档
| 文件 | 变更内容 |
|---|---|
| `vpn_config.py` | `ENCRYPTED_TYPES` 增加 `'anytls'`；`_OPTIONS` 增加 `'anytls'`；报错提示补充 `anytls`；`_plan_chain` UoT 中止列表加入 `'anytls'`；`_node` 校验 `password` 及可选有界整数 `idle-session-check-interval`、`idle-session-timeout`、`min-idle-session`。 |
| `static/preinstall.js` | `PROTOCOLS` 末尾增加 `'anytls'`（`SUMMARY_PROTOCOLS` 自动继承）；下拉显示名设为 `'AnyTLS'`；`fieldSubmission` 拆离 `client-fingerprint` 分支使 `anytls` 不误发 `tls`/`network`；`visibility()` 中 `fingerprint` 纳入 `'anytls'`。 |
| `static/debian.js` | YAML 粘贴提示文案补充 `anytls`；`protoSel` 增加 `['anytls', 'AnyTLS']`；`syncProtocolFields()` 将 `fpSel` 纳入 `isAnytls`；`buildSubmission()` 拆离 `client-fingerprint` 分支使 `anytls` 不误发 `tls`/`network`。 |
| `examples/vpn/clash.yaml` | 在 `# Hysteria2` 块之后、`# 链式代理示例` 之前，按同一注释格式 `#   - type: anytls` 新增 AnyTLS 占位模板块（保持 `proxies: []` 默认零启用节点）。 |
| `VPN_CONFIG.md` | 更新 `endpoints` 说明、协议支持表（新增 `anytls` 行，列出完整字段与边界）及链式 UDP 兼容说明（`vless`/`trojan`/`anytls`）。 |
| `API_CONTRACT.md` | 更新 `/api/preinstall/vpn/validate` 的 `summary.protocols` 列表，补充 `anytls`。 |

> 确认无需改动的文件：`vpn_store.py`（自动继承 `SUPPORTED_TYPES`）、`packet_policy.py`（SHA-256 保持不变）、`debian_policy.py`、`safe_yaml.py`、`provisioning.py`、`windows/build_windows_bundle.py`（已收录全部上述静态/Python/模板文件）。

### 4.2 有意修改的既有测试清单（显式登记）
1. **`tests/test_vpn_config.py`** (`node` 辅助函数 & `test_all_supported_protocols_and_transports` & `test_no_insecure_tls_or_disabled_sni` & `test_passwords_require_nonempty_plain_text` & `test_filling_each_documented_node_block_is_accepted_by_the_upload_parser`)：
   - `node()` 辅助函数为 `'anytls'` 填充默认 `password` 与 `sni`；
   - `test_all_supported_protocols_and_transports`：`ENCRYPTED_TYPES` 增至 6 项，预期 `node_count == 6`、`len(proxies) == 6`（`endpoint_count` 仍为 `2`）；
   - `test_no_insecure_tls_or_disabled_sni` 与 `test_passwords_require_nonempty_plain_text` 协议循环纳入 `'anytls'`；
   - `test_filling_each_documented_node_block_is_accepted_by_the_upload_parser`：预期块列表更新为 `['trojan', 'tuic', 'vless', 'vless', 'ss', 'hysteria2', 'anytls']`，占位符替换增加 `'ANYTLS'`。
2. **`tests/test_preinstall_ui.js`** (`chained proxy summary...` 中对 `ui.SUMMARY_PROTOCOLS` 和 `formProtocols` 的精确数组断言)：
   - `ui.SUMMARY_PROTOCOLS` 同步为 `['tuic', 'vless', 'trojan', 'ss', 'hysteria2', 'anytls', 'socks5', 'http']`；
   - `formProtocols` 同步为 `['tuic', 'vless', 'trojan', 'ss', 'hysteria2', 'anytls']`。
3. **新增测试覆盖**：在 `tests/test_vpn_config.py`、`tests/test_vpn_store.py`、`tests/test_preinstall_ui.js` 与 `tests/test_debian_ui_regressions.js` 按 §5 矩阵 T-01..T-20 补齐专项回归测试。

---

## 5. 验收测试矩阵（T-01 ~ T-20）

| 类别 | 编号 | 测试用例 | 预期结果 |
|---|---|---|---|
| **基础解析** | T-01 | 最小合法 `anytls`（`server` IPv4、`port`、`password`，省略 `sni`/`udp`/会话参数） | 成功；输出 `udp: True`、`sni == server`、`skip-cert-verify: False`、不含会话池可选键；`endpoints == (('tcp', ip, port),)`；`summary['protocols'] == ['anytls']`；`normalization_required is False`。 |
| **基础解析** | T-02 | 全量合法 `anytls`（含 `name`、`sni`、`alpn`、`client-fingerprint: 'chrome'`、`idle-session-check-interval: 30`、`idle-session-timeout: 30`、`min-idle-session: 0`、`udp: False`） | 成功；`name` 重写为 `proxy-1` 并带 `_NAME_WARNING`；所有可选键精确保留；`endpoints` 仍仅为 TCP。 |
| **边界与类型** | T-03 | 会话池参数合法边界：`idle-session-check-interval` = `1`/`3600`、`idle-session-timeout` = `1`/`3600`、`min-idle-session` = `0`/`64` | 全部通过。 |
| **边界与类型** | T-04 | 会话池参数越界或错类型：`interval`/`timeout` 为 `0`/`-1`/`3601`/`'30'`/`True`/`False`/`None`/`1.5`；`min-idle-session` 为 `-1`/`65`/`'0'`/`True`/`None` | 全部 fail-closed 拒绝，错误信息不含密码。 |
| **TLS 安全** | T-05 | `anytls` 设置 `skip-cert-verify: True`、非 bool `skip-cert-verify`、`disable-sni: True`/`False`、非法 `sni`（`localhost`/`127.0.0.1`/`*.example.com`）、非法 `alpn`、非法 `client-fingerprint`（`'random'` 等） | 全部 fail-closed 拒绝。 |
| **未知选项拦截** | T-06 | `anytls` 携带 `tls: True`、`network: 'tcp'`、`fingerprint`、`shadow-tls-opts`、`ech-opts`、`smux`、`tfo`、`ca`、`uuid`、`flow`、`type: 'AnyTLS'` | 全部 fail-closed 拒绝；配合 `resolver=Mock(side_effect=AssertionError)` 验证 Phase 1 拒绝时零 DNS 调用。 |
| **域名 Pinning** | T-07 | `anytls` `server` 为域名 + 显式 `resolver`（省略 `sni` 与显式 `sni` 两种情况） | 均固定至最小公网 IPv4，保留原始域名或显式 `sni`，触发 `_PIN_WARNING`；无 `resolver` 时拒绝。 |
| **链式代理** | T-08 | `anytls` 作为链式入口（`anytls -> socks5`、`anytls -> http(tls=True)`、`anytls -> vless`） | 成功；`endpoints` 仅含 `anytls` 的 TCP 端点；`PROXY` 仅含落地节点；`socks5`/`http` 落地触发 `rules == ['MATCH,PROXY', 'MATCH,REJECT']`。 |
| **链式代理** | T-09 | `anytls` 作为链式落地（`trojan -> anytls`、`ss(udp=False) -> anytls(udp=True)`、`trojan -> anytls(udp=False)`） | 均通过；`endpoints` 仅含入口；当 `anytls` 链式落地 `udp=False` 时 `rules == ['MATCH,PROXY', 'MATCH,REJECT']`；当 `udp=True` 时 `rules == ['MATCH,PROXY']`。 |
| **链式 UoT** | T-10 | `hysteria2` 经 `anytls(udp=True)` 经 `ss(udp=False)`（三跳 UoT）；对比 `hysteria2` 经 `anytls(udp=False)` | 前者通过（`anytls` 通过 TCP 承载 UoT）；后者 fail-closed 拒绝。 |
| **同址防绕过** | T-11 | 链式 `anytls` 与根入口节点共享 `(ip, port)` | 拒绝。 |
| **存储与幂等** | T-12 | `vpn_store.store_submission` → `load_configuration` → `claim_configuration` → `store_saved` 全流程（单节点全量 `anytls` 及 `anytls -> socks5` 链） | 全部通过且逐字节幂等；篡改票据触发 `_INTEGRITY` / `_INVALID_RECORD`。 |
| **跨平台 YAML** | T-13 | 同一份带中文引号节点名与会话池参数的 `anytls` YAML 经 macOS Ruby/Psych 与 Windows `safe_yaml.py` 解析 | 双端解析结果与 `parse_submission` 结果完全一致。 |
| **模板验证** | T-14 | `examples/vpn/clash.yaml` 原模板零节点拒绝 + 取消注释 `#   - type: anytls` 块后通过 `parse_submission` | 通过，且 `endpoints == (('tcp', '8.8.8.8', 443),)`。 |
| **前端 preinstall** | T-15 | `static/preinstall.js`：`PROTOCOLS` / `SUMMARY_PROTOCOLS` 包含 `anytls`；选 `anytls` 时可见性（显示密码/SNI/ALPN/指纹，隐藏 UUID/Cipher/TUIC/VLESS/Hy2 字段）；`fieldSubmission` 输出不含 `tls`/`network` 且通过校验；`validateResponse` 接受 `protocols: ['anytls']` | 全部通过。 |
| **前端 debian** | T-16 | `static/debian.js`：协议下拉含 `anytls`；切换至 `anytls` 时字段显隐正确（含显示 `fpSel`）；表单提交载荷含 `type: 'anytls'`、`password`、`sni`、`skip-cert-verify: false`、`client-fingerprint`（如已选）且不含 `tls`/`network` | 全部通过。 |
| **Mihomo 实测** | T-17 | 本地存在 `verge-mihomo` 时，对单节点（最小/全量）及链式（`anytls -> socks5`、`trojan -> anytls`、`ss -> anytls -> hysteria2`）规范化输出执行 `verge-mihomo -t` | 全部返回 0。 |
| **存量回归** | T-18 | 现有 5 种加密协议与链式 `socks5`/`http` 金样本（`private_json`/`endpoints`/`summary`）无回归 | 逐字节一致。 |
| **全量套件** | T-19 | 全量 Python 单测 + JS 单测 + `node --check` + `windows/build_windows_bundle.py --verify-only` | 零失败。 |
| **安全与隔离** | T-20 | `packet_policy.py` SHA-256 校验与基线完全一致 + 商业闭源词零命中核查 | 零偏差、零残留。 |

---

## 6. 回滚策略与具体影响说明

1. **开发期隔离**：所有改动位于独立功能分支 `feat/anytls-support` 与独立 worktree `/Users/mima0000/project2026/cc/gold-vm-manager-anytls`，获用户确认前不改动主干 `main`。
2. **合并后回滚**：因 `vpn_store` 票据格式版本、`_SUMMARY_KEYS`、`vpn-bundle.json` 与 `packet_policy.py` 均无 schema 变更，直接 `git revert` 即可无痛回退至 `v1.7.15`。
3. **回滚后对已创建 AnyTLS VM 的具体影响与恢复指引**：
   - **Debian VM 启动（`debian_registry.read_vpn_bundle`）**：不重跑 `vpn_config` 复验，已绑定的 AnyTLS Debian VM 仍可继续正常受保护启动（围栏依然仅放行其 TCP 根入口端点）；仅重新配置 VPN 时不再接受 `anytls` 提交；
   - **macOS Tart 运行时刷新/预检（`preinstall_runtime._private_config`）**：会调用 `parse_submission` 复验已保存配置，回滚后因不识别 `anytls` 而抛出 `VPNConfigurationError`（包装为 `RuntimePreparationError`）；用户改用其他已支持协议重新导入即可恢复；
   - **复用已有 VM 节点（`vpn_store.store_saved`）**：同样在 `_check_policy` 报 `VPNStoreError('网络配置记录无效；请重新校验上传')`，改用其他已支持协议导入即可。
