# PLAN_002 (v1.1): Clash / Mihomo 链式代理（`dialer-proxy`）安全导入支持方案

- **版本**：v1.1（Step 2 `court` 独立方案审查 `O20261207-28` 结论 **`APPROVE WITH REVISIONS`**，0 P0 / 3 P1 / 10 P2 / 10 Nit；本版已逐条闭环全部 P1-1..P1-3、P2-1..P2-10、N-1..N-10 与 T-22..T-38，冻结为 Step 3 编码与 Step 4 代码审查基线）
- **日期**：2026-12-07
- **主干基线**：`origin/main` @ `6354078`（`v1.7.11`）
- **工作分支**：`feat/clash-proxy-chain`（独立 worktree `/Users/mima0000/project2026/cc/gold-vm-manager-proxy-chain`）
- **审查报告**：`docs/reviews/REVIEW_PLAN_002_clash_proxy_chain.md`
- **`packet_policy.py` 基线 SHA-256（不可变更）**：`3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`
- **核实 Mihomo 核心版本**：Debian 钉住 `Mihomo v1.19.34`；本机 macOS Clash Verge `verge-mihomo` 实测 `Mihomo Meta v1.19.33 darwin arm64 (with_gvisor)`，已用 `-t` 实测通过本方案生成的链式配置与 `rules: ['MATCH,PROXY', 'MATCH,REJECT']`

---

## 1. 背景、目标与非目标

### 1.1 背景
用户在导入 Clash / Mihomo YAML（macOS Tart 一键预装、macOS Debian VZ 引擎、Windows Debian QEMU 引擎均共用 `vpn_config.py`）时，常见配置是“高速中转加密节点 → 静态住宅/家宽落地节点”的**链式代理（Proxy Chain）**。当前导入会因以下四重限制失败或失效：
1. `vpn_config.py` 节点白名单未包含 `dialer-proxy`，遇到即报 `Unsupported proxy options; no permissive fallback`；
2. 原始节点 `name` 被匿名重写为 `proxy-1..N` 时没有重映射 `dialer-proxy` 引用；
3. 落地节点最常用的 `socks5` / `http` 协议不在白名单内；
4. `_guest_policy` 将全部节点按原序放入 `PROXY` 选择器，无 GUI 的 Debian 客机或首次打开 Clash Verge 的 macOS 客机极易默认选中中转节点而非落地节点；且传统 `proxy-groups` 中的 `type: relay` 会被静默丢弃导致流量绕过链式代理。

### 1.2 目标
1. **原生支持 Mihomo 标准节点级链式代理（`dialer-proxy`）**：支持链上最多 4 个节点（`MAX_CHAIN_NODES = 4`，即最多 3 次 `dialer-proxy` 跳转）的无环森林结构，支持任意书写顺序（含前向引用）及多落地共享同一入口。
2. **受控支持 `socks5` / `http` 作为“仅限末端落地（TCP-only）”协议**：强制必须声明 `dialer-proxy`（禁止直连出网）、禁止被其他节点引用（禁止做中转上游）、**禁止 `udp: true`**（消除 SOCKS5 明文 UDP 与远端 `BND.ADDR` SSRF 风险，见 P1-1）。
3. **收紧出口网络围栏**：`endpoints` **仅收录根入口节点（无 `dialer-proxy` 的节点）**，且强校验非根节点的 `(ip, port)` 不得与任意根节点的 `(ip, port)` 重合（P2-1），避免受保护模式下客机物理网卡直连落地节点。
4. **防 Mihomo UDP 回落 `DIRECT`（P1-2）**：当规范化输出的 `PROXY` 末端出口节点中存在 `udp is False` 的链式出口节点（涵盖全部 `socks5`/`http` 落地及显式 `udp: False` 链式落地）时，`_guest_policy` 输出 `rules: ['MATCH,PROXY', 'MATCH,REJECT']`；当 Mihomo 选中不支持 UDP 的出口节点时，UDP 流量跳过 `MATCH,PROXY` 后立即命中 `MATCH,REJECT`，绝不回落 `DIRECT`（同时保持存量非链式配置逐字节兼容）。
5. **自动对齐 `PROXY` 默认出口（P2-8）**：`_guest_policy` 仅将**末端出口节点**（未被其他节点引用的节点）暴露在 `PROXY` 选择器中，且**链式出口节点排在独立出口节点之前**（各自保持原提交顺序），确保无论 YAML 书写顺序如何，默认首项恒为链式落地出口。
6. **Fail-Closed 拦截静默降级**：显式拒绝 `proxy-groups` 中的 `type: relay`（与非字符串 `type`），显式拒绝引用 `proxy-groups` 或保留出站名（含 `GLOBAL` / `DIRECT` / `REJECT` / `REJECT-DROP` / `PASS` / `COMPATIBLE`），显式拒绝被引用名重复、悬空引用、自环、环路、超深链及不兼容 UDP 链路。
7. **存量与跨平台兼容**：非链式合法提交（含现有 v1.7.11 全部测试夹具）保持逐字节兼容；`_check_policy` / `store_saved` / `preinstall_runtime._private_config` 保持无 DNS 逐字节幂等；`summary` 保持 5 键契约不变。

### 1.3 非目标
- **绝不修改 `packet_policy.py`** 与 `debian_policy.py`。
- **不支持** `socks5` UDP ASSOCIATE（第一版强制 `udp: False`，避免明文 UDP 与远端 `BND.ADDR` SSRF，P1-1）。
- **不支持**传统 Clash `proxy-groups` 中的 `type: relay` 自动改写（统一 fail-closed 报错引导改用 `dialer-proxy`）。
- **不支持** `dialer-proxy` 指向代理组名或 `proxy-providers`。
- **不放开** `socks5`/`http` 作为独立直连节点或中转上游；不新增 VMess/WS/gRPC/Shadowsocks-2022 等传输协议。
- **不改造**前端单节点手工表单为多节点编排器；**不修改**已废弃的 `provisioning.py`；**不修改** `safe_yaml.py` 词法规则。

---

## 2. 数据结构、协议规范与状态机

### 2.1 协议分层与选项白名单（`vpn_config.py`）

```python
MAX_CHAIN_NODES = 4  # 单条链最多 4 个节点（即最多 3 次 dialer-proxy 跳转；单节点深度为 1）
ENCRYPTED_TYPES = ('hysteria2', 'ss', 'trojan', 'tuic', 'vless')
CHAIN_ONLY_TYPES = ('http', 'socks5')
SUPPORTED_TYPES = ('http', 'hysteria2', 'socks5', 'ss', 'trojan', 'tuic', 'vless')
_RESERVED_OUTBOUNDS = frozenset({'direct', 'reject', 'reject-drop', 'pass', 'compatible', 'proxy', 'global'})
```

- `_COMMON = {'name', 'type', 'server', 'port', 'udp', 'dialer-proxy'}`
- 各协议允许选项：
  - `tuic`, `vless`, `trojan`, `ss`, `hysteria2`：保留全部现有选项，通过 `_COMMON` 新增可选 `dialer-proxy`。
  - `socks5`：`_COMMON | {'username', 'password', 'tls', 'skip-cert-verify'}`
  - `http`：`_COMMON | {'username', 'password', 'tls', 'sni', 'skip-cert-verify'}`

#### `socks5` 与 `http` 协议细化校验规则（已整合 P1-1、P2-6、N-8）
| 校验项 | `socks5` | `http` |
|---|---|---|
| 省略 `dialer-proxy` | **禁止**（fail-closed） | **禁止**（fail-closed） |
| 被其他节点作为 `dialer-proxy` 上游 | **禁止**（仅限末端落地） | **禁止**（仅限末端落地） |
| `username` / `password` | 可同时省略；若提供其一则必须两者同时提供，均为非空无控制字符字符串，且 **UTF-8 字节数 `1..255`**（RFC 1929 单字节长度限制，P2-6） | 可同时省略；若提供其一则必须两者同时提供，均为 1..4096 非空无控制字符字符串，且 **`username` 禁止包含 `:`**（RFC 7617 Basic 认证分隔符，P2-6） |
| `udp` | **仅允许省略或 `False`**；若为 `True` 或非 bool 立即拒绝；规范化输出 `udp: False`（P1-1） | **仅允许省略或 `False`**；若为 `True` 或非 bool 立即拒绝；规范化输出 `udp: False` |
| `tls` | 布尔值，默认 `False`；规范化显式输出 `tls` | 布尔值，默认 `False`；规范化显式输出 `tls` |
| `skip-cert-verify` 与 `sni`（唯一规范，N-8） | `skip-cert-verify` 若为 `True` 或非 bool 立即拒绝。<br>- `tls: False` ⇒ 输出仅含 `tls: False`（不输出 `skip-cert-verify`）；<br>- `tls: True` ⇒ 输出 `tls: True` 与 `skip-cert-verify: False`；且因 Mihomo `socks5` 无 `sni` 字段，若 `tls: True` 且原始 `server` 为域名，**fail-closed 拒绝**（避免 Pin 成 IPv4 后 TLS 证书校验必败）。 | `skip-cert-verify` 若为 `True` 或非 bool 立即拒绝。<br>- `tls: False` ⇒ 禁止提供 `sni`；输出仅含 `tls: False`（不输出 `skip-cert-verify`/`sni`）；<br>- `tls: True` ⇒ 按 `_tls` 校验 `sni`（默认取原始域名/IPv4），显式输出 `tls: True`、`sni` 与 `skip-cert-verify: False`。 |

### 2.2 两阶段解析与图校验状态机（已整合 P1-3、P2-1、P2-2、P2-4、P2-5、N-2、N-3、N-5、N-6）

> **硬不变量（P2-2）**：Phase 1（含 YAML 解析、指令拒绝、选项白名单、名称表构建、链式引用解析、环路/跳数/角色/UDP 兼容性检查）**必须全部通过后，才允许调用任何 `resolver`**。任何图结构错误不得触发 DNS 查询。

```text
Input (fields or yaml)
  │
  ├─[YAML 模式预检]
  │   ├─ _safe_yaml (macOS: Ruby/Psych; Windows: safe_yaml.py)
  │   ├─ _reject_directives (脚本/provider/path/file/url 等零容忍)
  │   ├─ 顶层白名单检查 (_IGNORED_TYPES)
  │   └─ proxy-groups 专项检查 (P1-3, N-6):
  │        遍历 proxy-groups（已知为 list）：非 dict 元素跳过（保持 v1.7.11 非链式兼容）；
  │        对每个 dict 元素，若 'type' in group：
  │          - type(group['type']) is not str -> FAIL-CLOSED 拒绝（固定错）
  │          - group['type'].strip().lower() == 'relay' -> FAIL-CLOSED 拒绝
  │
  ├─[Phase 1: 节点骨架与链式图校验（零 resolver 调用，P2-2）]
  │   ├─ 校验 raw_nodes 为 list 且 1 <= len <= MAX_NODES (16)
  │   ├─ 逐项基础校验：
  │   │    ├─ raw 为 dict，raw.get('type') ∈ SUPPORTED_TYPES（固定报错列出全部支持类型，N-4）
  │   │    ├─ set(raw) ⊆ _OPTIONS[kind]
  │   │    ├─ 预检 udp（若存在必须为 bool；CHAIN_ONLY_TYPES 禁止 udp is True，默认 False；ENCRYPTED_TYPES 默认 True）
  │   │    ├─ 原始名称计数 name_counts & name_to_index：
  │   │    │    若 'name' in raw：_text(raw['name'], 256)，记录计数与首次索引，添加 _NAME_WARNING
  │   │    └─ 若 'dialer-proxy' in raw：
  │   │         ├─ 必须为非空、非全空白字符串（<= 256 字符），拒绝 "" / null / 空白 / 非 str（N-5）
  │   │         └─ dp.lower() ∈ _RESERVED_OUTBOUNDS -> FAIL-CLOSED 拒绝（先于名称查找，N-2）
  │   ├─ 逐项解析 dialer-proxy（仅按原始 name 表解析，绝不回退生成名 proxy-<k>，N-3）：
  │   │    ├─ 若 dp 不在 name_counts -> FAIL-CLOSED 拒绝（悬空/代理组引用）
  │   │    ├─ 若 name_counts[dp] > 1 -> FAIL-CLOSED 拒绝（被引用节点名重复歧义，P1-3）
  │   │    └─ upstream[i] = name_to_index[dp]
  │   ├─ 角色与图结构校验（对每个节点 i = 1..N）：
  │   │    ├─ 若 kind ∈ CHAIN_ONLY_TYPES 且 upstream[i] is None -> FAIL-CLOSED 拒绝
  │   │    ├─ 若 upstream[i] is not None 且上游类型 ∈ CHAIN_ONLY_TYPES -> FAIL-CLOSED 拒绝
  │   │    ├─ 沿 upstream 追踪：
  │   │    │    ├─ 遇到已访问节点（含自身）-> FAIL-CLOSED 拒绝（自环 / 环路）
  │   │    │    └─ 链节点数 chain_len > MAX_CHAIN_NODES (4) -> FAIL-CLOSED 拒绝（P2-4）
  │   │    └─ 精确 UDP 能力一致性校验（P2-5）：
  │   │         定义 needs_udp_dial(k)：tuic/hysteria2 恒为 True；ss 在有效 udp is True 时为 True；其余 False。
  │   │         若 needs_udp_dial(i) 且 upstream[i] is not None：
  │   │           curr = upstream[i]
  │   │           循环：
  │   │             - 若 effective_udp[curr] is not True -> FAIL-CLOSED 拒绝
  │   │             - 若 curr 类型 ∈ ('vless', 'trojan')（UDP 经 TCP UoT/xudp 承载）-> 满足，跳出
  │   │             - 若 upstream[curr] is None -> 满足，跳出
  │   │             - curr = upstream[curr]
  │   └─ 断言至少存在 1 个根节点 (upstream[i] is None) 且至少存在 1 个末端出口节点 (未被任何节点引用)
  │
  ├─[Phase 2: 逐节点规范化、DNS Pinning、同址冲突检查与围栏计算]
  │   ├─ 逐节点执行 _node(...)：
  │   │    ├─ 所有节点（含落地节点）统一经 _endpoint 校验公网单播 IPv4（禁 port 53 / 私网 / Fake-IP / IPv6）
  │   │    │   与显式 opt-in resolver Pinning（最小公网 IPv4）；
  │   │    ├─ 节点名统一重写为 'proxy-{index}'
  │   │    └─ 若 upstream[i] is not None：写入 node['dialer-proxy'] = f'proxy-{upstream[i]}'
  │   ├─ 收集根入口端点与非根地址：
  │   │    ├─ 根节点 (upstream[i] is None)：endpoints.update(node_endpoints)；root_addrs.add((server, port))
  │   │    └─ 非根节点 (upstream[i] is not None)：chained_addrs.add((server, port))
  │   ├─ 同址围栏防绕过硬校验（P2-1）：
  │   │    └─ 若 root_addrs & chained_addrs 非空 -> FAIL-CLOSED 拒绝
  │   └─ 告警集合 warnings：
  │        ├─ 若存在任意链式节点：添加 _CHAIN_WARNING
  │        └─ 若存在任意未开启 TLS 的 socks5/http 落地节点：添加 _CHAIN_PLAINTEXT_HOP_WARNING
  │
  └─[Phase 3: _guest_policy(nodes) 输出（P1-2, P2-8）]
      ├─ transit = {n['dialer-proxy'] for n in nodes if 'dialer-proxy' in n}
      ├─ chained_exits = [n for n in nodes if n['name'] not in transit and 'dialer-proxy' in n]
      ├─ direct_exits  = [n for n in nodes if n['name'] not in transit and 'dialer-proxy' not in n]
      ├─ exit_nodes    = chained_exits + direct_exits   # 链式出口优先排在独立出口之前（P2-8）
      ├─ 断言 len(exit_nodes) >= 1 且 len(endpoints) >= 1
      ├─ rules = ['MATCH,PROXY', 'MATCH,REJECT'] if any(not n['udp'] for n in chained_exits) else ['MATCH,PROXY']
      └─ proxy-groups = [{'name': 'PROXY', 'type': 'select', 'proxies': [n['name'] for n in exit_nodes]}]
```

### 2.3 固定告警文案与 `summary` 契约（已整合 N-1、N-7、N-9）

- `summary` 保持现有 5 键不变：`{'node_count', 'endpoint_count', 'protocols', 'warnings', 'normalization_required'}`。
  - `endpoint_count`：**仅统计根入口节点的 `(transport, ip, port)` 数量**（在 `VPN_CONFIG.md` 与 `API_CONTRACT.md` 明确写明，N-9）。
- 新增 2 条固定常量告警（同步注册至 `vpn_store._SAFE_WARNINGS`、`static/preinstall.js` 与 `static/debian.js` 的 `WARNINGS`）：
  1. `_CHAIN_WARNING = 'Chained proxy dependencies were preserved; only entry nodes are allowed through the guest fence and only exit nodes appear in PROXY.'`
     - 中文：`'已保留链式代理跳转关系：网络围栏仅放行入口节点，PROXY 选择器仅列出末端出口节点。'`
  2. `_CHAIN_PLAINTEXT_HOP_WARNING = 'Chained SOCKS5/HTTP exit nodes without TLS send credentials and target hosts unencrypted from the upstream proxy to the exit server.'`（N-1）
     - 中文：`'未启用 TLS 的 SOCKS5/HTTP 落地节点将在中转服务器到落地服务器之间明文传输节点凭据与访问目标（客机到中转仍走加密隧道）。'`
- **复用已保存配置的告警语义（N-7）**：`vpn_store.store_saved` 按既有契约清空 `warnings` 并设 `normalization_required = False`（因源 VM 的用户已于首次导入时同意过规范化与明文跳提示）；本方案显式保留该行为不做变更。

---

## 3. 安全边界、不变量与威胁模型分析

| 威胁/风险场景 | 防护机制与真实安全边界（已按审查意见收严表述） |
|---|---|
| **T1. 绕过第一跳直连落地节点** | 在**受保护运行模式**下，`endpoints` 严格只收录根入口节点且强校验非根节点 `(ip, port)` 不与任意根节点 `(ip, port)` 重合（P2-1），客机物理网卡无法直连落地节点。**边界说明（P1-2）**：macOS Tart **首次设置阶段**运行在普通 NAT 无包过滤，此阶段不提供宿主围栏，落地隔离与 UDP 拦截依赖 Mihomo 自身规则（与既有 `PREINSTALL_RUNTIME.md` 威胁模型一致）。 |
| **T2. 明文 `socks5`/`http` 直接出网、做中转或泄露明文 UDP** | `CHAIN_ONLY_TYPES` 强制要求存在 `dialer-proxy`、禁止被引用为上游、且第一版强制 `udp: False`（P1-1）；客机到公网第一跳及所有中间跳 100% 为已审加密协议。 |
| **T3. 不支持 UDP 的链式出口导致 UDP 回落 `DIRECT`（P1-2）** | 当存在 `udp is False` 的链式出口节点（含全部 `socks5`/`http` 落地）时，`_guest_policy` 生成 `rules: ['MATCH,PROXY', 'MATCH,REJECT']`（已于本地 `verge-mihomo v1.19.33` 实测 `-t` 通过），Mihomo 跳过 `MATCH,PROXY` 后立即命中 `MATCH,REJECT`，即使在无围栏的首次设置阶段也不会落入 `DIRECT`。（既有非链式单节点显式 `udp: False` 行为保持不变以兼容存量票据。） |
| **T4. `relay` 代理组静默降级** | YAML `proxy-groups` 中任何 dict 元素若 `type` 为 `relay`（大小写不敏感）或非字符串，立即 fail-closed 报错，绝不静默丢弃。 |
| **T5. `dialer-proxy` 指向 `DIRECT` / `GLOBAL` / 代理组 / 不存在或重名节点** | 保留出站名（含 `global`/`direct`/`reject`/`reject-drop`/`pass`/`compatible`/`proxy`）先于名称查找拒绝；只查原始 `name` 表（不回退生成名），目标必须唯一存在；输出恒为 `proxy-<k>`。 |
| **T6. 环路 / 自环 / 过深链 / DNS 预检旁路** | Phase 1 严格先于任何 `resolver` 调用（P2-2），校验无自环、无环路、单链节点数 `<= MAX_CHAIN_NODES (4)`、总节点数 `<= 16`。 |
| **T7. `server` 字段 SSRF 与 DNS 死锁（P1-1 修正）** | 所有节点（含落地节点）的 `server` 均强制公网单播 IPv4（禁私网/环回/CGNAT/Fake-IP/IPv6/port 53）及显式 opt-in 宿主机 DNS Pinning，消除 `proxy-server-nameserver#PROXY` 递归死锁与 `server` 字段对中转内网的 SSRF；禁用 `socks5` UDP 后亦消除了远端 `BND.ADDR` UDP SSRF。（协议层内由第三方落地节点决定的其他远端行为不在本解析器控制范围内。） |
| **T8. 误选纯中转节点（P2-3, P2-8 修正）** | `PROXY` 选择器仅列末端出口节点且链式出口排在独立出口之前，Debian 客机与 macOS Clash Verge 规则模式默认首项均为链式落地。（注：macOS Clash Verge GUI 切至 `GLOBAL` 模式时会列出全部节点，不在 `PROXY` 选择器保护范围内。） |
| **T9. 凭据与节点名泄露及 RFC 边界** | 新增报错均为固定常量文本；原始节点名不进入输出/日志/`summary`；`socks5` 凭据限 UTF-8 1..255 字节（RFC 1929），`http` `username` 禁 `:`（RFC 7617）。 |
| **T10. 票据复验与篡改边界（P2-7 修正）** | `_check_policy` 保证落盘 `private_config` 符合规范化形式且 `endpoints` 恰好等于规范化根入口集合（对前向引用、多跳、多落地、混合节点 100% 逐字节幂等）。不改 digest 的篡改触发 `_INTEGRITY`；重算无密钥 SHA-256 digest 后任何违反规范化/围栏一致性的篡改触发 `_INVALID_RECORD`；票据在同 UID 下的真实性仍由私有目录权限保障（与既有 `vpn_store.py` 威胁模型一致）。 |

---

## 4. 受影响文件清单与有意修改的既有测试登记（P1-3）

### 4.1 生产代码与文档
| 文件 | 变更内容 |
|---|---|
| `vpn_config.py` | 新增 `MAX_CHAIN_NODES = 4`、`ENCRYPTED_TYPES`、`CHAIN_ONLY_TYPES`、扩展 `SUPPORTED_TYPES`、`_RESERVED_OUTBOUNDS`、`_CHAIN_WARNING` / `_CHAIN_PLAINTEXT_HOP_WARNING`、`proxy-groups` 的 `relay` 检查、Phase 1 图/角色/UDP 校验、Phase 2 `socks5`/`http` 解析与同址冲突检查、Phase 3 出口优先排序及 `MATCH,REJECT` UDP 兜底规则。 |
| `vpn_store.py` | 将 `_CHAIN_WARNING` 与 `_CHAIN_PLAINTEXT_HOP_WARNING` 加入 `_SAFE_WARNINGS`；其余结构与 `_SUMMARY_KEYS` 零变更。 |
| `static/preinstall.js` | 区分 `PROTOCOLS`（表单 5 种加密协议）与 `SUMMARY_PROTOCOLS`（校验返回 7 种协议）；`WARNINGS` 补两条链式翻译；YAML 说明补充支持 `dialer-proxy` 链式代理。 |
| `static/debian.js` | `WARNINGS` 补两条链式翻译；YAML 粘贴提示（`:964`）补充支持 `dialer-proxy` 链式代理及 `socks5`/`http` 落地。 |
| `examples/vpn/clash.yaml` | 保持 `proxies: []` 与原有 `#   - type: ` 注释块完全不变；在末尾使用独立前缀 `# chain: ` 追加链式代理示例（加密入口 + `socks5` 落地），不破坏现有模板单测。 |
| `VPN_CONFIG.md` | 更新协议表、链式代理规则（`dialer-proxy`、最多 4 节点、无环、仅入口进围栏、`endpoint_count` 语义、仅出口进 `PROXY`、UDP 兜底 `MATCH,REJECT`、`relay` 组拒绝、空 `dialer-proxy` 删除提示、含冒号/空格/撇号/YAML 1.1 关键字的节点名加双引号提示）及新增固定告警。 |
| `API_CONTRACT.md` | 更新 `/api/preinstall/vpn/validate` 的 `summary.protocols`、`summary.endpoint_count`（仅计根入口）与 `warnings` 契约。 |

### 4.2 有意修改的既有测试清单（P1-3 显式登记）
1. **`tests/test_vpn_config.py:157-158` (`test_unknown_node_options_rejected`)**：移除 `'dialer-proxy'`（因其已成为受支持选项），保留其余禁用选项，并新增 `dialer-proxy` 完整正向/负向用例。
2. **`tests/test_vpn_config.py:57-63` (`test_all_supported_protocols_and_transports`)**：改为遍历 `vpn.ENCRYPTED_TYPES` 验证 5 种可独立使用协议（原断言 `node_count == 5`、`endpoint_count == 2` 保持不变），并另增用例覆盖 `vpn.CHAIN_ONLY_TYPES` 必须在链内使用且受 `SUPPORTED_TYPES` 收录。
3. **`tests/test_vpn_config.py:532-557`（模板测试）**：原测试断言**零修改**（因 `examples/vpn/clash.yaml` 新增链式示例采用独立前缀 `# chain: `），额外新增一条测试提取 `# chain: ` 块并验证可通过 `parse_submission`。
4. **新增测试覆盖**：`tests/test_vpn_config.py`、`tests/test_vpn_store.py`、`tests/test_preinstall_ui.js`、`tests/test_windows_debian.py` 按 §5 矩阵 T-01..T-38 补齐（含 v1.7.11 金样本回归与可选本地 Mihomo `-t` 冒烟测试）。

---

## 5. 验收测试矩阵（T-01 ~ T-38）

| 类别 | 编号 | 测试用例 | 预期结果 |
|---|---|---|---|
| **正常链式** | T-01 | 2 跳：`vless` 入口 + `socks5` 落地（带认证/无认证、无 TLS、省略或 `udp: false`） | 成功；`dialer-proxy: 'proxy-1'`；`socks5` 输出 `udp: False, tls: False`；`endpoints` 仅含 `vless`；`PROXY` 仅含 `['proxy-2']`；`rules == ['MATCH,PROXY', 'MATCH,REJECT']`；含 `_NAME_WARNING` + `_CHAIN_WARNING` + `_CHAIN_PLAINTEXT_HOP_WARNING`。 |
| **正常链式** | T-02 | 2 跳：`trojan` 入口 + `http` 落地（`tls: true`, `sni`） | 成功；`udp: False, tls: True, skip-cert-verify: False, sni`；无明文告警，含 `_CHAIN_WARNING`；`rules == ['MATCH,PROXY', 'MATCH,REJECT']`；`endpoints` 仅含 `trojan`。 |
| **正常链式** | T-03 | 2 跳加密链：`ss` 入口 + `vless` Reality 落地；`tuic` 入口 + `hysteria2` 落地 | 成功；`endpoints` 仅含入口；`PROXY` 仅含落地；`rules == ['MATCH,PROXY']`；无明文告警。 |
| **正常链式** | T-04 | 3 节点链与 4 节点边界链（`A -> B -> C -> D`，分叉树最深 = 4） | 成功；`endpoints` 仅含根 `A`；`PROXY` 仅含叶子节点。 |
| **正常链式** | T-05 | 前向引用（落地节点排在入口节点之前） | 成功；`dialer-proxy` 映射到 `proxy-2`；`PROXY` 仅含 `['proxy-1']`；`_check_policy` 复验逐字节幂等。 |
| **正常链式** | T-06 | 多落地共享同一入口（`A <- B1`, `A <- B2`）+ 独立节点 `C` | `endpoints` 含 `A` 和 `C`（不含 `B1`/`B2`）；`PROXY` 为 `['proxy-2', 'proxy-3', 'proxy-4']`（链式落地在前，独立出口在后，不含 `A`）。 |
| **正常链式** | T-07 | 域名 Pinning（入口与落地均为域名 + 显式 resolver） | 入口与落地均被钉死为最小公网 IPv4，保留 TLS SNI/servername；`endpoints` 仅含入口 IPv4。 |
| **拒绝/安全** | T-08 | `dialer-proxy` 悬空引用（目标不存在 / 指向 `proxy-groups` 组名） | 拒绝，固定报错，不泄露输入值。 |
| **拒绝/安全** | T-09 | `dialer-proxy` 引用保留名（`DIRECT`/`REJECT`/`REJECT-DROP`/`PROXY`/`PASS`/`COMPATIBLE`/`GLOBAL`，含大小写变体，哪怕存在同名节点） | 拒绝。 |
| **拒绝/安全** | T-10 | 自环（`A -> A`）、2 节点环（`A -> B -> A`）、3 节点环（`A -> B -> C -> A`） | 均拒绝。 |
| **拒绝/安全** | T-11 | 超最大链深（5 节点串联 `A -> B -> C -> D -> E`） | 拒绝。 |
| **拒绝/安全** | T-12 | 被 `dialer-proxy` 引用的节点名存在重复（2 个节点同名且被引用） | 拒绝。 |
| **拒绝/安全** | T-13 | `socks5` 或 `http` 缺少 `dialer-proxy`（企图直连） | 拒绝。 |
| **拒绝/安全** | T-14 | 任意节点将 `socks5` 或 `http` 作为 `dialer-proxy` 上游 | 拒绝。 |
| **拒绝/安全** | T-15 | `http` 或 `socks5` 设置 `udp: true`；`skip-cert-verify: true`；`http` `tls: false` 但带 `sni`；`socks5` `tls: true` 但 `server` 为域名；仅提供 `username` 或仅提供 `password` | 全部拒绝。 |
| **拒绝/安全** | T-16 | `tuic` 或 `hysteria2` 节点的直接上游设置 `udp: false` | 拒绝。 |
| **拒绝/安全** | T-17 | YAML `proxy-groups` 含 `type: relay`（含大小写 `RELAY`）或非 str `type`（如 `type: 123`） | 拒绝，绝不静默丢弃。 |
| **拒绝/安全** | T-18 | 落地节点 `server` 为私网/环回/Fake-IP（`127.0.0.1`, `10.0.0.1`, `198.18.0.1`）或 `port: 53` | 拒绝。 |
| **存储/复验** | T-19 | `vpn_store.store_submission` → `load_configuration` → `claim_configuration` → `store_saved` 全流程；改配置不改 digest | 正常流程全通过；改配置不改 digest 报 `_INTEGRITY`。 |
| **跨平台/前端** | T-20 | `safe_yaml.py` 解析链式 YAML 与固定 Psych 金样本一致；`static/debian.js` 翻译新告警；`examples/vpn/clash.yaml` 原模板单测不变 + 提取 `# chain: ` 块通过校验 | 全部通过。 |
| **回归保护** | T-21 | 全量 Python 单测 + JS 单测 + `node --check` + `windows/build_windows_bundle.py --verify-only` + `packet_policy.py` SHA-256 校验 + 商业闭源隔离核查 | 零失败、零残留。 |
| **审查补齐** | T-22 | 落地/中间节点与某根节点 `(ip, port)` 相同（同协议或跨协议） | 拒绝（P2-1）。 |
| **审查补齐** | T-23 | 图错误（环路 / 悬空 / 超深 / 明文当上游 / 保留名）配合 `resolver=Mock(side_effect=AssertionError)` | 拒绝且 `resolver` 未被调用（P2-2）。 |
| **审查补齐** | T-24 | `socks5 udp: true`（含 `tls: true`）拒绝；省略 `udp` 时输出 `udp: False` | 符合（P1-1）。 |
| **审查补齐** | T-25 | 链式 `http`/`socks5`/`vless(udp=False)` 出口生成 `rules: ['MATCH,PROXY', 'MATCH,REJECT']`；纯加密 `udp: True` 及非链式单节点（含 `ss udp=False`）保持 `['MATCH,PROXY']` | 符合（P1-2）。 |
| **审查补齐** | T-26 | v1.7.11 全部现有非链式 fixture 的 `private_json`/`endpoints`/`summary` 金样本回归 | 逐字节一致（P1-3）。 |
| **审查补齐** | T-27 | 非链式 YAML 含重名节点 / `proxy-groups` 含非 dict 元素 | 保持 v1.7.11 兼容通过（P1-3）。 |
| **审查补齐** | T-28 | `ss udp:true` 落地经 `ss udp:false` 入口拒绝；`hysteria2` 落地经 `vless(udp=True)` 经 `ss(udp=False)`（`vless` 以 TCP 承载 UoT）通过；`hysteria2` 经 `ss(udp=True)` 经 `ss(udp=False)` 拒绝 | 精确符合 P2-5。 |
| **审查补齐** | T-29 | `socks5` `username`/`password` 为 256 字节 UTF-8（含多字节中文边界）拒绝，255 字节通过；`http` `username` 含 `:` 拒绝 | 符合 P2-6。 |
| **审查补齐** | T-30 | 篡改票据并重算无密钥 digest：`dialer-proxy`→`PROXY`/`DIRECT`；中转节点被加入 `PROXY` 组；落地节点端点被追加进 `endpoints`；落地被改成根节点但 `endpoints` 未更新 | 全部触发 `_INVALID_RECORD`（P2-7）。 |
| **审查补齐** | T-31 | 混合独立节点 C 写在链式落地 B（入口 A）之前 | `PROXY.proxies == ['proxy-3', 'proxy-1']`（链式出口 B 在前，独立出口 C 在后，P2-8）。 |
| **审查补齐** | T-32 | 节点名含空格/中文/引号（双端一致）及 `HK: 01` / `it's` / `y` 已知差异测试与文档登记 | 符合 P2-9。 |
| **审查补齐** | T-33 | 可选冒烟测试：若本机存在 `verge-mihomo` 或 `mihomo`，对 T-01..T-06 生成的 `private_config` 执行 `-t` 校验 | 全部返回 0（P2-10）。 |
| **审查补齐** | T-34 | 用户把节点 1 命名为 `proxy-2`，节点 3 引用 `proxy-2` | 按原始名映射到 `proxy-1`（N-3）。 |
| **审查补齐** | T-35 | `dialer-proxy` 为 `""`、`"   "`、`null`、`123`、`[]` | 均以固定报错拒绝（N-5）。 |
| **审查补齐** | T-36 | `fields` 模式多节点链式提交；被引用节点省略 `name` | 前者通过；后者悬空引用拒绝。 |
| **审查补齐** | T-37 | 16 个节点组成的森林（多棵树，最深 4 层） | 通过（`MAX_NODES` 边界）。 |
| **审查补齐** | T-38 | `static/preinstall.js`：`summary.protocols` 含 `socks5`/`http` 时通过，含未知协议仍拒绝；单节点表单协议下拉仍仅 5 种加密协议 | 符合前端契约。 |

---

## 6. 回滚策略与具体影响说明（N-10）

1. 所有改动位于独立功能分支 `feat/clash-proxy-chain`，主干 `main` 在用户确认合并前零改动；
2. 合并后如需回滚，因 `vpn_store` 票据格式版本（`_VERSION = 2`）、`_SUMMARY_KEYS`、`vpn-bundle.json` 与 `packet_policy.py` 均无 schema 变更，直接 `git revert` 即可恢复至 `v1.7.11`；
3. **回滚后对已创建链式代理 VM 的具体行为与恢复指引**：
   - **Debian VM 启动（`debian_registry.read_vpn_bundle`）**：不重跑 `vpn_config` 复验，已绑定的链式 VM 仍可继续正常受保护启动（围栏依然仅放行根入口节点）；仅在用户重新配置 VPN 时不再支持链式提交；
   - **macOS Tart 运行时刷新/预检（`preinstall_runtime._private_config`）**：会对旧配置调用 `parse_submission`，因 `dialer-proxy`/`socks5`/`http` 不被回滚版识别而抛出 `VPNConfigurationError`（包装为 `RuntimePreparationError`）；用户可在界面重新导入单节点配置恢复；
   - **复用已有 VM 节点（`vpn_store.store_saved`）**：同样在 `_check_policy` 报 `VPNStoreError('网络配置记录无效；请重新校验上传')`；改用单节点 YAML 导入即可。
