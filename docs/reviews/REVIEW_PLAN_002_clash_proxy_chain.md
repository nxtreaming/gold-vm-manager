# REVIEW · PLAN_002 (v1.0) Clash / Mihomo 链式代理（`dialer-proxy`）安全导入方案

- **审查类型**：court Step 2 独立方案审查（只审方案，不改代码）
- **审查对象**：`docs/plans/PLAN_002_clash_proxy_chain.md` v1.0（分支 `feat/clash-proxy-chain` @ 3b469c8）
- **对照源码**：当前工作快照（`origin/main` @ 6354078，v1.7.11）。注意：快照内 `docs/plans/` 下没有 PLAN_002 文件，审查依据的是案子里转来的方案全文。
- **`packet_policy.py` SHA-256**：本地实测 `3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`，与方案基线一致。
- **审查日期**：2026-12-07

---

## 0. 审查结论

> ## **APPROVE WITH REVISIONS**

方案的大方向正确，核心不变量设计得当：
- `endpoints` 只收根入口；
- 链式节点名只按原始 `name` 精确解析，再重写为 `proxy-<k>`；
- `socks5`/`http` 只能当叶子节点；
- `relay` 组显式拒绝；
- 规范化输出仍用 `fields` 模式逐字节复验。

这几条与现有 `vpn_config.py` / `vpn_store.py` / `preinstall_runtime.py` 的架构契合，围栏收紧的方向（只放根入口）也是对的。

没有发现必须推翻方案的 P0 问题。但有 **3 个 P1**，进入实现（Step 3）前必须先修订方案：
1. `socks5` 的 UDP 语义有问题；
2. 不支持 UDP 的出口会让 Mihomo 的 UDP 流量落到 `DIRECT`；
3. "非链式提交逐字节 100% 兼容 / 测试只需新增" 的说法与仓库现状不符。

另有 **10 个 P2** 和若干 Nit，建议在同一轮修订里一并处理。

| 级别 | 数量 | 编号 |
|---|---|---|
| P0（阻断） | 0 | — |
| P1（高危） | 3 | P1-1 ~ P1-3 |
| P2（中危） | 10 | P2-1 ~ P2-10 |
| Nit | 10 | N-1 ~ N-10 |

---

## 1. 逐项核对结论（对照源码）

### 1.1 安全边界与旁路

| 审查点 | 结论 | 说明 |
|---|---|---|
| `endpoints` 只收根入口 | **基本完备** | 每个节点最多一个 `dialer-proxy`，所以节点关系图是森林。只有根节点由客机物理网卡直接拨号；中间和落地节点都经上游的 `DialContext`/`ListenPacketContext` 建连。入口的传输集合仍按入口自身类型计算（`vpn_config.py:351-357`）：`ss udp:true` 才放行 UDP，`vless`/`trojan` 的 UDP 走 TCP 承载（UoT/xudp），不需要额外放行 UDP。结论是不会漏放。有两个缺口：落地节点和根节点同址时，"落地永不可直连"的不变量会被打破（P2-1）；macOS 首次设置的普通网络期间根本没有围栏（P1-2）。 |
| `socks5`/`http` 只能当叶子 | **TCP 侧足够，UDP 侧不足** | "必须有 `dialer-proxy`" 加 "不得作为上游" 两条一起，保证了客机到公网的第一跳必然是加密协议，非末端节点也都是加密协议。但 `socks5` 默认 `udp: True` 会引入明文 UDP，并且信任远端返回的 `BND.ADDR`（P1-1）。 |
| Mihomo v1.19.34 语义 | **大体匹配，有 3 处陷阱** | `dialer-proxy` 在 BasicOption 中，按名称在运行时从 `tunnel.Proxies()` 查找，找不到就报错，不会回落 DIRECT，与方案假设一致。`http` 出站没有 `udp` 字段（结构解码会忽略未知键，输出 `udp: False` 无害）。`http` 支持 `sni`；`socks5` 没有 `sni`，TLS 的 ServerName 取 `server`，所以方案拒绝"域名 + tls" 是正确的。三处陷阱：① `socks5` 的 UDP 语义（P1-1）；② tunnel 规则匹配时遇到不支持 UDP 的适配器会 `continue`，最终回落 `DIRECT`（P1-2）；③ 方案写"socks5 udp 默认 True"，而 Mihomo 结构体的零值是 false，语义被悄悄放大了（并入 P1-1）。DNS 方面：所有 `server` 都已钉死为 IPv4 字面量，`proxy-server-nameserver: [...#PROXY]` 不会再为节点解析域名，不存在递归死锁。DoH 走 TCP，选中 `http` 出口时也能工作。 |
| 域名 Pinning / SSRF | **对 `server` 字段足够** | 落地 `server` 复用 `_endpoint`/`_public_ipv4`（`vpn_config.py:253-294`），私网、环回、CGNAT、198.18/15、port 53 都会被拦截。但 T6 写的"彻底消除对中转机内网的 SSRF"是过度承诺：`socks5` UDP 的 `BND.ADDR` 由落地服务器控制，不在校验范围内（P1-1）。 |
| `relay` 拦截 / 保留名 / 重名 / 前向引用 / 环路 / 跳数 / UDP 一致性 | **设计正确，有边界缺口** | 跳数定义有歧义（P2-4）。UDP 一致性检查一处过窄、一处过严（P2-5）。保留名缺 `GLOBAL`（N-2）。`relay` 检查要求 `type` 是字符串（N-6）。 |

### 1.2 幂等复验与存量兼容

- **复验路径确认**：`vpn_store._check_policy`（`vpn_store.py:448-455`）、`store_submission`（`:570-576`）、`store_saved`（`:579-594`）、`preinstall_runtime._private_config`（`preinstall_runtime.py:237-245`）都是用 `parse_submission({'input_mode':'fields','nodes':config['proxies']})` 复验，再按 `sort_keys` 后的 JSON 逐字节比较。`oneclick.build_installers`（`oneclick.py:935-956`）直接写出已校验配置，不再复验。
- **前向引用 / 多跳**：重写后节点名是按位置生成的 `proxy-<index>`，`dialer-proxy` 指向 `proxy-<k>`。复验时 `name_to_index['proxy-k'] == k`，映射是恒等的，**可以幂等**。前提是复验只按"原始 name 表"解析，不能回退到"生成名"解析。方案没有写明这一点（N-3）。
- **无 TLS 的 `socks5`/`http`**：方案约定 `tls: False` 时只输出 `tls: False`，不写 `skip-cert-verify`/`sni`；输入里的 `skip-cert-verify: false` 会被丢弃。第二次解析得到同样结果，**幂等**。不过 §2.1 的注释前后自相矛盾（先说"或显式输出 … False"，后又说省略），要整理成一条唯一的规则（N-8）。
- **带认证 / 无认证**：两种都幂等。但用户名和密码的长度、字符约束与协议上限不一致（P2-6）。
- **混合独立 + 链式**：幂等。`PROXY` 列表顺序由节点顺序确定性地导出，不影响幂等。但"默认就是落地"的说法不成立（P2-8）。
- **`_SUMMARY_KEYS` / `_SAFE_WARNINGS`**：5 个键不变。`_check_summary` 的 `len(warnings) <= len(_SAFE_WARNINGS)` 会随告警集合自动放宽。`protocols` 依赖 `vpn_config.SUPPORTED_TYPES`（`vpn_store.py:28,440`），扩展后存量票据（只含 5 种协议）仍然合法。**存量票据无破坏**。
- **篡改检测的真实边界**：`_digest` 和 `_record_digest` 都是**不带密钥**的 SHA-256（`vpn_store.py:251-257`，注释明确写着 "not authentication against another same-UID writer"）。`_check_policy` 只保证 `endpoints == 根节点集合` 且配置是规范形式，**不保证**链结构与用户提交的一致。所以 T9/T-19 写的"修改 `dialer-proxy` 立刻触发 `_INVALID_RECORD`"只有在攻击者没有重算 digest 时才成立（P2-7）。
- **"非链式提交 100% 逐字节一致"不成立**（P1-3）：重名拒绝和 `proxy-groups` 非 dict 元素拒绝，会让 v1.7.11 原本接受的非链式 YAML 被拒。

### 1.3 跨平台与前后端契约

- **Ruby/Psych 与 `safe_yaml.py` 的差异**：已在本机用 `python3 -I` 实测 `safe_yaml.safe_load_yaml`（本机没有 `/usr/bin/ruby`，Psych 一侧按 YAML 1.1/Psych 的已知行为判断）。
  - 一致的情况：中文/emoji 节点名、`|`、inline flow `{...}`、引号、`#` 注释、带 `relay` 的 `proxy-groups`（包括 `Relay` 大小写）。
  - **不一致的情况**：`name: HK: 01` 和 `dialer-proxy: a: b` 这种值中含 "`: `" 的纯量，`safe_yaml` 接受为字符串，Psych 会报 "mapping values are not allowed"；`name: it's` 这种中间带撇号的纯量，Psych 接受，`safe_yaml` 报 "Unterminated quoted string"。过去节点名会被直接丢弃，这些差异没有影响；现在节点名参与引用解析，差异就会表现为"同一份 YAML 在 macOS 和 Windows 上一边成功一边失败"（P2-9）。
- **`static/preinstall.js`**：`validateResponse` 用 `PROTOCOLS` 校验 `summary.protocols`（`static/preinstall.js:10,164-165`）。方案拆出 `SUMMARY_PROTOCOLS` 是必要且正确的。`endpoint_count <= 32` 在链式场景下只会更小，不受影响。告警渲染有兜底文案（`:474`）。
- **`static/debian.js`**：没有校验 `protocols`，未知告警走兜底文案（`static/debian.js:1251`）。YAML 粘贴提示（`:964`）需要更新。
- **`examples/vpn/clash.yaml`**：方案要追加 `#   - type: socks5` 注释块，这会**直接破坏** `tests/test_vpn_config.py:532-557` 的现有断言（P1-3）。
- **`API_CONTRACT.md` / `VPN_CONFIG.md`**：要写明 `endpoint_count` 的语义变化（只计根入口），以及新增协议和告警（N-9）。

### 1.4 测试矩阵与回滚

T-01..T-21 覆盖了主要的正向和拒绝路径，但缺少若干关键负面用例和回归用例，详见 §3。回滚策略基本可行，但没有列出回滚后各条路径具体怎样失败（N-10）。

---

## 2. 问题清单与修订建议

### P1（高危，进入实现前必须修订方案）

#### P1-1 `socks5` 落地默认 `udp: True`：明文 UDP、信任远端 `BND.ADDR`、不检查上游 UDP

**现状 / 方案**：§2.1 表格写 "`socks5` `udp` 布尔值，默认 `True`（不产生入口端点）"。T-16 的 UDP 一致性检查只覆盖 `tuic`/`hysteria2`。

**问题**：
1. **明文**：SOCKS5 UDP ASSOCIATE 的数据报**永远是明文**。`tls: true` 只包住 TCP 控制连接，UDP 载荷（QUIC 首包、STUN、DNS 等元数据）从中转服务器到落地服务器之间是明文。`_CHAIN_PLAINTEXT_HOP_WARNING` 只在 `tls: False` 时触发，而且只提到"凭据"，所以 `tls: true + udp: true` 的明文 UDP 完全没有提示。
2. **SSRF**：Mihomo 的 socks5 出站会采信落地服务器在 UDP ASSOCIATE 响应里返回的 `BND.ADDR`（只在地址为未指定地址时替换成服务器地址），然后经上游 `ListenPacket` 往这个地址发包。落地服务器通常由第三方住宅代理商控制，它可以让**用户自己的中转机**向 `127.0.0.1`、`169.254.169.254`、中转机内网等任意地址发 UDP。这正好绕过了方案 T6 声称"彻底消除"的上游 SSRF。
3. **上游能力**：`socks5 udp:true` 需要上游支持 UDP，方案没有检查。
4. **语义放大**：Mihomo 中 `socks5` 的 `udp` 零值是 false，方案默认 True 是在悄悄放大能力。

**修订建议**：
- 第一版对 `socks5` 采用和 `http` 一样的规则：`udp` 只允许省略或 `False`，`True` 一律拒绝，规范化输出 `udp: False`。表格、T-01、T-15 同步修改。
- 如果确实需要 SOCKS5 UDP，另立方案。至少要包括：上游链 UDP 一致性检查、无论是否 TLS 都触发明文告警、以及在 VPN_CONFIG.md 中写明 `BND.ADDR` 的信任模型。
- T6 改成准确的表述："`server` 字段的 SSRF 已防护；协议内由远端返回的地址不在本方案控制范围内"。

#### P1-2 不支持 UDP 的出口（`http` 恒为此类）会让 UDP 落到 `DIRECT`，安全性完全依赖围栏；macOS 首次设置期间没有围栏

**现状**：`_guest_policy` 的规则只有 `['MATCH,PROXY']`（`vpn_config.py:444`）。Mihomo tunnel 在匹配规则时，如果 `metadata.NetWork == UDP` 而选中的适配器 `SupportUDP()` 为 false，会 `continue` 到下一条规则；所有规则都跳过后返回 `proxies["DIRECT"]`。`Selector.SupportUDP()` 委托给当前选中的节点。

**问题**：
- 方案让 `http` 落地成为合法出口，并且常常是 `PROXY` 的第一项、默认项。这样客机里**所有非 DNS 的 UDP**（QUIC/HTTP3、WebRTC/STUN、NTP、游戏、VoIP）都会被 Mihomo 自己以 `DIRECT` 发出去。
- 围栏开启时，这些包会被丢弃（目的地不是根入口元组），属于"功能失败、没有泄露"。但安全性**从 Mihomo 层的 fail-closed 降级成只靠宿主围栏**，与方案 §1.2-2 "每一跳均受强安全约束" 的说法不符。
- `PREINSTALL_RUNTIME.md:84-90` 写明：macOS Tart 首次设置运行在 Tart 普通 NAT 上，没有 `--net-fd`，没有任何包过滤，而用户恰恰在这个阶段导入 Clash Verge 配置、打开 TUN 并"确认已连接"。此时 STUN 和 QUIC 会经 `DIRECT` 直接暴露宿主真实 IP。同样，T1 写的"客机物理网卡无法与落地服务器直连"在这个阶段也不成立。
- 注意：现有 `udp: false` 的 `ss`/`vless`/`trojan` 根节点本来就有同样的问题，这是已有隐患。本方案让它从"少见配置"变成"`http` 落地的必然路径"。

**修订建议**：
1. 在 `_guest_policy` 里加一条兜底规则：`rules: ['MATCH,PROXY', 'MATCH,REJECT']`。原理是 tunnel 跳过 `MATCH,PROXY` 后会继续检查后续规则，而 `REJECT` 支持 UDP，于是 UDP 被拒绝，而不是回落 `DIRECT`。为了保持存量票据逐字节兼容，可以**只在规范化节点里存在 `udp` 为 False 的出口（或任意 CHAIN_ONLY 节点）时**才追加这条规则（方案需要明确选哪种条件）。旧票据的 `rules` 保持 `['MATCH,PROXY']`，复验仍是幂等的。
2. 必须用钉住的 Mihomo v1.19.34 二进制和 Clash Verge Rev 2.5.10 自带的 `verge-mihomo` 实测：多条 MATCH 能否被 `-t` 接受，`http` 出口下 UDP 是否被 REJECT。如果不被接受，就退而改为"只要 `PROXY` 中存在不支持 UDP 的出口就整体拒绝提交"，或者在方案里显式接受当前行为、写入威胁模型，并新增一条固定告警。
3. 威胁模型 T1/T2 要补一条："macOS 首次设置期间没有围栏；落地直连和 UDP→DIRECT 只依赖 Mihomo 自身规则"。

#### P1-3 "非链式 100% 逐字节兼容"与"测试只需新增"的说法不成立；已有测试和模板会被破坏，方案没有登记

**问题**：
1. **行为变化**：
   - 方案在 §3.1 规定"两个完全相同的 `name` 统一拒绝"，不管有没有 `dialer-proxy`。在 v1.7.11 里，重名的非链式 YAML 是被接受的（名字随后会被重写，Mihomo 看不到）。
   - §2.2 的 YAML 预检要求 "`proxy-groups` 每项须为 dict"，v1.7.11 不检查组元素。
   - 这两条都会让存量用户的非链式 YAML 从成功变成失败，直接违背 §1.2-6 和 §3.1 "逐字节 100% 一致" 的承诺。
2. **已有测试与新行为直接冲突**，方案 §4 都没有列出：
   - `tests/test_vpn_config.py:157-158` 的 `test_unknown_node_options_rejected` 显式断言 `dialer-proxy` 会被拒绝；
   - `tests/test_vpn_config.py:57-63` 用 `vpn.SUPPORTED_TYPES` 逐个构造独立节点，并断言 `node_count == 5`；扩展后 `socks5`/`http` 独立节点会被拒绝；
   - `tests/test_vpn_config.py:532-557` 会遍历模板里每个 `#   - type: ` 注释块，单独取消注释后必须通过校验，并断言协议序列精确等于 `['trojan','tuic','vless','vless','ss','hysteria2']`。方案 §4 要在 `examples/vpn/clash.yaml` 末尾追加 "加密入口 + `socks5` 落地" 的注释示例，按现有格式写出来必然会让这个测试失败。
3. 这几条预期**确实需要改**，但必须作为"有意的契约变更"在方案里逐条登记理由，不能留到实现阶段"为了通过测试"再去改。

**修订建议**：
- 重名：二选一，并写进方案。
  - 推荐 (a)：只在某个**被 `dialer-proxy` 引用的**名字有歧义时拒绝，其他情况保持 v1.7.11 行为；
  - 或 (b)：一律拒绝，但删掉"100% 一致"的说法，在 VPN_CONFIG.md 的变更记录里写明，并新增回归测试。
- `proxy-groups` 非 dict 元素：同上，要么只在 `relay` 检查需要时把非 dict 元素视为"无法判定 → 拒绝"并登记为行为变更，要么跳过非 dict 元素（Mihomo 本来也会拒绝这种配置）。
- §4 增加"有意修改的既有测试"清单：
  - `test_unknown_node_options_rejected` 去掉 `dialer-proxy`，另加正向用例；
  - `test_all_supported_protocols_and_transports` 改为遍历 `ENTRY_TYPES`，断言不变；
  - 模板测试：链式示例改用**不同的注释前缀**（例如 `#chain - type:`），保持原测试不变，再加一个专门的链式模板测试。
- 新增**金样本回归**：用 v1.7.11 的全部现有 fixture 生成 `private_json`/`endpoints`/`summary` 并提交，新实现必须逐字节一致。

### P2（中危，建议本轮修订）

#### P2-1 落地 / 中间节点与根节点同址时，"落地永不可直连"的不变量会失效
如果某个根节点 R 的 `(transport, ip, port)` 与某个落地节点 L（例如明文 `socks5`）相同（可能是用户故意构造，也可能是订阅自带），围栏会因为 R 而放行 L 的地址，客机内的恶意程序就能绕过第一跳，直接对 L 讲明文 SOCKS5。
**建议**：Phase 2 加一条硬约束：任何非根节点的 `(ip, port)` 不得与任何根节点的端点元组重合（最好按 IP 比较，忽略传输层），重合就 fail-closed。补充用例 T-22。

#### P2-2 graph 校验必须完全先于任何 resolver 调用（方案没有写明）
现状 `vpn_config.py:496-499` 是逐个节点调用 `_node`，DNS 解析和结构校验交错进行。方案的 Phase 1/2 拆分隐含了"先做图校验再解析"，但没有把它列为不变量。
**建议**：把"Phase 1 全部通过之前不得调用 resolver"写进 §2.2 和 §3。新增测试：图错误（环路、悬空引用、超跳、CHAIN_ONLY 当上游）配合 `Mock(side_effect=AssertionError)` 断言 resolver 没被调用。这与现有 `test_hostname_validation_precedes_resolver` 的风格一致。

#### P2-3 macOS 客机的 Mihomo 核心版本与 GUI 语义没有核实
方案说"Mihomo v1.19.34 语义"，但这个版本只是 Debian 引擎钉住的版本（`debian_artifacts.py:100,110`）。macOS Tart 路径用的是 Clash Verge Rev 2.5.10（`guest_app_pins.py:40`）自带的 `verge-mihomo`，版本没有在方案中确认。另外，Verge 的 `GLOBAL` 组会列出所有节点（包括纯中转节点），用户切到全局模式就能选到中转节点，T7 "无法误选纯中转节点" 在 macOS 上不成立。
**建议**：方案里写明 Verge 2.5.10 的 core 版本，确认该版本对 `tuic`/`hysteria2` 支持 `dialer-proxy`、对 `socks5 tls` 和 `http sni` 的行为。T7 改成"`PROXY` 选择器不含中转节点；Verge `GLOBAL` 模式不在保护范围内"。

#### P2-4 "最大跳数 4" 的定义有歧义
§2.2 写"入口=1 … hops > 4 拒绝"，即一条链最多 4 个节点。T-04 写"4 跳边界链（A→B→C→D，4 节点 3 跳）"，把同一条链叫成 3 跳；T-11 "5 节点串联" 被拒。安全限制的定义必须唯一。
**建议**：统一成"链深度 = 链上节点数，`MAX_CHAIN_NODES = 4`"，或者"跳 = 边数，`MAX_CHAIN_HOPS = 3`"，二选一。T-04 断言恰好 4 个节点通过，T-11 断言 5 个节点拒绝，并额外覆盖"分叉树 + 最深分支 = 4"的情况。

#### P2-5 UDP 一致性检查一处过窄、一处过严
- **过窄**：只检查 `tuic`/`hysteria2`。`ss udp:true` 落地经 `ss udp:false` 入口时，下游的 `SupportUDP()` 为 true，但实际 `ListenPacket` 会失败，表现为运行时静默失败（没有泄露，但违背 fail-closed 导入的初衷）。
- **过严**："整条上游链每个前置节点的 `udp` 为 True"。实际上只有**直接上游**需要提供 packet 能力；直接上游是 `vless`/`trojan`（UDP 走 TCP 承载）时，更上游不需要 UDP。
**建议**：把规则精确定义为：节点 i 需要 packet 拨号（`tuic`/`hysteria2` 恒需要；`ss`/`socks5` 在 `udp:true` 时需要）⇒ `upstream[i].udp is True`；上游如果又是 `ss`/`tuic`/`hysteria2`，再递归要求它的上游满足同样条件。如果为了简单选择保守的"全链要求"，也要在方案中写明这是有意的过度拒绝。

#### P2-6 `socks5`/`http` 认证字段的约束与协议上限不符
- RFC 1929 规定 SOCKS5 用户名和密码各最多 **255 字节**（单字节长度前缀）。方案允许 1..4096 字符，超长时 Mihomo 写长度字节会溢出，造成认证帧错位，凭据可能被截断后发出。
- HTTP Basic 的 `username` 含 `:` 会让服务端拆分出错（RFC 7617）。
**建议**：`socks5` 的 `username`/`password` 按 UTF-8 字节数限制为 1..255；`http` 的 `username` 禁止 `:`。都加入 T-15。

#### P2-7 篡改检测的说法需要按"无密钥 digest"的真实边界改写
`_digest` 和 `_record_digest` 都是不带密钥的 SHA-256。同 UID 的写入方可以把落地节点的 `dialer-proxy` 改指向另一个合法根节点（`endpoints` 不变），也可以把落地改成根节点并同步写入 `endpoints`，然后重算 digest，`_check_policy` 都会通过。
**建议**：T9 改成"`_check_policy` 保证 `endpoints` 恰好等于规范配置的根集合；链结构的真实性由票据目录私有权限保证（与现有威胁模型一致）"。T-19 的篡改用例拆成两类："改配置不改 digest → `_INTEGRITY`"，以及"改配置并重算 digest → 只要违反规范性 / endpoints 一致性就是 `_INVALID_RECORD`"。还应加入以下篡改用例：`dialer-proxy` 改为 `PROXY`/`DIRECT`、让中转节点进入 `PROXY` 组、给落地追加 `endpoints`。

#### P2-8 混合独立节点和链式节点时，"默认第一项即为落地出口"不成立
`exit_names` 保持原始顺序。如果独立根节点 C 写在落地节点之前，Debian 默认会走 C（单跳），而不是用户以为的落地。T7 的表述有误导性。
**建议**：二选一并写进方案：(a) 链式出口排在独立出口之前（确定性排序，不影响幂等）；(b) 保持原序，同时把 T7 改为"默认出口为 YAML 中第一个出口节点"，在 VPN_CONFIG.md 提示用户调整顺序。新增用例断言 `PROXY` 列表的顺序。

#### P2-9 节点名参与解析后，Psych 和 `safe_yaml.py` 的纯量差异开始影响结果
实测（`safe_yaml.py`）：
- `name: HK: 01` 和 `dialer-proxy: a: b` 被接受为字符串，Psych 会报错；
- `name: it's` 被 `safe_yaml` 拒绝，Psych 接受；
- `name: y`/`n` 被 `safe_yaml` 拒绝，Psych 当作字符串。
**建议**：本方案不修改 `safe_yaml.py`（不在受影响清单里），所以要把这些情况写入 VPN_CONFIG.md 的"节点名请加引号"建议，并在 T-20 加入差异用例，断言两端**都拒绝或都接受**。如果做不到，就把它们登记为已知差异。另外要注意：`tests/test_vpn_config.py` 的 Psych 用例都是 `skipUnless(/usr/bin/ruby)`，T-20 的"一致性"在没有 Ruby 的 CI 上不会真正执行，应提供一份固定的 Psych 期望输出（JSON 金样本）供 Windows/Linux 对比。

#### P2-10 缺少生成配置被真实 Mihomo 接受的验证
方案对 Mihomo 语义的所有断言都来自阅读源码。
**建议**：T-21 加一个可选（有二进制才运行）的冒烟测试：用钉住的 Mihomo v1.19.34 对 T-01..T-07 生成的配置执行 `mihomo -t -d <tmp> -f config.yaml`。macOS 侧的 `verge-mihomo` 手工验证一次，并记录在审查附录里。

### Nit

- **N-1** `_CHAIN_PLAINTEXT_HOP_WARNING` 和中文翻译只提到"凭据"。未启用 TLS 时，目标域名（CONNECT 主机 / SOCKS 域名）和非 TLS 应用的载荷也会以明文暴露在中转到落地这一段。建议改为"凭据与访问目标"。
- **N-2** `_RESERVED_OUTBOUNDS` 补上 `global`（Mihomo 内置组）。同时写明：保留名检查用小写比较，先于原始名查找，因此用户把节点命名为 `Direct` 并引用它会被拒绝（有意的保守行为）。
- **N-3** §2.2 写明 `dialer-proxy` **只**按原始 `name` 解析，不回退到生成名 `proxy-<k>`。补用例：用户把节点 1 命名为 `proxy-2`，节点 3 引用 `proxy-2`，结果应输出 `proxy-1`。
- **N-4** `ENTRY_TYPES` 这个名字容易误读（这些类型也可以做中间节点或落地），建议改为 `ENCRYPTED_TYPES`。`_node` 的报错文案 `'supported types are tuic, vless, trojan, ss and hysteria2'`（`vpn_config.py:341`）要同步更新，仍保持固定文本。
- **N-5** `dialer-proxy: ""`、`null`、全空白、非字符串都应该是固定报错，加入 T-08。有些导出工具会写 `dialer-proxy: ""`，可以考虑在 VPN_CONFIG.md 提示删除这个键。
- **N-6** `relay` 检查：`group.get('type')` 不是 `str` 时要显式给出固定报错，不要依赖 `.lower()` 抛异常后落到通用兜底。
- **N-7** `store_saved` 会把告警清空（`vpn_store.py:592`），因此从已有 VM 复用的明文跳配置再绑定时，不会再次提示明文告警（`debian_registry.py:234` 的确认依赖 `normalization_required`）。建议在方案中显式接受这一点，或在 UI 层另作提示。
- **N-8** §2.1 末尾关于 `skip-cert-verify` 的注释前后矛盾，改成一条规则："`tls: False` ⇒ 输出只含 `tls: False`；`tls: True` ⇒ 输出 `skip-cert-verify: False`（`http` 另加 `sni`）"。
- **N-9** `API_CONTRACT.md`/`VPN_CONFIG.md` 要写明 `summary.endpoint_count` 现在**只计根入口端点**，UI 的"N 个节点 / M 个端点"含义随之变化。`debian.js:964` 的提示文案也要同步。
- **N-10** 回滚策略补充具体后果：
  - Debian 的 `read_vpn_bundle`（`debian_registry.py:187-213`）不复验，链式 VM 回滚后仍能启动，围栏仍只放根入口；
  - macOS `preinstall_runtime._private_config` 会因 `VPNConfigurationError` 失败；
  - `store_saved` 复用会失败。
  请分别写明错误码和用户指引。

---

## 3. 测试矩阵补齐建议（在 T-01..T-21 基础上新增）

| 编号 | 用例 | 预期 | 对应问题 |
|---|---|---|---|
| T-22 | 落地节点与某根节点 `(ip,port)` 相同 | 拒绝 | P2-1 |
| T-23 | 图错误（环路 / 悬空引用 / 超深 / 明文当上游）配合 resolver Mock | 拒绝且 resolver 未被调用 | P2-2 |
| T-24 | `socks5 udp: true`（含 `tls: true`） | 拒绝；省略时输出 `udp: False` | P1-1 |
| T-25 | 出口为 `http` 时生成的 `rules` 含 UDP 兜底 `REJECT`；纯加密 `udp:true` 的存量配置 `rules` 不变 | 符合约定 | P1-2 |
| T-26 | v1.7.11 全部现有 fixture 的 `private_json`/`endpoints`/`summary` 金样本 | 逐字节一致 | P1-3 |
| T-27 | 非链式 YAML 含重名节点 / `proxy-groups` 含非 dict 元素 | 按方案选定的策略断言（并登记为行为变更） | P1-3 |
| T-28 | `ss udp:true` 落地经 `ss udp:false` 入口；`hysteria2` 落地经 `vless` 入口（`vless` 的上游 `udp:false`） | 前者拒绝；后者按 P2-5 的规则断言 | P2-5 |
| T-29 | `socks5` 用户名或密码为 256 字节；`http` 用户名含 `:` | 拒绝 | P2-6 |
| T-30 | 篡改并重算 digest：`dialer-proxy`→`PROXY`/`DIRECT`；中转节点进入 `PROXY` 组；落地改成根节点但 `endpoints` 不变 | `_INVALID_RECORD` | P2-7 |
| T-31 | 独立节点 C 写在链式落地之前 | `PROXY` 顺序符合方案约定 | P2-8 |
| T-32 | `HK: 01`、`it's`、`y` 作为节点名或引用 | 双平台结果一致或登记为已知差异 | P2-9 |
| T-33 | （可选）钉住的 Mihomo 执行 `-t` 检查生成配置 | 通过 | P2-10 |
| T-34 | 用户把节点命名为 `proxy-2`，另一节点引用它 | 按原始名映射 | N-3 |
| T-35 | `dialer-proxy` 为 `""`、`null`、非字符串、`GLOBAL`、`REJECT-DROP` | 拒绝，固定文案 | N-2/N-5 |
| T-36 | fields 模式（非 YAML）的链式提交，以及被引用节点缺少 `name` | 前者通过；后者以悬空引用拒绝 | 覆盖缺口 |
| T-37 | 16 个节点组成的森林（多棵树、最深 4 层）；`MAX_NODES` 边界 | 通过 | 覆盖缺口 |
| T-38 | `preinstall.js`：`summary.protocols` 含 `socks5`/`http` 时通过，含未知协议仍拒绝；单节点表单下拉仍是 5 种 | 符合 | 前端契约 |

---

## 4. 进入 Step 3 实现的前置条件

1. 方案升级到 v1.1，逐条处理 P1-1 ~ P1-3（采纳或给出书面理由）。
2. P2-1、P2-2、P2-4、P2-5、P2-6 写进 §2/§3 的硬不变量，并在 §5 补上对应用例。
3. §4 增加"有意修改的既有测试与模板"清单（P1-3）。
4. `packet_policy.py` 和 `debian_policy.py` 保持不变（本审查同意：只靠收紧 `endpoints` 就足以实现围栏语义，不需要改这两个文件）。
