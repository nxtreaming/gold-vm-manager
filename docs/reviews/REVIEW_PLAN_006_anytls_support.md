# REVIEW_PLAN_006: AnyTLS 代理协议安全导入支持方案 — 独立只读审查

- **被审方案**：`docs/plans/PLAN_006_anytls_support.md` v1.0
- **审查日期**：2026-12-09
- **审查方式**：只读。逐项对照仓库现行源码；未修改任何生产代码、测试或方案文件，仅新增本报告。
- **基线核对**：`packet_policy.py` 实测 SHA-256 为 `3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`，与方案声明及 `tests/test_windows_merge_security.py:45` 一致。

## 审查结论：**APPROVE WITH REVISIONS**

方案的整体设计是对的：只靠白名单放行字段、根入口只注册 TCP 端点、复用既有 DAG/同址/票据复验逻辑、不动 `packet_policy.py` 和票据 schema。没有发现 P0。

有 2 条 P1 需要在进入实现前改进方案（一条是 UDP 回落 `DIRECT` 的覆盖缺口，一条是 Mihomo 兼容性证据不足），另有 7 条 P2 和 6 条 Nit。P1 修订后可直接实现，不需要再做一轮完整审查，抽查修订点即可。

| 级别 | 数量 |
|---|---|
| P0 | 0 |
| P1 | 2 |
| P2 | 7 |
| Nit | 6 |

### 审查的局限（请先读）

1. **本次没有运行任何测试。** 审查环境里 `/usr/bin/python3` 因缺少开发者工具无法启动，也没有 `node`。所有关于 Python/JS 行为的结论都来自读代码；只有 Ruby/Psych 的整数解析是实测的（见 P2-3）。
2. **Mihomo 源码未能核对。** 访问 GitHub 被沙箱拒绝。凡涉及 Mihomo 内部行为（AnyTLS 选项结构、UoT、会话池默认值）的判断都来自审查者的记忆，文中逐条标了「未核实」。这些点需要方案作者给出源码行号或实测证据，不能以本报告为准。

---

## 1. 已核对无问题的部分

| 维度 | 结论 | 依据 |
|---|---|---|
| 字段白名单 | 成立 | `_plan_chain` 在 `vpn_config.py:397` 用 `set(raw) - _OPTIONS[kind]` 拒绝未知键，早于任何 DNS。`tls`/`network`/`disable-sni`/`fingerprint`/`shadow-tls-opts`/`ech-opts`/`smux`/`tfo` 都不在方案的 `_OPTIONS['anytls']` 内。 |
| 危险键 | 成立 | `ca`/`ca-str`/`certificate`/`private-key` 另被 `_DANGEROUS_KEYS`（`vpn_config.py:212-219`）全局拦截。 |
| TLS 校验 | 成立 | `_tls`（`vpn_config.py:310-327`）强制 `skip-cert-verify` 为严格 `False`。`_node` 的 `else` 分支（`:495`）对 `anytls` 自然走 `_tls(raw, node, 'sni', default_name)`。 |
| 端点只注册 TCP | 成立 | `transports`（`:474`）对非 `tuic`/`hysteria2` 默认 `['tcp']`，只有 `ss` 会追加 UDP。 |
| 无 DNS 幂等 | 成立 | 规范化输出的键全部在白名单内，`server` 已是 IPv4，`dialer-proxy: proxy-N` 能按生成名重新解析到同一索引。`vpn_store._check_policy`（`:452-459`）按 JSON 字节比对，会通过。 |
| 票据存储 | 成立 | `vpn_store.py:28` 直接导入 `SUPPORTED_TYPES`，`_check_summary`（`:443-444`）自动接受 `anytls`。`_VERSION`、`_RECORD_KEYS`、`_SUMMARY_KEYS`、`_SAFE_WARNINGS` 都不用改。 |
| 协议排序 | 成立 | `ENCRYPTED_TYPES` 把 `anytls` 放首位后仍是字典序，满足 `tests/test_vpn_config.py:60` 的 `protocols == list(ENCRYPTED_TYPES)`。 |
| 前端拆离 | 方案描述准确 | `static/preinstall.js:89-92` 与 `static/debian.js:1283-1287` 现在把 `client-fingerprint` 和 `node.tls = true; node.network = 'tcp'` 写在同一个 `vless`/`trojan` 分支里，确实必须拆开。密码、`skip-cert-verify`、`sni` 的现有分支（`kind !== 'vless'`、非 `ss`）对 `anytls` 已经正确。 |
| 前端数组顺序 | 一致 | `PROTOCOLS` 末尾追加后，`SUMMARY_PROTOCOLS` 为 `[..., 'hysteria2', 'anytls', 'socks5', 'http']`，与方案 §4.2 登记的断言（`tests/test_preinstall_ui.js:1032`、`:1049`）一致。 |
| 报错不外泄 | 成立 | `manager.py:604-608` 把 `VPNConfigurationError` 统一替换成固定中文文案，改 `vpn_config.py:395` 的报错文本不影响 API 和前端。仓库里没有测试断言这段文本。 |
| 诊断脱敏 | 已覆盖 | `diagnostics.py:102` 的 `_PROXY_URI_RE` 已包含 `anytls://`。 |
| Debian 回滚行为 | 方案描述准确 | `debian_registry.read_vpn_bundle`（`:194-222`）只做结构检查，不重跑 `vpn_config`。 |

---

## 2. 发现

### P0

无。

### P1

#### P1-1 独立（非链式）`anytls` 节点设 `udp: false` 时，客机 UDP 会回落 `DIRECT`，方案 S3 没有覆盖

**现状**：`_guest_policy`（`vpn_config.py:566`）只在**链式出口**有 `udp is False` 时才追加 `MATCH,REJECT`。独立节点 `udp: false` 时规则只有 `['MATCH,PROXY']`。按 `REVIEW_PLAN_002` P1-2 已确认的 Mihomo 行为，UDP 流量遇到不支持 UDP 的出站会跳过该规则，全部跳过后落到 `DIRECT`。

**为什么对 AnyTLS 更要紧**：

- `PREINSTALL_RUNTIME.md`「First setup on Tart's normal network」写明 macOS Tart 首次设置期间没有围栏，客机直接走宿主网络。用户正是在这个阶段导入配置、打开 TUN、确认已连接。此时 QUIC、STUN 等 UDP 会经 `DIRECT` 以真实 IP 发出，只有 Mihomo 自身规则能拦。
- AnyTLS 的 UDP 依赖服务端支持 UoT，服务端不支持时用户会主动写 `udp: false`。方案自己的 T-02 全量样例用的就是 `udp: False`。
- 方案 S3 的表述「当链式 `anytls` 出口禁用 `udp` 时……防止回落 `DIRECT`」会让读者以为 UDP 回落已经处理完，实际独立节点这一半没有处理。

存量协议（`trojan`/`vless`/`ss` 独立节点 `udp: false`）有同样的行为，那是 PLAN_002 为了存量票据逐字节兼容有意保留的（`tests/test_vpn_config.py:1054` 的 T-25/T-26）。**AnyTLS 没有存量票据，不受这个约束。**

**修订建议**（二选一，需负责人决定，建议选 A）：

- **A（建议）**：把 `_guest_policy` 的条件扩成「任一链式出口 `udp is False`，**或**任一独立出口 `type == 'anytls'` 且 `udp is False`」时输出 `['MATCH,PROXY', 'MATCH,REJECT']`。不含 `anytls` 的配置输出逐字节不变，T-18 金样本不受影响。补测试：独立 `anytls(udp=False)` → 两条规则；独立 `anytls(udp=True)` → 一条；`trojan(udp=False)` 独立仍是一条。
- **B**：不改行为，但在 §3 威胁表和 `VPN_CONFIG.md` 里明确登记残余风险：「独立 `anytls` 节点 `udp: false` 时 UDP 回落 `DIRECT`；受保护启动后由宿主围栏丢弃，macOS 首次设置期间无围栏保护」，并把 S3 的措辞改准确。

#### P1-2 Mihomo 兼容性证据不足：实际钉住的 Linux v1.19.34 没有验证，UoT 这个关键假设没有运行时证据

**现状**：

- 方案只在开发机用 `verge-mihomo v1.19.33 darwin arm64` 跑了 `-t`。而 Debian VZ 和 Windows QEMU 实际下发的是 `debian_artifacts.py:100-116` 钉住的 `mihomo-linux-{arm64,amd64}-v1.19.34`，这个二进制没有任何验证。
- `-t` 只验证配置能解析，不验证行为。目标 4（「`anytls` + `udp: true` 通过 TCP+TLS 承载 UoT，可满足下游 `tuic`/`hysteria2`/`ss` UDP 需求」）是把 `'anytls'` 加进 `vpn_config.py:457` 停止列表的唯一依据，方案里既没有源码引用也没有实测。
- T-17 写的是「本地存在 `verge-mihomo` 时」才执行，不存在就跳过，等于验收可以在零 Mihomo 证据下通过。

**风险**：如果 UoT 假设在某个版本或经 `dialer-proxy` 时不成立，结果是下游 UDP 型节点连不上（功能故障，不是泄露）。但把未证实的假设写进 fail-closed 校验器，与本模块「不猜测跨版本语义」的原则（`vpn_config.py:182-183` 注释）不符。

**修订建议**：

1. 在方案里补充两个 tag（v1.19.33、v1.19.34）下 `adapter/outbound/anytls.go` 的选项结构体字段清单、UDP/UoT 实现位置和会话池默认值的源码行号引用，并确认两个 tag 之间这个文件没有影响本方案的差异。
2. T-17 增加一项：用**钉住的 Linux v1.19.34 二进制**（在 Debian 客机或同架构 Linux 环境里）对同一批规范化输出跑 `-t`。把「本地存在时」改成发布前必做，结果记入实现报告。
3. 对 UoT 至少做一次运行时冒烟（`hysteria2` 或 `ss(udp=true)` 经 `anytls(udp=true)` 链路能通 UDP）。**如果做不到，v1 就不要把 `anytls` 加进 UoT 停止列表**，改为直接拒绝「UDP 依赖型节点以 `anytls` 为上游」，等有证据再放开。T-10 相应调整。

---

### P2

#### P2-1 AnyTLS 的值校验放在 Phase 2，非法配置在被拒绝前仍会触发宿主 DNS 查询

方案 §2.2 把 `password`、三个会话池整数、`skip-cert-verify`、`sni`/`alpn`/`client-fingerprint` 的校验都放在 `_node` 里，位于 `_endpoint`（`vpn_config.py:471`）之后。于是 `server` 为域名且用户同意解析时，一个 `min-idle-session: 65` 或 `skip-cert-verify: true` 的节点会先解析域名再被拒绝；多节点时前面节点的域名也已经解析过。

这和存量协议的行为一致，不是回归。但 PLAN_002 已经为 `socks5`/`http` 建了 `_chain_only_static`（`:354-381`）这个先例，专门把静态校验提到 Phase 1。方案 S7 只承诺了「未知键与图错误」零 DNS，T-04/T-05 没有断言 resolver 未被调用。

**建议**：新增 `_anytls_static(raw)`，在 Phase 1 完成 `password`、三个整数、`skip-cert-verify` 的类型与范围校验；T-04、T-05 加上 `resolver=Mock(side_effect=AssertionError)` 并断言未调用。如果决定不做，就在 S7 里写明「值校验错误不保证零 DNS」。

#### P2-2 会话池参数的语义描述和下界可能与 Mihomo 实际行为不符（未核实）

以下来自审查者对 Mihomo/sing-anytls 客户端实现的记忆，**未能核对源码**，请作者按 P1-2 第 1 条一并核实：

- `idle-session-check-interval` 和 `idle-session-timeout` 小于等于 5 秒时，客户端会静默改用 30 秒。如果属实，方案允许的 `1..5` 是「接受但不生效」的值，表里的「原样输出」会误导用户。建议下界改成 `6`，或在 `VPN_CONFIG.md` 里写明。
- `min-idle-session` 的含义是空闲清理时**保留**至少 N 条空闲会话，不是**预开** N 条连接。如果属实，S2 里「在客机内预开海量 TLS 连接」的描述不准确，真实影响是空闲连接长期不释放。上界 64 本身合理，只需改措辞。

另外可以考虑：v1 是否真的需要这三个调优参数。不支持它们（走 Mihomo 默认值）能减少 3 个字段的审查面和约 1/4 的测试矩阵，机场下发的配置很少带这些键。这是取舍，不是缺陷。

#### P2-3 S6/T-13「双端解析结果完全一致」只对规范十进制整数成立

实测系统 Ruby/Psych（`YAML.safe_load`）：

| YAML 写法 | macOS Psych 结果 | Windows `safe_yaml.py`（读 `:183-192`） |
|---|---|---|
| `030` | `24`（八进制） | 拒绝 |
| `0x1E` | `30` | 拒绝 |
| `1_0` | `10` | 拒绝 |
| `1:30` | `5400`（六十进制） | 拒绝 |
| `0b11` | `3` | 当作字符串，随后被整数校验拒绝 |

所以 `idle-session-timeout: 030` 在 macOS 上被静默接受为 24 秒，在 Windows 上被拒绝。端口字段早就有同样的差异，这不是方案引入的，方向上也是 Windows 更严，没有安全后果。但方案新增了 3 个整数字段，又写了「完全一致」。

**建议**：S6 和 T-13 的措辞改成「对规范十进制整数一致」；T-13 增加上表几个写法的双端用例，把预期差异固定下来；`VPN_CONFIG.md` 提示整数写十进制、不带前导零。

#### P2-4 §6 回滚说明有一处不准确、两处遗漏

- **不准确**：§6.3 说 macOS Tart「运行时刷新/预检」会调用 `parse_submission` 复验，回滚后抛 `RuntimePreparationError`。实际 `_private_config` 只有两个调用点：`prepare_environment`（`preinstall_runtime.py:405`，新建环境时）和 `saved_private_config`（`:1001`，复用已有 VM 节点时）。每次启动走的 `validate_environment`（`:477` 起）只核对摘要和端点格式，不重新解析节点。所以回滚后已建好的 AnyTLS Tart VM **仍能正常受保护启动**，受影响的只是「复用该 VM 节点」和新建。方案把影响写重了，恢复指引（「改用其他协议重新导入」）也会误导用户去做不必要的操作。
- **遗漏 1**：回滚时处于进行中的一键预装任务。已被任务认领的 AnyTLS 票据在 `oneclick.py:1214`、`:1263` 的 `load_configuration` 会得到 `_INVALID_RECORD`。需要写明这类任务的表现和处理方式（重新校验一份非 AnyTLS 配置后继续，或放弃任务）。
- **遗漏 2**：回滚时未认领的 AnyTLS 票据（一小时内）会校验失败，随后被 `purge` 清理。无害，写一句即可。

#### P2-5 AnyTLS 自签证书场景会被全部拒绝，方案和文档没有提示

AnyTLS 服务端（包括参考实现）常见的部署方式是自签证书，机场下发的配置里 `skip-cert-verify: true` 很普遍。方案同时拒绝 `skip-cert-verify: true` 和 `fingerprint`（证书指纹钉扎），这类节点会全部导入失败。拒绝本身是对的，但用户只会看到通用的校验失败文案。

**建议**：在 `VPN_CONFIG.md` 的 `anytls` 行和 `examples/vpn/clash.yaml` 的注释里写明「服务端需要有与 `sni` 匹配的受信任证书；不支持自签证书和关闭校验」。可在非目标里登记：`fingerprint`（SHA-256 证书钉扎）比 `skip-cert-verify` 安全，可作为后续单独审查的候选。

同理，T-01 省略 `sni` 时 `sni` 取 IP 字面量，要求证书带 IP SAN，实际基本连不上。模板块应保留 `sni:` 行（T-14 的预期已隐含这一点，建议明说）。

#### P2-6 测试登记有遗漏

- **`static/debian.js` 没有现成的表单测试夹具**。`tests/test_debian_ui_regressions.js` 里搜不到协议下拉、`fpSel` 或提交载荷相关的用例。T-16 要求验证显隐和提交载荷，需要新建夹具或把 `buildSubmission` 抽成可测函数。方案应写明采用哪种做法；如果抽函数，这是对生产代码结构的额外改动，要进 §4.1。
- **T-12 的篡改用例太笼统**。建议列出 AnyTLS 专属的几种，并区分两类结果（沿用 `REVIEW_PLAN_002` P2-7 的做法）：
  - 改配置不改 digest → `_INTEGRITY`；
  - 改配置并重算 digest → `_INVALID_RECORD`，至少包括：给 `anytls` 根节点追加 `('udp', ip, port)` 端点；把 `min-idle-session` 改成 `65`；把 `skip-cert-verify` 改成 `true`；加入 `tls: true`；把 `summary.protocols` 里的 `anytls` 改成未知协议名。
- **T-11 只有一种同址组合**。建议补齐：链式 `anytls` 与根 `tuic`（UDP）同 `(ip, port)` → 拒绝（`root_addrs & chained_addrs` 不区分传输层，`vpn_config.py:666`）；根 `anytls` 与链式 `hysteria2` 同址 → 拒绝；两个根节点 `anytls` + `tuic` 同址 → 通过，`endpoints` 同时含 TCP 和 UDP。
- **`test_alpn_and_browser_fingerprints_are_typed`**（`tests/test_vpn_config.py:223`）建议也纳入 `anytls`，目前只在 T-05 里顺带覆盖。

#### P2-7 发布物与文档同步有遗漏

- `README.md:87` 和 `README.en.md:87` 链接的是发布页的 `clash.template.yaml`（v1.7.15 资产）。仓库模板加了 AnyTLS 块后，发布资产要在下个版本同步更新，否则「在界面下载的模板」和「README 链接的模板」内容不一致。建议写进 §4.1 或发布清单。
- `static/debian.js:1048` 的提示文案已登记；`ONE_CLICK_PREINSTALL.md`、`DEVELOPMENT_HANDOFF.md` 目前不列举协议，确认不用改，建议在 §4.1 的「确认无需改动」里补上这两个文件，以免实现时再查一遍。

---

### Nit

- **N-1**：`_text`（`vpn_config.py:237-240`）本身只检查类型和长度，「无控制字符」是 `_bounded_tree`（`:134`）保证的。方案字段表把两者合写成 `_text` 的行为，建议分开写，免得实现者以为 `_text` 需要改。
- **N-2**：`static/debian.js` 的手工表单没有 ALPN 输入框，S5 里「以及可选 `alpn`」只对 `preinstall.js` 成立。
- **N-3**：`static/preinstall.js:263` 的显示名是 `p.toUpperCase()`，`anytls` 会变成 `ANYTLS`。方案已说要显示 `AnyTLS`，实现时需要加显式映射，建议 T-15 断言这个文本。
- **N-4**：`ENCRYPTED_TYPES` 必须保持字典序（`tests/test_vpn_config.py:60` 依赖）。建议在定义处加一行注释，方案里也提一句。
- **N-5**：方案头部写了开发者本机 worktree 的绝对路径（含用户名）。它对审查和实现没有用处，建议从入库文档里去掉。
- **N-6**：`vpn_config.py:395` 的报错文案建议按现有顺序追加为「tuic, vless, trojan, ss, hysteria2, anytls, and chained socks5 or http」，与前端 `PROTOCOLS` 顺序保持一致。

---

## 3. 按任务书维度的小结

| 维度 | 结论 |
|---|---|
| 1. `vpn_config.py`：白名单、边界值、错误处理、DNS 顺序、幂等 | 白名单和幂等成立。DNS 顺序有 P2-1；UoT 停止列表的依据不足（P1-2）；`MATCH,REJECT` 兜底不覆盖独立节点（P1-1）。 |
| 2. 票据、围栏、Mihomo 版本 | `vpn_store.py` 无需改动，复验与篡改检测对 `anytls` 自动生效；围栏只放行 TCP，`packet_policy.py` 不变。v1.19.34 Linux 未验证（P1-2）。 |
| 3. 前后端一致性、模板、测试登记、跨平台 YAML | 拆离方案正确，数组顺序与登记的断言一致。测试登记遗漏见 P2-6，跨平台整数差异见 P2-3，发布资产见 P2-7。 |
| 4. 未覆盖的安全风险 | TLS 校验无绕过；未审核扩展字段全部被白名单拒绝；凭据和节点名不外泄；链式同址检查沿用且有效。缺口是 P1-1（UDP 回落）、P2-2（会话池语义）、P2-4（回滚说明）。 |

## 4. 进入实现前需要完成的修订

1. **P1-1**：负责人在 A/B 之间做决定，方案相应修改 §2.2 Phase 3、S3 和测试矩阵。
2. **P1-2**：补 Mihomo 源码引用；T-17 加入钉住的 Linux v1.19.34；UoT 给出运行时证据，否则 v1 不放开 `anytls` 作为 UDP 上游。
3. P2 各项建议在同一次修订里处理；P2-1、P2-2 如果决定不改，请在方案里写明理由。
