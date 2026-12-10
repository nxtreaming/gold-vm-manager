# REVIEW_CODE_006: AnyTLS 代理协议支持（`fabfbec..0c5326a`）— 独立代码与安全审查

- **被审对象**：`feat/anytls-support`，提交 `0c5326a`（`feat(vpn): implement PLAN_006 v1.1 AnyTLS protocol support`）
- **对照基线**：`docs/plans/PLAN_006_anytls_support.md` v1.1、`docs/reviews/REVIEW_PLAN_006_anytls_support.md`
- **审查日期**：2026-12-09
- **审查方式**：只读。只新增本报告，未改动任何生产代码、测试或方案文件。

## 结论：**PASS WITH REVISIONS**

实现与 PLAN_006 v1.1 逐条对得上，没有发现 P0 / P1 级的代码或安全缺陷。`vpn_config.py` 的白名单、Phase 1 零 DNS 静态校验、UDP 回落兜底、保守 UoT 拒绝、同址检查和幂等性都按方案落地，`packet_policy.py` 的 SHA-256 与基线一致。

需要在合并 / 发版前处理的是 1 条 CR-M（P1-2 的 Mihomo 实测证据没有入库，T-17 可以整条跳过）和 6 条 CR-L（测试断言偏弱、几处边界没有固定）。另有 5 条 Nit。

| 级别 | 数量 |
|---|---|
| P0 / CR-H | 0 |
| P1 | 0 |
| P2 / CR-M | 1 |
| CR-L | 6 |
| Nit | 5 |

### 审查的局限（请先读）

这四条直接影响本结论的可信范围：

1. **没有运行任何 Python 或 JS 测试。** 审查环境里 `/usr/bin/python3` 因缺少开发者工具无法启动，也没有 `node`。T-19（全量套件）没有得到独立验证，所有关于测试「会通过」的判断都来自读代码。
2. **没有 `git diff`。** 工作区不含 `.git`，无法执行 `git diff fabfbec..HEAD`。本次审查的是 `0c5326a` 的文件快照，改动范围以 `.gvm/history.txt` 里该提交的 10 个文件清单为准。因此无法逐行确认「既有测试没有被削弱」和「存量协议输出逐字节不变」，只能从现有代码和金样本推断。
3. **Mihomo 上游源码没有核对。** 访问 `raw.githubusercontent.com` 被沙箱拒绝。方案头部关于 `AnyTLSOption` 字段、`<= 5s` 回退 30s、`minIdleSession` 语义、两个 tag 零差异的陈述均未独立核实。
4. **商业闭源词核查（T-20 后半）没有做**，仓库快照里没有对应的词表或脚本。

实际执行过的只有两项：`shasum -a 256 packet_policy.py`，以及用 `vpn_config.py` 内嵌的 Ruby/Psych 脚本原样解析模板 AnyTLS 块和一组整数写法（结果见 CR-L4）。

---

## 1. Plan v1.1 修订项与实现一致性

| 修订项 | 结论 | 依据 |
|---|---|---|
| **P1-1** 独立与链式 `anytls(udp=False)` → `['MATCH,PROXY', 'MATCH,REJECT']`，存量非链式保持单条 | 已落地 | `vpn_config.py:604-608`：`(not node['udp']) and ('dialer-proxy' in node or node['type'] == 'anytls')`，只遍历出口节点。独立 `trojan`/`ss(udp=False)` 不满足任一条件，仍是 `['MATCH,PROXY']`。测试：`test_t02_*`（`:1226`、`:1230-1231`）、`test_t08_t09_*`、`test_vpn_store.py:819`。 |
| **P1-2** 保守拒绝 UDP 依赖型下游以 `anytls` 为上游 | 代码已落地；**证据未入库（CR-M1）** | `vpn_config.py:483-493`：`anytls` 检查排在 `udps[curr]` 检查之前，且 `anytls` 没有加入 `('vless', 'trojan')` 停止列表。固定报错文本与方案一致。边界行为见 CR-L2。 |
| **P2-1** `_anytls_static` 在 Phase 1 零 DNS 静态校验 | 已落地 | `vpn_config.py:387-410` 定义，`:436-437` 在 `_plan_chain` 的首轮循环内调用，早于任何 `_endpoint`。Phase 2（`:588-591`）直接取用 Phase 1 的返回值，不再二次读取 `raw`。`server`/`port` 仍在 Phase 2，与方案字段表一致。 |
| **P2-2** 会话池 `6..3600` / `0..64` | 已落地 | `vpn_config.py:405-409`，`_integer` 用 `type(value) is not int` 排除 bool。省略时不输出。`VPN_CONFIG.md:39` 已写明边界和「retained idle sessions」语义。 |
| **P2-3** 跨平台整数措辞与 T-13 | 已落地（Windows 侧）；macOS 侧没有固定（CR-L4） | `VPN_CONFIG.md:48` 有十进制提示；`test_t13_*` 固定了 Windows 拒绝 5 种写法。 |
| **P2-4** 回滚说明 | 仅文档 | 方案 §6 已改写，不涉及代码。 |
| **P2-5** 自签证书提示、模板保留 `sni` | 已落地 | `examples/vpn/clash.yaml:69-75`（注释 + `sni: vpn.example.com` + `skip-cert-verify: false`），`VPN_CONFIG.md:39`。 |
| **P2-6** 测试登记 | 基本落地 | T-11 三种组合、T-12 五种篡改（另加 `rules` 篡改）、T-16 用既有 `createFakeDomHarness` 驱动真实弹窗、`test_alpn_and_browser_fingerprints_are_typed` 纳入 `anytls`。不足见 CR-L1、CR-L3、CR-L5。 |
| **P2-7** 发布物与文档同步 | 代码侧无遗漏；发版动作待办 | `vpn_store.py`、`safe_yaml.py`、`packet_policy.py`、`debian_policy.py`、`provisioning.py` 都不在提交文件清单内。`clash.template.yaml` 发布资产同步是发版清单事项，尚未发生。 |
| **N-1** `_text` / `_bounded_tree` 分工 | 一致 | `_text`（`:238-241`）未改动；控制字符仍由 `_bounded_tree`（`:135`）拦截，早于 `_plan_chain`。 |
| **N-2** `debian.js` 无 ALPN 控件 | 一致 | `static/debian.js:1289-1291` 只发 `client-fingerprint`。 |
| **N-3** 显示名 `AnyTLS` | 已落地 | `static/preinstall.js:265`、`static/debian.js:1061`；T-15、T-16 均断言文本。 |
| **N-4** 字典序注释 | 已落地 | `vpn_config.py:22`。 |
| **N-5** 去掉本机绝对路径 | 已落地 | 方案头部只写「独立 worktree 隔离开发」。 |
| **N-6** 报错文案顺序 | 已落地 | `vpn_config.py:425`。 |

---

## 2. 代码安全与边界核查（`vpn_config.py` / `vpn_store.py` / `packet_policy.py`）

| 检查点 | 结论 | 说明 |
|---|---|---|
| 类型混淆 / bool 当 int | 无问题 | `_integer`、`_boolean`、`_text` 全部用 `type(x) is ...`。`True`/`False` 不会被当成 `1`/`0`；`'30'`、`None` 被拒。`float` 在 `_bounded_tree`（`:141`）就被拒。 |
| 控制字符 / 超长 | 无问题 | `password`、`sni`、`alpn` 项、`name`、`dialer-proxy` 都先过 `_bounded_tree`。密码不 trim。 |
| TLS / SNI | 无问题 | `skip-cert-verify` 只接受严格 `False`，Phase 1 和 Phase 2（`_tls` `:312`）各查一次。`disable-sni`、`fingerprint`、`tls`、`network` 不在 `_OPTIONS['anytls']`，在 `:427` 被拒；`ca` 等另由 `_reject_directives` 拦截。显式 `sni: null` / `''` 在 Phase 1 被拒。 |
| `_anytls_static` 与 `_tls` 一致性 | 当前一致 | ALPN 正则、指纹集合、SNI 规则逐字相同。两处各自独立执行，任一处放宽，另一处仍会拦截，所以方向上是安全的；重复带来的维护风险见 N-1。 |
| `client-fingerprint` 非字符串 | 无问题 | `x not in (tuple)` 用 `==` 比较，不要求可哈希，传 `list`/`dict` 不会抛出非预期异常；即便抛出也会被 `parse_submission` 的兜底转成固定文本。 |
| 端点只注册 TCP | 无问题 | `:508` 对 `anytls` 得到 `['tcp']`，只有 `ss` 分支会追加 UDP。 |
| 链式 DAG / 环 / 链长 / 保留名 | 无问题 | 复用既有逻辑，`anytls` 属于 `ENCRYPTED_TYPES`，可作上游。 |
| 同址校验 | 无问题 | `root_addrs & chained_addrs`（`:708`）不区分传输层，未改动。 |
| UDP 回落 `DIRECT` | 已覆盖 | `anytls(udp=False)` 作出口（独立或链式）一律追加 `MATCH,REJECT`。作入口且有下游时它不是出口，UDP 走下游出口，不存在回落。 |
| 幂等性 | 成立 | 规范化输出的键（`name`/`type`/`server`/`port`/`udp`/`sni`/`skip-cert-verify`/`alpn`/`client-fingerprint`/`password`/三个会话池键/`dialer-proxy`）全部在 `_OPTIONS['anytls']` 内；`rules` 由同一条件重新推导。`vpn_store._check_policy`（`:452-459`）按 JSON 字节比对。 |
| 报错脱敏 | 无问题 | 新增报错都是常量字符串，不插值密码、SNI、IP 或节点名。 |
| `vpn_store.py` 交互 | 无需改动，成立 | `:28` 导入 `SUPPORTED_TYPES`，`_check_summary`（`:444`）自动接受 `anytls`。票据版本、`_RECORD_KEYS`、`_SUMMARY_KEYS`、`_SAFE_WARNINGS` 未变。 |
| `packet_policy.py` 零改动 | **已实测** | SHA-256 = `3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`，与方案和 `tests/test_windows_merge_security.py:45` 一致。 |
| 其他模块的协议清单 | 无遗漏 | 全仓搜索 `hysteria2` / `SUPPORTED_TYPES`，除 `vpn_config.py`、`vpn_store.py`、两个前端和文档外没有其他硬编码协议集合；`diagnostics.py:102` 已含 `anytls://` 脱敏。 |

---

## 3. 前端与跨平台契约

| 文件 | 结论 | 说明 |
|---|---|---|
| `static/preinstall.js` | 符合 | `PROTOCOLS` 末尾追加（`:10`）；`tls`/`network` 只留在 `vless`/`trojan` 分支（`:89-91`），`client-fingerprint` 拆到独立分支（`:92-94`）；`visibility()` 的 `fingerprint` 纳入 `anytls`（`:360`）。`anytls` 不会带出 `uuid`/`cipher`/`tls`/`network`。 |
| `static/debian.js` | 符合 | 提示文案（`:1048`）、下拉（`:1061`）、`syncProtocolFields`（`:1153-1160`）、`buildSubmission`（`:1285-1291`）四处都已改。 |
| `examples/vpn/clash.yaml` | 符合 | AnyTLS 块位置、注释格式、`proxies: []` 默认零节点都正确。**已实测**：原模板经内嵌 Ruby 脚本得到 `{"proxies":[]}`；按文档取消注释后得到 6 个键的 `anytls` 节点，键全部在白名单内。 |
| `VPN_CONFIG.md` | 符合 | `endpoints` 说明、协议表、UDP 兼容性、`MATCH,REJECT` 说明都已更新。措辞问题见 CR-L2、N-3。 |
| `API_CONTRACT.md` | 符合 | `:54` 的 `summary.protocols` 列表已含 `anytls`。 |
| `safe_yaml.py` | 未改动，兼容 | AnyTLS 用到的标量（十进制整数、`true`/`false`、双引号字符串、块序列）都在既有词法范围内。 |

---

## 4. 测试覆盖对照（T-01..T-20）

| 编号 | 位置 | 评价 |
|---|---|---|
| T-01 | `test_vpn_config.py:1189` | 充分。整节点 `assertEqual`，含幂等复验。 |
| T-02 | `:1208` | 充分。含 P1-1 两个对照。 |
| T-03 | `:1237` | 充分。 |
| T-04 / T-05 / T-06 | `:1247` | 覆盖齐全，断言偏粗（CR-L1）。 |
| T-07 | `:1287` | 充分。 |
| T-08 / T-09 | `:1306` | 充分。缺中转形态（CR-L3）。 |
| T-10 | `:1337` | 5 个用例齐全，只断言异常类型（CR-L1）；边界未固定（CR-L2）。 |
| T-11 | `:1358` | 三种组合齐全，只断言异常类型（CR-L1）。 |
| T-12 | `test_vpn_store.py:801` | 充分。`_INTEGRITY` / `_INVALID_RECORD` 精确断言，比方案多一条 `rules` 篡改。 |
| T-13 | `test_vpn_config.py:1379` | Windows 侧充分；macOS 侧非规范整数未固定（CR-L4）。 |
| T-14 | `:537-565` | 充分（无 Ruby 时跳过，属既有约定）。 |
| T-15 | `test_preinstall_ui.js:1103` | 纯函数载荷和显隐有断言；手工表单未经控制器提交（CR-L5）。 |
| T-16 | `test_debian_ui_regressions.js:422` | 充分。真实弹窗、整载荷 `deepEqual`。 |
| T-17 | `test_vpn_config.py:1423` | 可整条跳过，无入库证据（CR-M1）。 |
| T-18 | 既有 `:1059`、`test_vpn_store.py:709-742` | 只有 `trojan` + `ss` 一份字节金样本（CR-L6）。 |
| T-19 | — | **未独立验证**（见局限 1）。 |
| T-20 | — | SHA-256 已实测一致；闭源词核查未做（见局限 4）。 |

没有发现假测试（恒真断言、被跳过后仍计为通过的断言、与被测代码无关的断言）。有意修改的既有测试与方案 §4.2 的登记一致。

---

## 5. 发现

### P0 / CR-H

无。

### P1

无。

### P2 / CR-M

#### CR-M1 P1-2 要求的 Mihomo 实测证据没有入库，T-17 可以在零证据下通过

- **位置**：`tests/test_vpn_config.py:1423-1448`；方案 T-17。
- **现状**：T-17 只查找 `/Applications/Clash Verge.app/.../verge-mihomo` 和 `/usr/local/bin/mihomo`，都不存在就 `skipTest`。方案审查 P1-2 第 2 条要求「用钉住的 Linux v1.19.34 二进制跑 `-t`，改为发布前必做，结果记入实现报告」。方案 v1.1 头部只给出了 Linux 二进制的符号表证据和 macOS v1.19.33 的 `-t` 结果；仓库里没有实现报告，也没有任何 Linux v1.19.34 `-t` 的运行记录。
- **影响**：Debian VZ 和 Windows QEMU 实际下发的是 Linux v1.19.34。如果该版本对某个规范化输出键（例如三个会话池键）解析失败，客机内 Mihomo 起不来，用户在受保护启动后没有网络。这是功能故障，不是泄露，所以定为 CR-M 而不是 P1。
- **建议**：发版前在 Linux（arm64 或 amd64）上用钉住的 v1.19.34 对 T-17 的四份配置各跑一次 `-t`，把版本号、命令和返回码写进实现报告并入库。可以让 T-17 额外识别一个环境变量指向的 Mihomo 路径，便于在 CI 或客机里复用同一条测试。

### CR-L

#### CR-L1 T-04/05/06、T-10、T-11 只断言异常类型，不断言拒绝原因

- **位置**：`tests/test_vpn_config.py:1280-1285`、`:1353-1356`、`:1360-1371`。
- **现状**：
  - T-10 第 4 个用例 `anytls(udp=False) -> hysteria2` 即使删掉新增的 AnyTLS 规则，也会被既有的「上游需启用 UDP」规则拒绝，对新规则没有区分度。
  - T-04/05/06 把约 60 个用例放进一个循环，`never.assert_not_called()` 只在循环结束后执行一次。未在 Phase 1 被拒的用例会进入 `_endpoint`，Mock 抛出的 `AssertionError` 被转成 `VPNConfigurationError`，该 `subTest` 仍然通过，只有最后那一行失败，且看不出是哪个用例。
  - `1.5`（被 `_bounded_tree` 拒）和 `ca`（被 `_reject_directives` 拒）没有走到 `_anytls_static`，结果正确，但测的不是它声称的那一层。
- **影响**：不会漏掉真实回归（最后的 `assert_not_called` 和其余用例能兜住），但回归时定位成本高，个别用例名不副实。
- **建议**：T-10 断言报错包含 `'AnyTLS as a dialer-proxy upstream'`；T-11 断言包含 `'must not share an endpoint'`；T-04/05/06 在每个 `subTest` 内 `never.reset_mock()` 后单独断言未调用，并按层断言固定文本（`'Proxy integer option is invalid'`、`'Insecure TLS'`、`'Unsupported proxy options'` 等）。

#### CR-L2 P1-2 的边界 `anytls -> vless/trojan(udp=True) -> hysteria2` 被接受，方案措辞有歧义，没有测试固定

- **位置**：`vpn_config.py:486-493`；方案目标 5、非目标第 5 条；`VPN_CONFIG.md:48`。
- **现状**：向上追溯时遇到 `vless`/`trojan` 就 `break`，不会再看更上游。所以 `anytls -> vless(udp=True) -> hysteria2` 通过，而 `vless -> anytls -> hysteria2` 被拒（T-10 第 5 例）。这与方案 §2.2 状态机逐行一致，技术上也安全：UDP 由 `vless` 封装进 TCP，`anytls` 只承载 TCP，不依赖 AnyTLS 的 UoT。但方案目标 5 写的是「以 `anytls` 作为**任意** `dialer-proxy` 上游」，容易读成「链上任何位置」。
- 同类的另一点：`ss` 的 `udp` 默认是 `True`，所以 `anytls -> ss`（不写 `udp`）会被拒，用户必须显式写 `udp: false`。API 层把报错统一成通用文案，用户看不到原因。T-10 只测了显式 `udp=True`。
- **建议**：由负责人确认「间接上游、中间隔着 `vless`/`trojan`」是否允许。确认允许的话，加一条通过用例固定它，并把 `VPN_CONFIG.md` 改成「不能把 `anytls` 作为承载其 UDP 的上游；经 `vless`/`trojan` 隔开时允许」；同时补一条「`anytls -> ss`（省略 `udp`）被拒」的用例，并在文档里提示 `ss` 挂在 `anytls` 后需写 `udp: false`。

#### CR-L3 AnyTLS 作中转、`anytls -> anytls`、链式形态幂等、P1-1 混合出口没有测试

- **位置**：`tests/test_vpn_config.py:1306-1335`。
- **现状**：方案目标 1 列了「入口、中转、出口」三种形态，§2.3 要求对三种形态都验证幂等。现有用例只有两节点链；`trojan -> anytls -> socks5`、`anytls -> anytls` 没有出现。链式幂等只通过 `test_vpn_store.py` 的 `anytls -> socks5` 间接覆盖。P1-1 的两种组合也没有固定：独立 `anytls(udp=False)` + 独立 `trojan(udp=True)`（应为两条规则）；`anytls(udp=False)` 作入口 + `vless(udp=True)` 落地（应为一条规则）。
- **建议**：各补一条用例，链式用例末尾加 `fields(*res.private_config['proxies'])` 的字节级复验。

#### CR-L4 macOS 端对非规范整数的接受行为没有固定

- **位置**：`tests/test_vpn_config.py:1407-1421`。
- **实测**（`vpn_config.py` 内嵌 Ruby 脚本，系统 Ruby 2.6.10）：

  | 写法 | macOS 解析结果 | 对 `idle-session-timeout` | 对 `min-idle-session` |
  |---|---|---|---|
  | `030` | `24` | 接受 | 接受 |
  | `0x1E` | `30` | 接受 | 接受 |
  | `1_0` | `10` | 接受 | 接受 |
  | `+30` | `30` | 接受 | 接受 |
  | `006` | `6` | 接受 | 接受 |
  | `0b11` | `3` | 拒绝（`< 6`） | 接受 |
  | `0:6` | `360` | 接受 | 拒绝（`> 64`） |
  | `1:30` | `5400` | 拒绝（`> 3600`） | 拒绝 |

- **影响**：解析出的值仍在边界内，没有安全后果；方案 S6 和 `VPN_CONFIG.md` 已说明 Windows 更严。但 T-13 只固定了 Windows 侧，macOS 侧「静默换算后接受」的行为没有测试，将来换 Ruby 版本时变化不会被发现。
- **建议**：T-13 在有 Ruby 时加一组 macOS 断言，把上表固定下来（至少 `030 → 24` 和 `1:30` 被拒）。

#### CR-L5 T-15 没有让手工表单经控制器提交，显隐断言不全

- **位置**：`tests/test_preinstall_ui.js:1103-1157`。
- **现状**：`anytls` 的载荷只通过直接调用 `ui.fieldSubmission` 验证。随后的 `f.controller.validate()` 走的是 `yamlPath` 模式，请求体里没有 `anytls` 节点，也没有对请求体做断言。显隐只各抽了一个代表字段（没有查 `flow`、`relay`、`realityKey`、`shortId`、`down`、`obfs`、`obfsPassword`）。载荷用逐键断言而不是 `deepEqual`，多出字段不会被发现。
- **建议**：展开手工表单、选 `anytls`、填值后调用 `validate()`，对发往 `/api/preinstall/vpn/validate` 的 `submission.nodes[0]` 做 `deepEqual`（T-16 已经是这种写法）；补齐其余隐藏字段的断言。

#### CR-L6 T-18「存量逐字节一致」只有一份 `trojan` + `ss` 金样本

- **位置**：`tests/test_vpn_store.py:709-742`；`tests/test_vpn_config.py:1059-1066`。
- **现状**：方案 T-18 要求 5 种加密协议和链式 `socks5`/`http` 的 `private_json` / `endpoints` / `summary` 逐字节一致。现有硬编码字节金样本只覆盖 `trojan(udp=True)` + `ss(udp=False)` 两节点配置。`tuic`、`vless`、`hysteria2` 和链式配置只有结构性断言。读代码看不到这些协议的分支有改动，但本次审查没有 `git diff`，无法实证。
- **建议**：合并前由作者在基线 `fabfbec` 和 `0c5326a` 上对同一批输入各生成一次 `private_json` 并比对，结果记入实现报告；或补一份含 `tuic`/`vless`/`hysteria2`/`vless -> socks5` 的硬编码金样本。

### Nit

- **N-1**：`_anytls_static`（`vpn_config.py:392-403`）与 `_tls`（`:314-327`）重复了 SNI 规则、ALPN 正则和指纹集合。建议抽成共用的小函数和常量，避免以后只改一处。
- **N-2**：独立 `anytls(udp=False)` 追加 `MATCH,REJECT` 时 `summary.warnings` 为空（方案明确不新增 warning）。界面不会提示「客机内 UDP 将被拒绝」。可在手工表单 UDP 复选框旁加一句说明，不涉及契约。
- **N-3**：`VPN_CONFIG.md:48` 把「整数写十进制、不带前导零」放在「UDP compatibility」条目末尾，位置不好找。建议挪到「Reviewed subset」开头那句类型说明里。
- **N-4**：T-06 没有覆盖方案非目标里列出的 `ip-version`、`interface-name`、`routing-mark`。它们同样被白名单拒绝，补三个用例即可。
- **N-5**：`static/preinstall.js:278` 指纹下拉的默认项文案是「不指定（Reality 默认 chrome）」，选 `anytls` 时也会显示，与 AnyTLS 无关。纯展示问题。

---

## 6. 合并前需要完成的事项

1. **CR-M1**：补 Linux v1.19.34 的 `-t` 实测记录并入库。
2. **T-19**：由作者或 CI 提供全量 Python + JS 套件、`node --check`、`windows/build_windows_bundle.py --verify-only` 的通过记录。本次审查没有能力独立验证这一项。
3. **CR-L2**：负责人确认 `anytls -> vless/trojan -> UDP 型节点` 是否允许，并据此固定测试和文档措辞。
4. CR-L1、CR-L3..CR-L6 建议在同一次修订里处理；都只涉及测试和文档，不需要改 `vpn_config.py` 的行为。
5. 发版时同步上传更新后的 `clash.template.yaml`（方案 §4.1 发版清单）。

完成第 1、2 项后可以合并，不需要再做一轮完整审查，抽查修订点即可。
