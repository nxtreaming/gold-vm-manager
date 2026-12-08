# REVIEW_CODE_002：Clash/Mihomo 链式代理支持 — Step 4 独立代码与安全审查

- **审查对象**：分支 `feat/clash-proxy-chain` @ `dfe9563`（基于 `origin/main` @ `6354078`），生产代码 diff：`vpn_config.py`、`vpn_store.py`、`static/preinstall.js`、`static/debian.js`、`examples/vpn/clash.yaml`
- **审查日期**：2026-12-07
- **结论**：**`APPROVE WITH REVISIONS`** — 0 × P0、0 × P1、7 × P2、10 × Nit
- **性质**：只读审查；本轮未改任何生产代码或测试，只新增本文件。

---

## 0. 审查方法与局限（请先读）

| 项 | 实际情况 |
|---|---|
| 分支代码 | 工作区**不是 git 仓库**，内容是基线（不含本分支改动）。我把任务单里的 `vpn_config.py` / `vpn_store.py` diff 逐字套到临时副本上（`patch` 无偏移、无 fuzz、无拒绝块），本文所有 `vpn_config.py` / `vpn_store.py` **行号均指套完补丁后的分支文件**。JS 与模板行号按 diff hunk 头推算。 |
| 运行测试 | **没有运行**。沙箱内没有可用的 Python（`/usr/bin/python3` 只是未安装命令行工具的占位）也没有 Node。「127 Python + 54 JS 单测、`verge-mihomo -t`、Windows AST 闭包」这些数字我**无法复验**，本报告不为它们背书。 |
| 未见的材料 | `tests/test_vpn_config.py`（+419 行）、`tests/test_preinstall_ui.js`（+71 行）、`VPN_CONFIG.md`、`API_CONTRACT.md` 的改动只给了统计，没给内容；`PLAN_002` v1.1 与 `REVIEW_PLAN_002` 也不在工作区。§5 里凡是「可能已被这两个测试文件覆盖」的缺口都标了「待确认」。 |
| 已核实 | 基线 `packet_policy.py` SHA-256 = `3feded0b…da10a`，与要求一致，且 diff 未触及该文件。 |
| 结论依据 | 对 diff 全量逐行静态推演 + 对照调用方源码（`vpn_store._check_policy` / `store_submission` / `store_saved`、`preinstall_runtime._private_config` / `saved_private_config`、`oneclick.build_installers`、`debian_registry._debian_mihomo_config` / `_write_vpn_bundle`、`debian_launcher`、`manager.validate_vpn` / `_reuse_vpn`、`safe_yaml.py`）。Mihomo 行为（UDP 规则跳过、`dialer-proxy` 无回退）依据我对其源码的了解，未在本机实测，见 P2-7。 |

---

## 1. 总评

实现与「两阶段：先骨架 + DAG，后 DNS + 细节」的设计一致，核心安全不变量在静态推演下**成立**：

1. **围栏只放行入口节点**：`endpoints` 只在 `up is None` 时写入（`vpn_config.py:651-653`），链式节点的地址永不进入围栏；Mihomo 即使不按 `dialer-proxy` 拨号，直连也会被 `packet_policy` 拦掉（fail-closed）。
2. **SOCKS5/HTTP 只能做叶子出口**：必须有上游（`:403`）、不能当上游（`:405`），所以明文一跳一定包在加密入口隧道之内，永远不会成为客机直连的第一跳。
3. **幂等复验成立**：规范化输出（`proxy-N` 命名、`dialer-proxy: proxy-M`、`tls`、`skip-cert-verify: False`、`udp: False`、`rules`）以 fields 模式重新解析后逐字节相同，`_check_policy`、`store_saved`、`preinstall_runtime._private_config` 三条路径都不会误拒也不会放宽（推演见 §2.3）。
4. **存量非链式配置零漂移**：无 `dialer-proxy` 时 `transit=∅`、`chained_exits=[]`，`PROXY` 仍是全部节点原顺序、`rules` 仍是 `['MATCH,PROXY']`；`_VERSION` 未变，旧票据与旧 VM 的 `private_config_sha256` 不受影响。
5. **报错不泄漏输入**：新增的全部 `_fail(...)` 均为常量文本，无插值；`manager.validate_vpn` 对外仍统一成一句通用提示。

没有发现可绕过围栏、可让流量走 DIRECT、或可让凭据/节点信息进入公开面的路径。需要修订的是：DNS 先于部分静态校验（P2-1）、落地节点域名在宿主机解析（P2-2）、沿用旧 VM 时丢失明文跳风险提示（P2-3）、UDP 被拒未告知（P2-4）、测试缺口（P2-5/6）和 Mihomo 行为假设缺端到端验证（P2-7）。

---

## 2. 逐项核查结果

### 2.1 Phase 1 `_plan_chain`（`vpn_config.py:353-433`）

| 核查点 | 结果 | 说明 |
|---|---|---|
| 早于校验调用 `resolver` | **骨架/图：无；细节：有（P2-1）** | `_plan_chain` 在任何 `_node` 之前对**全部**节点完成类型、选项白名单、`udp` 类型、名称、`dialer-proxy`、图校验（`:643`）。但 SOCKS5/HTTP 的凭据/TLS 静态校验留在 `_node`（`:440-463`），前面节点的 DNS 已经发出。 |
| 环 / 自引用 | 通过 | `seen={index}`，自引用第一步即命中（`:411`）；不含自身的环（`i→X→Y→X`）同样命中。循环上界 4 步，必终止。 |
| 链长边界 | 通过 | `chain_len` 从 1 起数节点，`>4` 拒绝；4 节点放行、5 节点拒绝，无 off-by-one。 |
| 前向引用 | 通过 | 名称表在第一轮循环建完后才解析引用。 |
| 重复名绕过 | 通过 | 被引用的名称若重复即拒绝（`:396`）；未被引用的重复名照旧放行（与基线一致，名称本来就被替换）。 |
| 保留名绕过 | 通过 | `strip().lower()` 比较，覆盖 `DIRECT/REJECT/REJECT-DROP/PASS/COMPATIBLE/PROXY/GLOBAL`。它其实是纵深防御：引用必须命中 `proxies` 里的显式节点，输出一律重写为 `proxy-N`。 |
| 类型混淆 | 通过 | `dialer-proxy` 为 `None`/`bool`/`int`/`list`/空串/纯空白都拒绝；`name` 走 `_text`；`udp` 走 `type(...) is bool`；控制字符由 `_bounded_tree` 在两种输入模式下先行拒绝。 |
| UDP 递归检查 | 通过 | `tuic`/`hysteria2`/`ss+udp` 的每一级上游都要求 `udp=True`，遇到 `vless`/`trojan`（UDP-over-TCP）即停。`ss(udp)→ss(udp)→vless(udp=false)` 正确拒绝；`vless`/`trojan` 子节点不要求上游 UDP，正确。 |
| 死代码 | Nit-3 | 通过环检测后图必为森林，`roots`/`exits` 恒非空（`:428-432`）。 |

### 2.2 SOCKS5 / HTTP 细节（`vpn_config.py:436-480`）

| 核查点 | 结果 | 说明 |
|---|---|---|
| `tls` / `skip-cert-verify` | 通过 | 严格 `bool`；`skip-cert-verify: True` 拒绝；`1`、`"false"`、`None` 都拒绝。 |
| RFC 1929 | 通过 | 用户名、密码各 1..255 **UTF-8 字节**（`_text` 保证非空）；只给其一则拒绝。 |
| RFC 7617 | 通过 | HTTP 用户名禁 `:`；密码允许 `:`。凭据经 Base64 进请求头，且控制字符已被 `_bounded_tree` 拒绝，无头注入面。`headers` 不在白名单。 |
| `udp` | 通过 | 仅接受缺省或 `False`，输出固定 `udp: False`。 |
| `sni` | 通过 | HTTP 未开 TLS 而带 `sni` 拒绝；开 TLS 时经 `_tls` 校验为合法主机名或公网 IPv4。SOCKS5 白名单无 `sni`。 |
| SOCKS5+TLS 必须 IPv4 字面量 | 通过 | 在 `_endpoint` 之前判断，不触发 DNS。 |
| `alpn` / `client-fingerprint` / `disable-sni` | 通过 | `_tls` 会读这些键，但它们不在 `http` 白名单里，Phase 1 已拒绝。 |
| 空白凭据 | Nit-6 | 纯空格用户名/密码被接受（无害，原样下发）。 |

### 2.3 端点、策略与幂等（`vpn_config.py:552-583, 643-667`）

- **同址冲突**：`root_addrs & chained_addrs` 比较解析/固定后的 `(ip, port)`，不分传输层，偏保守，正确。复验时地址已是字面量，结果不变。
- **`PROXY` 顺序**：`chained_exits + direct_exits`，各自保持输入顺序。由于 `external-controller: ''`，实际生效的永远是列表第一项，即第一个链式出口。
- **`MATCH,REJECT`**：只要任一链式出口 `udp=False` 就追加。Mihomo 对「UDP + 所选出口不支持 UDP」会跳过该规则，全未命中则落 DIRECT；追加 `MATCH,REJECT` 把这条落空路径在客机内直接封死，不再只靠宿主机围栏。条件只看链式出口，是为了不改动存量非链式配置的输出字节——这个取舍是对的（见 Nit-10）。
- **幂等推演**（规范化输出 → fields 重解析）：
  - 名称 `proxy-1..N` 唯一；`dialer-proxy: proxy-M` 不触发保留名（`proxy-2` ≠ `proxy`），映射回同一下标，输出同名。
  - SOCKS5：`tls: False` 时不输出 `skip-cert-verify`；`tls: True` 时输出 `skip-cert-verify: False` 且 `server` 已是 IPv4 字面量 → 重解析一致。
  - HTTP：`tls: True` 输出 `sni` + `skip-cert-verify: False`；`tls: False` 两者都不输出 → 一致。
  - `_guest_policy` 只依赖规范化节点 → `proxy-groups`、`rules` 一致。
  - 重解析新增的警告不参与 `_check_policy` 的字节比较，`_check_summary` 只要求它们属于 `_SAFE_WARNINGS`（两条新警告已加入，`vpn_store.py:46-49`）。
- **篡改面**：记录里改 `dialer-proxy`（`DIRECT`/`PROXY`/删除/指向别处）、往 `PROXY` 塞中转节点、往 `endpoints` 加落地地址、删 `MATCH,REJECT`，都会在「重解析后逐字节比较」处失败 → `_INVALID_RECORD`。
- **下游透传**：`oneclick.build_installers`、`debian_registry._write_vpn_bundle`、`debian_launcher` 都是原样序列化配置，仓库内没有第二份协议白名单会拦住 `socks5`/`http`/`dialer-proxy`。

### 2.4 `proxy-groups` 的 `relay` 检查（`vpn_config.py:627-636`）

- 非 `dict` 的组项 `continue`、无 `type` 的组放行 —— 与基线对这些输入的容忍度一致。
- `type` 非字符串现在会被拒绝（基线接受并丢弃）；`type: relay`（大小写/首尾空白不敏感）现在被拒绝。两者都是**有意的行为变化**且仅作用于提交时，不影响已存记录（已存记录走 fields 模式，不含组）。旧行为是悄悄丢掉 relay 链、流量从非预期节点出口，新行为更安全。
- 该检查不是安全边界（组无论如何都被丢弃），变体绕过没有安全后果。

### 2.5 前端（`static/preinstall.js`、`static/debian.js`）

- `SUMMARY_PROTOCOLS.includes(p)` 是严格相等，对象、`__proto__`、未知字符串都不通过；`s.protocols.join('、')` 只会拼接白名单内的字面量，并经 `textContent` 输出。
- 警告翻译走 `typeof w === 'string' && Object.hasOwn(WARNINGS, w)`，`__proto__`/`constructor` 之类落到兜底文案；`el()`/`node()` 均用 `textContent`，无 HTML 注入面。
- 两条新警告的英文键在 `vpn_config.py`、`preinstall.js`、`debian.js` 三处**逐字符一致**（已人工比对）。
- 手动表单的 `PROTOCOLS` 未加 `socks5`/`http`，正确：单节点表单不可能构成链，加了只会制造必然失败的提交。
- `debian.js` 不校验也不展示 `summary.protocols`，无需同步白名单。

### 2.6 模板（`examples/vpn/clash.yaml`）

- 新块每行以 `# chain: ` 开头，不匹配现有单测的 `'#   - type: '` 起始与 `'#     '` 续行前缀，Hysteria2 块后有空行隔开；整份文件仍解析为 `{'proxies': []}`。与基线里可见的两条模板单测兼容。
- 若用户误按第 2 步只去掉 `# `，得到的 `chain:   - name: …` 不是合法 YAML（即便解析成功也是未知顶层键）→ fail-closed。
- 示例入口在前、落地在后，名称加了双引号，占位地址用 TEST-NET（不替换必被拒），无真实凭据。

---

## 3. 发现清单

### P0 — 无

### P1 — 无

### P2

**P2-1　SOCKS5/HTTP 的静态校验发生在前序节点 DNS 之后**
- 位置：`vpn_config.py:440-463`（在 `_node` 内）对比 `:643`（Phase 1 调用点）
- 现象：`[vless(server=域名), socks5(只有 username / 用户名超 255 字节 / HTTP 用户名含冒号 / TLS+域名 / skip-cert-verify: true)]` 且 `allow_resolve=true` 时，节点 1 的域名已被解析，提交才因节点 2 的纯静态错误被拒。`_plan_chain` 文档写的「before any DNS lookup」对这部分新增校验不成立。
- 影响：低。一次本可避免的宿主机 DNS 查询（入口域名暴露给本地解析器），不放宽任何策略。存量协议的细节校验（cipher/uuid/reality）也有同样顺序，属既有行为；但这一段是本次新增，且完全不依赖解析器。
- 建议：把 `:441-463` 这段与解析器无关的检查整体移入 `_plan_chain` 的第一轮循环（或抽成 `_chain_only_static(raw)` 由 Phase 1 调用），`_node` 只负责组装。补单测：上述 5 种输入下 `resolver.assert_not_called()`。

**P2-2　落地/中转节点的域名同样在宿主机解析并固定，文案与文档未说明**
- 位置：`vpn_config.py:464`（`_endpoint` 对链式节点同样调用 `resolver`）
- 现象：链式节点的地址不进围栏，客机永远不会直连它，但其域名仍用宿主机 DNS 解析并固定为最小 IPv4。后果有二：(a) 落地服务商域名会出现在宿主机本地 DNS 查询里，而用户勾选「同意解析」时理解的多半只是入口域名；(b) 固定值来自宿主机视角，与入口节点侧解析的结果可能不同（GeoDNS/CDN），而且对链式节点没有围栏层面的必要性。
- 影响：低-中（隐私预期 + 可用性），无围栏旁路。固定为公网 IPv4 本身是保守的，拒绝私网落地地址也是对的。
- 建议（二选一，需负责人定夺）：① 保持现状，但在 `VPN_CONFIG.md` 与两处前端的解析同意文案里写明「链式落地节点的域名也会在本机解析并固定」；② 更严：链式节点要求 IPv4 字面量（SOCKS5+TLS 已经这样要求），域名一律拒绝，彻底不为非围栏节点发 DNS。我倾向 ①，改动小且不缩小功能。

**P2-3　沿用旧 VM 节点（`store_saved`）时明文跳风险提示被清空**
- 位置：`vpn_store.py` `store_saved`（基线 `:592`，分支约 `:596`）：`summary = dict(normalized.summary, warnings=[], normalization_required=False)`；`tests/test_vpn_store.py` 新用例断言 `reissued['summary']['warnings'] == []`
- 现象：`_CHAIN_PLAINTEXT_HOP_WARNING` 是**风险告知**，不是「输入被改写」的规范化提示。沿用含明文 SOCKS5/HTTP 落地节点的旧 VM 配置新建 VM 时，界面不再出现这条提示。
- 影响：低。同一用户首次提交时已确认过；但新测试把「风险提示消失」固化成了预期。
- 建议：至少在 `store_saved` docstring 与 `VPN_CONFIG.md` 写明这是有意为之；更好的做法是把警告分成「规范化类」与「风险类」，`store_saved` 只清前者（需同步放宽 `_check_summary` 里 `normalization_required is bool(warnings)` 的约束及前端展示，属独立小改动，可另开任务）。

**P2-4　SOCKS5/HTTP 落地时 UDP 被整体拒绝、默认出口切换为首个链式出口，均未告知用户**
- 位置：`vpn_config.py:556, 559`；警告文本 `:204-211`；`static/preinstall.js:23`、`static/debian.js:114`
- 现象：`MATCH,REJECT` 使 QUIC/HTTP3、语音、部分游戏等 UDP 流量在客机内被直接拒绝；同时只要存在链，生效出口就从「第 1 个节点」变成「第 1 个链式出口」。`_CHAIN_WARNING` 只说了「PROXY 仅列出出口节点」，`_WARNINGS['rules']` 仍写「replaced by MATCH,PROXY」。
- 影响：低（安全方向正确，属可用性/知情）。
- 建议：在 `_CHAIN_WARNING`（或新增一条常量警告）及中文翻译里补一句「落地节点不支持 UDP 时，客机内 UDP 流量将被拒绝；默认使用第一个链式出口」。改英文键时三处须同步，并更新 Windows 单测里的包含断言。

**P2-5　缺少 `preinstall_runtime` / Debian 路径的链式回归用例**
- 位置：`tests/test_preinstall_runtime.py`、`tests/test_debian_engine.py`、`tests/test_oneclick.py` 均不在改动统计内
- 现象：负责人明确要求「在 `_check_policy` / `store_saved` / `preinstall_runtime._private_config` 下 100% 幂等」，但第三条路径没有对应测试文件改动（除非放进了我看不到的 `test_vpn_config.py`，**待确认**）。静态推演它是幂等的，但 `private_config_sha256` 绑定 + `saved_private_config` 回读是 macOS 沿用流程的唯一关口，值得有用例钉住。
- 建议补：
  1. `preinstall_runtime._private_config(chained_cfg, endpoints)` 返回稳定 SHA；把落地 `(tcp, ip, port)` 加进 `endpoints` → `endpoint-config-mismatch`；改 `dialer-proxy` / 删 `MATCH,REJECT` → `private-config-changed`。
  2. `debian_registry._write_vpn_bundle` 产物保留 `dialer-proxy`、`rules == ['MATCH,PROXY','MATCH,REJECT']`、`endpoints` 只含入口。
  3. 用入库的 `endpoints` 构造 `PacketPolicy` / `DebianPacketPolicy`，断言发往落地 `ip:port` 的帧被拒、发往入口的被放行（把「围栏仅放行入口」从推论变成断言）。

**P2-6　T-30 篡改矩阵与存量字节稳定性用例不全**
- 位置：`tests/test_vpn_store.py` `test_t19_and_t30_chained_proxy_store_saved_and_tamper_detection`
- 已覆盖：`dialer-proxy → DIRECT / PROXY / 删除`、`PROXY` 追加中转、`endpoints` 追加落地。
- 建议补（同一 `mutate_and_resign` 即可，每条一行）：
  - `rules` 删掉 `'MATCH,REJECT'`（**最该补**：它是本次新增的唯一一条规则级防线）；
  - `dialer-proxy → 'proxy-1'`（自环）、`'proxy-9'`（不存在）；
  - SOCKS5 节点 `udp → True`、`tls → True`、加 `skip-cert-verify: True`；
  - 交换 `proxies` 两项顺序；`PROXY` 组改成 `['proxy-2']`。
  - 另加一条「黄金字节」回归：一份基线版本生成的多节点**非链式** `private_config` JSON 固定在测试里，断言新代码重解析后逐字节相同（保护存量票据和旧 VM 的 `private_config_sha256`）。

**P2-7　两条 Mihomo 行为假设缺端到端验证**
- 假设 A：UDP 命中 `MATCH,PROXY` 而所选出口不支持 UDP 时，规则被跳过并继续匹配，从而落到 `MATCH,REJECT`。
- 假设 B：`dialer-proxy` 指向的上游不可用时拨号直接失败，不会回退为直连。
- 两条都与我对 Mihomo 源码的了解一致，且即使不成立也有宿主机围栏兜底（落地地址不在 `endpoints`，DIRECT 出不去）。但 `verge-mihomo -t` 只验证配置能加载，验证不了这两条运行时语义，而且它们依赖客机内固定的 Mihomo 版本。
- 建议：发版前在一台真实客机里做一次手工或脚本化验证并把结果记入 `VPN_CONFIG.md`：① SOCKS5 落地链下发 UDP（如 `dig @8.8.8.8` 之外的任意 UDP/QUIC）应被拒且宿主机围栏计数无新增放行；② 停掉入口节点后，围栏统计里不出现发往落地地址的放行包。

### Nit

| # | 位置 | 内容 | 建议 |
|---|---|---|---|
| Nit-1 | `vpn_config.py:23-25` | `SUPPORTED_TYPES` 手写了一份并集；`ENCRYPTED_TYPES` 在生产代码中未被使用。 | `SUPPORTED_TYPES = tuple(sorted(ENCRYPTED_TYPES + CHAIN_ONLY_TYPES))`；并在 `:405` 旁显式断言「CHAIN_ONLY 的上游 ∈ ENCRYPTED_TYPES」，让不变量落在代码里而不是推论里。 |
| Nit-2 | `vpn_config.py:368-372` 与 `:465` | `udp` 在两个阶段各算一遍。 | Phase 1 把 `udps` 一并返回，`_node` 直接取用。 |
| Nit-3 | `vpn_config.py:428-432, 557-558, 659-660` | 三处检查在通过环检测后不可达。 | 保留作纵深防御可以，加一行注释说明「不可达，防回归」，否则会被当成漏测分支。 |
| Nit-4 | `vpn_config.py:384` | 保留名检查先于「是否命中显式节点」。节点真叫 `Proxy`/`Global`/`Direct` 并被引用时，报的是「不能引用内建出站」而不是按名称正常解析。 | 可接受（偏保守）；在 `VPN_CONFIG.md` 的限制列表里写一句即可。 |
| Nit-5 | `vpn_config.py:382` 对比 `:376` | 纯空白的 `dialer-proxy` 被拒，纯空白的 `name` 被接受，两边不对称。 | 无安全影响；如要统一，`name` 也拒绝纯空白（注意这会改变存量行为，需评估）。 |
| Nit-6 | `vpn_config.py:449-450` | 纯空格用户名/密码被接受。 | 维持「不裁剪凭据」的既有原则即可，文档注明。 |
| Nit-7 | `vpn_config.py:363` | 报错把 `socks5`/`http` 说成「supported」，而它们单独使用时紧接着会被 `:404` 拒绝。 | 文案已带 `chained`，可不改。 |
| Nit-8 | `static/preinstall.js:10-11` | `SUMMARY_PROTOCOLS` 重复了 `PROTOCOLS` 的内容，且没有随模块导出（`PROTOCOLS` 有导出）。 | `const SUMMARY_PROTOCOLS = [...PROTOCOLS, 'socks5', 'http'];`，并加入返回对象便于单测直接断言。 |
| Nit-9 | `examples/vpn/AI-fill-prompt.txt`（未改） | 仍写「选用对应的**一个**节点块」，与新增的两节点链式块不一致。 | 补一句链式场景说明，或明确该提示词不用于链式配置。 |
| Nit-10 | `vpn_config.py:559` | 非链式出口 `udp: false` 时仍只有 `MATCH,PROXY`，UDP 落空到 DIRECT 后只靠宿主机围栏拦截。这是**既有行为**，本次为保持存量字节不变而未动，取舍正确。 | 不在本次范围；建议另立任务，配合记录版本迁移统一追加 `MATCH,REJECT`。 |

---

## 4. 对负责人三组问题的直接回答

**1. 安全不变量与旁路**
- `_plan_chain`：未发现图算法漏洞、边界溢出、类型混淆、保留名/重复名绕过或 UDP 递归遗漏。「早于校验调用 resolver」存在一处新增路径（P2-1）。
- SOCKS5/HTTP 校验：RFC 1929 / RFC 7617 / `tls` / `sni` / `skip-cert-verify` / `udp: False` 均无逻辑漏洞，`bool`/`int`/`None`/控制字符全部在类型层被拒；空白凭据被接受但无害（Nit-6）。
- 同址冲突、仅根节点进 `endpoints`、链式出口优先、`MATCH,REJECT`：无逻辑漏洞；在 `_check_policy` / `store_saved` / `_private_config` 三条路径下静态推演为幂等。「100%」这个结论目前靠推演而非测试支撑（P2-5、P2-6）。
- `relay` 检查：未遗漏会造成安全后果的输入，不破坏存量已存记录；提交时对 `type: relay` 和非字符串 `type` 的拒绝是有意的行为变化。
- 报错泄漏：无。全部常量文本。

**2. 前端与跨平台契约**
- `SUMMARY_PROTOCOLS` / `PROTOCOLS` / `WARNINGS` 的白名单、翻译键、XSS 与原型链防护严密；三处英文键逐字符一致。
- 模板 `# chain: ` 块与基线中可见的模板单测兼容，误操作时 fail-closed。分支上针对该块的新单测我没看到内容（待确认）。

**3. 测试与回归覆盖度**
- 高危遗漏：未发现。
- 中危遗漏：P2-5（`preinstall_runtime` / Debian bundle / 围栏级断言）、P2-6（`MATCH,REJECT` 被删的篡改用例、存量黄金字节）。
- 低危遗漏（若 `test_vpn_config.py` 未覆盖则补，**待确认**）：
  - 链长 4 通过 / 5 拒绝；自环、二元环、三元环；前向引用；被引用名重复 / 未被引用名重复放行；
  - UDP 矩阵：`tuic→vless(udp=false)` 拒、`ss(udp)→ss(udp)→vless(udp=false)` 拒、`ss(udp)→trojan(udp)` 过、`vless→ss(udp=false)` 过；
  - RFC 1929 边界：255 字节过 / 256 字节拒，含多字节字符（如 85 个三字节汉字过、86 个拒）；HTTP 用户名含 `:` 拒、密码含 `:` 过；
  - Phase 1 失败（未知引用、环、保留名、SOCKS5 无上游、SOCKS5 作上游）时 `resolver.assert_not_called()`；
  - `relay` 变体：`Relay`、`' relay '`、组项非 dict、`type` 非字符串；
  - Windows `safe_yaml` 与 macOS Psych 的一致性：未加引号的含空格/emoji/`|` 名称，以及 `dialer-proxy: 123`、`dialer-proxy: yes` 这类会被解析成非字符串的写法（两端都应拒绝，且报错不含原值）；
  - JS：`protocols` 含 `'relay'`、`'__proto__'`、非字符串时 `validateResponse` 拒绝；未知警告字符串落到兜底文案。

---

## 5. 合入建议

- 合入前应完成：**P2-1**（代码小改 + 1 条单测）、**P2-6 中的 `MATCH,REJECT` 篡改用例**、**P2-5 第 1 条**（`_private_config` 链式回归）。这三项都很小，且直接对应负责人点名的不变量。
- 合入前需负责人定夺：**P2-2**（文档说明 vs. 链式节点强制 IPv4 字面量）、**P2-3**（接受并写明 vs. 拆分警告类别）。
- 发版前完成：**P2-7** 的客机内实测、**P2-4** 文案。
- 其余 Nit 可随后续提交处理。
- 复审时请附上 `tests/test_vpn_config.py`、`tests/test_preinstall_ui.js`、`VPN_CONFIG.md`、`API_CONTRACT.md` 的完整 diff，并在可运行 Python/Node 的环境里重跑全量测试——本轮这两件事都没能做到。
