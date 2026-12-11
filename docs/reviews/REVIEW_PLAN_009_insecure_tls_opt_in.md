# REVIEW_PLAN_009：`skip-cert-verify: true` 显式知情同意放行 — 独立只读审查

- **被审方案**：PLAN_009（快速修复版 v1.7.17，分支 `fix/insecure-tls-opt-in`）。方案全文由案子 O20261210-03 负责人转来；仓库 `docs/plans/` 下目前没有 PLAN_009 文件。
- **审查日期**：2026-12-10
- **审查方式**：只读。逐项对照仓库现行源码。除本报告外，没有修改、新增或删除仓库里的任何文件。
- **基线核对**：审查环境里没有 `git`，无法直接核对 `89ac6e4`。可以核对的有两点：`manager.py:52` 为 `VERSION = '1.7.16'`；`.gvm/history.txt` 最新一条提交是 `89ac6e4`。两者都与方案声明一致。

## 结论：**需修订**（无阻断项）

方案的核心机制是成立的，我在临时副本里实做了原型来验证（见 §6）：

- 所有写入 `skip-cert-verify` 的分支都能接上告警；
- 无 DNS 重放能逐字节复现；
- `_check_summary` 的新约束确实能挡住「改成不校验证书、但不带告警」的记录；
- `store_saved` 改动后，沿用已有 VM 节点时会重新要求确认。

后端层面没有发现能绕过同意的入口。

不过有 1 条「高」需要在实施前修订：在预装入口，所谓「显式知情同意」实际上是点「同意并开始预装」按钮时的隐式同意。前端会自动附带 `acknowledge_normalization: true`；风险告警只是「归一化」列表里的一条；后端用的也是一个通用布尔值，不区分是哪类告警。此外有 5 条「中」、8 条「低」。「高」和「中」修订后，抽查修订点即可，不需要再做一轮完整审查。

| 级别 | 数量 | 编号 |
|---|---|---|
| 阻断 | 0 | — |
| 高 | 1 | H1 |
| 中 | 5 | M1–M5 |
| 低 | 8 | L1–L8 |

### 审查的局限

1. 审查环境没有 `node`，**JS 测试一条都没跑**，前端结论全部来自读代码。
2. 没有 `/usr/bin/ruby`，`tests/test_vpn_config.py` 里 9 条依赖 Ruby/Psych 的 YAML 测试被跳过。L4 中关于 Psych 对 `yes`/`on` 的解析来自 YAML 1.1 规范和审查者的记忆，**未实测**。
3. 没有核对 Mihomo 源码（没有联网核对）。L1 中关于 Reality 与 `skip-cert-verify` 关系的说法**未核实**。
4. 基线 `tests.test_vpn_config` + `tests.test_vpn_store` 有 1 个预先存在的 ERROR：`W3StoreAndMaterialsRegressionTests.test_preinstall_materials_prunes_overage_hmac_owned_attempts_only`。原因是沙箱临时目录的属主检查（`preinstall_materials.py:112`），与本方案无关。

---

## 1. 方案引用与源码逐项核对

| 方案引用 | 源码现状 | 核对结论 |
|---|---|---|
| `_tls` 对 `skip-cert-verify: true` 一律报错 | `vpn_config.py:327-334`：`if _boolean(skip) or _boolean(disable-sni): _fail(...)`，随后写死 `node['skip-cert-verify'] = False` | 一致。当前签名是 4 个参数 `_tls(raw, node, key, default_name)`，方案要加 `warnings` 参数，因此两个调用点都要改：`:523`（http+TLS）和 `:535`（tuic/vless/trojan/hysteria2/anytls）。现有写法用 `or` 短路：skip 为真时 `disable-sni` 根本没做类型校验。拆开后两者必须各自校验（见 L3）。 |
| `_tls` 覆盖 tuic / vless / trojan / hysteria2 / anytls / http+TLS | `_node` 的 `else` 分支（`:534-535`）覆盖除 ss、socks5、http 以外的全部类型；http+TLS 在 `:522-523` | 一致。vless 带 Reality 时同样走 `_tls`（见 L1）。 |
| `_chain_only_static` 拒绝 socks5/http 的 skip | `vpn_config.py:367-394`，`:371-372` 不论 `tls` 开没开都拒绝 | 一致。但方案 §3.1 说「`tls` 未开启时……与现状一致地省略该键」**不准确**：现状下 TLS 未开启、skip 为 true 是**报错**，只有 skip 为 false 时才是省略该键（见 M1）。 |
| `_chain_only_static` 返回值增加 `insecure` | 现在返回三元组 `(tls_enabled, username, password)`，在 `_node:516` 解包 | 可行，需要同时改 `:516`。 |
| socks5+TLS 写 `skip-cert-verify` | `_node:524-525` 写死 `node['skip-cert-verify'] = False`，不经过 `_tls` | 方案已覆盖这个分支。**这是第四处写死 False 的地方**，方案 §1「三处」的说法漏了它，但 §3.1 的设计已经处理。 |
| `_anytls_static` 拒绝 skip | `vpn_config.py:397-401` | 一致。只保留 `_boolean` 类型校验是可行的。实际写入发生在 `_node → _tls`，而 `_tls` 在 `_endpoint`（DNS）之后执行。去掉拒绝后不影响「静态错误零 DNS」这一不变式，因为类型校验仍在 Phase 1。 |
| `_parse_submission` 中 `normalization_required = bool(warnings)` | `vpn_config.py:720-723` | 一致。单个 fields 节点、无 name 时现在 `warnings` 为空；加上新告警后会变成 `True`，原型已实测。 |
| `_SAFE_WARNINGS` | `vpn_store.py:46-49`，从 `vpn_config` 导入（`:28-31`） | 一致。新常量还需要加进 `:28-31` 的导入列表。 |
| `_check_summary` | `vpn_store.py:438-449`：只要求 `warnings` 是 `_SAFE_WARNINGS` 的有序无重子集，且 `normalization_required is bool(warnings)`；**不**与重放出来的 warnings 比对 | 一致。方案新增的约束是必要的，不能省。原型证明它能让现有的 tamper 测试继续成立。 |
| `_check_policy` 无 DNS 重放、逐字节比对 | `vpn_store.py:452-459` | 一致。原型实测：6 种 TLS 协议加 socks5/http TLS，重放后 `private_json` 全部相等。 |
| `store_saved` 无条件清空告警 | `vpn_store.py:583-600`，`:598` 设置 `warnings=[]` 和 `normalization_required=False` | 一致。**方案的这项改动与 `_check_summary` 新约束必须同时落地**：只加约束不改 `store_saved`，沿用路径会对 insecure 配置直接报错；只改 `vpn_config` 两样都不改，沿用路径会清掉告警，等于**绕过同意**。 |
| `load_configuration` | `vpn_store.py:678-688` → `_decode_ticket` → `_check_policy` + `_check_summary` | 一致。 |
| `preinstall_runtime._private_config` | `preinstall_runtime.py:237-245`，调用点只有 `prepare_environment:405` 和 `saved_private_config:1001` | 一致，「无需改动」成立。注意：**VM 启动时不重放**，这影响回滚判断（见 M3）。 |
| `oneclick.py` 的 `acknowledge_normalization` 门禁 | `start` `:402-405`、`resume` `:549-552`、`execute` `:1214-1217`、`execute_resume` `:1263-1265` 四处都是 `not normalization_required or ack is True` | 一致，后端强制执行。 |
| `debian_registry.py` 的门禁 | `_check_vpn_normalization:231-246`，`create_debian_vm` 调用两次（`:294`、`:340`），`bind_debian_vpn` 调用一次（`:402`）；`debian_engine.py:1259-1330` 校验 ack 必须是 bool | 一致。409 报错文案写的是「规则/DNS/TUN 规范化替换」（`debian_registry.py:243`），方案没有改它（并入 H1）。 |
| `static/debian.js` 的 `WARNINGS` 与确认流程 | `:111-122`；确认框 `:1171-1178`；勾选校验 `:1347`；只在 `pendingNormalization` 时附带 ack（`:1354-1356`） | 一致。复选框原文「我知道这些设置会被替换，继续保存」与方案引用一致；标题原文是「为了保证只走代理，下面这些设置会被替换：」。 |
| `static/preinstall.js` 的 `WARNINGS` 与确认流程 | `:14-25`；`vpnConsentFields:127-131` 在 `validated.normalization` 为真时**自动**附带 `acknowledge_normalization: true`；`submit()` 在 `:505` 调用 `finalPayload(getContext(), true)`；提示 `:294`「本次配置需要归一化……点击确认也表示同意列出的变更」 | **方案没有提到预装端没有复选框**，见 H1。 |

---

## 2. 知情同意能否被绕过（逐入口）

前提：方案 §3.1、§3.2 全部落地，包括 `store_saved` 的改动和 `_check_summary` 的新约束。

| 入口 | 路径 | 能否绕过 | 依据 |
|---|---|---|---|
| 预装新建 | `/api/preinstall/vpn/validate` → `store_submission` → `/api/preinstall/create` → `oneclick.start` → worker `execute` | **后端不能绕过** | 票据 summary 带告警，`normalization_required` 为真；`:404` 和 `:1216` 双重检查。**但前端会自动发 ack**（H1）。 |
| 继续配置 VPN（deferred → resume） | `oneclick.resume` → `execute_resume` | 后端不能绕过 | `:551`、`:1264`。前端 `resumePayload` 同样经过 `vpnConsentFields`，自动发 ack。 |
| 沿用已有 VM 节点 `input_mode=vm` | `manager._reuse_vpn:613-631` → `saved_private_config` → `store_saved` | **方案改动后**不能绕过；不改 `store_saved` 就能绕过 | 现在 `:598` 无条件清空告警。方案保留了 insecure 告警。原型实测 `store_saved` 后 summary 只含新告警，`normalization_required` 为真。 |
| Debian 新建 | `debian_engine.create_vm` → `create_debian_vm` | 不能绕过 | `:294`、`:340` 在 claim 之前检查。 |
| Debian 绑定 | `debian_engine.bind_vpn` → `bind_debian_vpn` | 不能绕过 | `:402`。debian.js 有独立复选框（`:1347`）。 |
| Windows 路径 | 同一个 Python 后端，YAML 用 `safe_yaml.py` 解析 | 不能绕过 | `input_mode=vm` 在 Windows 上直接返回 501（`manager.py:600-602`）；Debian/QEMU 的创建与绑定走同一组 `debian_registry` 门禁；`windows/` 下的 C# 代码不处理节点配置。 |
| 记录篡改（同 UID 写入者） | 改写 `vpn-inputs/*.json` 并重算 digest | **不在防御范围内** | `vpn_store.py:260` 明确写着 record digest「不是针对同 UID 写入者的认证」。原型实测：把安全票据改成 `skip-cert-verify: true`，**同时**在 summary 里补上告警并把 `normalization_required` 设为 true，记录能正常加载。对已 claim、而且原请求本就带 ack=true 的票据，这种篡改不会被发现。和现状的威胁模型一致（同 UID 本来就能改 server 等），但方案 §4 说「`_check_summary` 新约束防止记录被改写……绕过知情同意」**说过头了**（L2）。 |
| 旧主机节点 provisioning（`provisioning.py`） | 复制宿主 profile 的 legacy 流程 | 与本方案无关 | `provisioning.py:176` 早已「保留 skip 并给出警告」，是独立的路径，不经过 `vpn_config`/`vpn_store`。 |
| Debian 旧格式 bundle 回退 | `read_vpn_bundle:208-221` | 不在防御范围内 | 不重放，只会被同 UID 写入；这是既有问题。 |

**回答**：没有任何入口能在后端层面绕过 `acknowledge_normalization` 门禁（前提是 `store_saved` 和 `_check_summary` 的两项改动与 `vpn_config` 的改动在同一个提交里落地）。不过这个门禁是**通用的**「已确认全部告警」布尔值，在预装端由前端随最终按钮自动发送，不是方案标题所说的「显式」风险同意（H1）。

---

## 3. 重放 / 篡改检测完整性，以及是否漏写分支

**写入 `skip-cert-verify` 的全部分支**（原型逐个实测：输出值、告警、`normalization_required`、重放逐字节相等）：

| 类型 | 写入位置 | 原型结果 |
|---|---|---|
| tuic | `_tls`（`_node:535`） | True / 有告警 / 重放相等 |
| trojan | 同上 | 同上 |
| vless (TLS) | 同上，键为 `servername` | 同上 |
| vless Reality | 同上（`reality-opts` 在 `_tls` 之后写入） | 同上；语义问题见 L1 |
| hysteria2 | 同上 | 同上 |
| anytls | 同上（`_anytls_static` 只做类型校验） | 同上 |
| http + TLS | `_tls`（`_node:523`） | 同上 |
| socks5 + TLS | `_node:525`（不经过 `_tls`） | 同上 |
| socks5/http 无 TLS | 不写入 | 输出没有该键、没有告警、重放相等；但这是否该放行有争议（M1） |
| ss | `_OPTIONS['ss']` 不含该键，会被 `:433` 拒绝 | 不受影响 |

**没有遗漏的分支。** `disable-sni`（只有 tuic 允许这个键）仍然拒绝；skip 为 true 时 `disable-sni: "x"` 仍报布尔类型错误（原型实测）。

**篡改检测**：`tests/test_vpn_store.py:693`（socks5 出口，无 TLS）和 `:873`（anytls）这两条既有 tamper 断言，在原型中都通过了。前者靠「重放时省略该键 → 字节不等」，后者靠新约束。因此 T9 成立，但后者的依据从「配置本身非法」变成了「告警缺失」。

---

## 4. 既有测试的影响（原型实测）

在临时副本中按方案实现 `vpn_config.py` 和 `vpn_store.py` 的改动，然后跑 `tests.test_vpn_config` 和 `tests.test_vpn_store`，结果是 **4 个测试方法、10 个失败子项**，全部集中在 `tests/test_vpn_config.py`：

| 位置 | 测试 | 失败原因 | 按方案应改成 |
|---|---|---|---|
| `:189-194` | `FieldContractTests.test_no_insecure_tls_or_disabled_sni` | 5 种协议的 skip true 不再报 `Insecure TLS` | 改成正向断言：输出 `True`、带告警、`normalization_required` 为真。`:194` 的 disable-sni 断言保留。 |
| `:940` | `ProxyChainTests.test_t13…_constraints` 的 `bad_exits`：socks5 无 TLS + skip | 现在被接受 | 取决于 M1 怎么定。如果采纳 M1（继续拒绝），这一行不用改。 |
| `:941`、`:942` | 同上：socks5 TLS + skip、http TLS + skip | 现在被接受 | 移出 `bad_exits`，改成 T5/T6 的正向用例。 |
| `:977` | 同上的 `static_bad_exits`（零 DNS） | socks5 无 TLS + skip 被接受 | 同 `:940`，取决于 M1。 |
| `:1259` | `AnyTLSTests.test_t04_t05_t06…zero_dns` 的 case 25 | anytls skip true 不再报错 | 删除这个反例，另加正向用例；`:1260-1261` 的类型错误用例保留（T4）。 |

**不需要修改、并已确认通过的**：`:181-185`（字符串/数字形式的布尔值仍非法）；`tests/test_vpn_store.py` 全部通过，包括 `:126-135`、`:657`、`:823` 这些 `store_saved` 在安全配置下 `warnings == []` 的断言，`:693`、`:873` 的 tamper 断言，以及 `:252-262`、`:275` 的 summary 篡改与校验和断言。

**方案的缺口**：§6 只列了新增的验收矩阵，没有列出上表这些**需要改预期的既有断言**。实施前应把上表写进方案，并逐条说明理由，免得实施者自行「改到通过」（M5）。

**没有跑但需要关注的**：`tests/test_preinstall_ui.js`、`tests/test_debian_ui_regressions.js`（没有 node）。从代码看，两者都没有对 `WARNINGS` 表做全量相等断言，也没有断言 Debian 复选框或标题文案，所以预计不受影响。`tests/test_vpn_config.py:535-560` 会按 `#   - type:` / `#     ` 前缀抽取 `examples/vpn/clash.yaml` 里的注释块再解析，改注释时必须保持这个格式（L5）。

---

## 5. 分级意见

### 阻断

无。

### 高

#### H1 预装端的「显式知情同意」实际上是隐式的，而且与常规归一化提示混在一起

**现状**：
- `static/preinstall.js:127-131` 的 `vpnConsentFields` 只要 `validated.normalization` 为真，就**自动**附带 `acknowledge_normalization: true`；
- `createPayload`/`resumePayload`（`:148`、`:160`）的 `confirmed` 参数在 `submit()`（`:505`）里写死为 `true`；
- 预装对话框没有归一化复选框，只有一行提示「本次配置需要归一化：请查看上方校验结果；点击确认也表示同意列出的变更」（`:294`、`:364`）和「同意并开始预装」按钮。

这是 `API_CONTRACT.md:55` 记载的既有设计，对「规则被替换」这类无害的归一化没问题，但套用到安全降级上有三个问题：

1. 后端 `acknowledge_normalization` 是**单个通用布尔值**。几乎所有完整的 Clash YAML 都会触发 rules/DNS/TUN/name 等告警，用户早已习惯直接点「同意」。新风险只是列表里的一条，排序按英文字母（`sorted(warnings)`），会落在 `Submitted…` 和 `Uploaded…` 之间。
2. 方案只改了 Debian 的复选框和标题文案，没有改预装的提示和按钮，也没有改后端 409 文案（`debian_registry.py:243`「该 VPN 配置包含规则/DNS/TUN 规范化替换」）。用户在报错里看不到证书风险。
3. 沿用 VM 节点（`input_mode=vm`）和继续配置 VPN 两条路径也同样是按钮即同意。

**为什么是高**：方案的目标 2 和 §4 宣称「必须经后端强制的知情同意」「用户未确认则不能绑定/开始」。后端确实强制了**某个** ack，但它不能证明用户看到并接受的是**证书风险**。这项功能的用户多在网络可能被主动劫持的环境（机场节点），中间人冒充节点是现实威胁，不是纸面威胁。

**修订建议**（至少做到第 1、2 条）：
1. 预装端（新建、继续配置、沿用 VM 三种情形）：只要 `summary.warnings` 含新告警，就把它**单独置顶并醒目显示**，再加一个**默认不勾选**的专用复选框，例如「我了解关闭证书校验的风险，仍要使用」。不勾选时「开始/继续」按钮不可用。同步修改 `:294` 的提示文案。
2. Debian 端：把新告警单独置顶显示（不和替换项混排），修改 `debian_registry.py:243` 的 409 文案（例如「该 VPN 配置包含需要确认的变更或风险……」）。
3. （推荐，可以另开 PLAN）后端增加专门的 `acknowledge_insecure_tls: true`，在 `oneclick` 的四处门禁和 `debian_registry._check_vpn_normalization` 中，对含新告警的票据单独要求它。需要同步 `oneclick.KEYS`/`RESUME_KEYS`、`debian_engine` 的两个 allowed 集合和 `API_CONTRACT.md`。如果这次不做，方案应**明确写出**「后端门禁是通用的，专项同意只在前端」这一取舍。

### 中

#### M1 socks5/http 无 TLS 时静默接受 `skip-cert-verify: true`，与 fail-closed 原则不一致

方案 §3.1 / T7 规定「接受但不写入」，还声称「与现状一致」。实际上现状是**拒绝**（`vpn_config.py:371-372`）。同一个函数里还有先例：http 无 TLS 时带 `sni` 会被拒绝（`:386-387`）。静默丢弃用户写的字段，违背了模块「Rejected constructs are not silently adopted」的原则（`VPN_CONFIG.md:46`）。而且这个组合没有任何实际用途：服务商只给自签证书的场景必然开着 TLS。

**建议**：TLS 未开启时继续拒绝 `skip-cert-verify: true`（报错文案可以改为「需要先启用 TLS」之类的固定文本）。这样 `tests/test_vpn_config.py:940`、`:977` 不用改，T7 改成「仍拒绝」。

#### M2 风险文案低估了暴露面

方案的中文文案只提到「冒充节点、截获节点密码并改变出口 IP；访问网站本身的 HTTPS 内容仍然端到端加密」。实际上，冒充入口节点的中间人等于掌握了整条代理隧道，还能做到：

- **看到全部访问目标**（域名/SNI、IP、端口）；
- **读取和篡改所有非 HTTPS 的明文流量**；
- 选择性阻断流量。

对链式配置，如果落地是明文 socks5/http，落地的凭据也会被看到。

另外，凭据不只是「密码」：vless/tuic 用的是 UUID。

**建议**：中文文案补上「可看到你访问的网站地址，可读取或篡改未加密（非 HTTPS）的流量」，「节点密码」改为「节点密码/UUID」。英文常量同步体现「can observe destinations and plaintext traffic」。

#### M3 回滚说明不完整：回滚不会撤销已部署的不安全配置

方案 §5 只讨论了未绑定票据（1 小时过期）和「预装 VM 私有配置在旧版重放时会被拒」。实际情况有三点：

1. **VM 启动不重放**。Debian 启动时 `debian_launcher.py:1158-1162` 和 `:1636-1640` 直接读 `vpn-bundle.json`，`read_vpn_bundle`（`debian_registry.py:194-221`）只做结构检查；预装 VM 只在 `prepare_environment` 和 `saved_private_config` 时重放。所以回滚到 v1.7.16 后，**已经创建的 VM 会继续以 `skip-cert-verify: true` 运行**，旧版界面也翻译不了这条告警。如果回滚的动机是安全问题，回滚本身达不到目的。
2. **已绑定的票据不会在 1 小时后过期**（`_decode_ticket:472-473` 只对未绑定票据检查年龄）。回滚时正在排队或处于「待配置 VPN」状态的预装任务，会在 `oneclick.py:1214` 或 `:1263` 的 `load_configuration` 重放时失败。
3. 只有「沿用 VM 节点」这一条路径会像方案说的那样被拒绝。

**建议**：§5 写明上述三点，并给出一个定位方法，列出哪些 VM 的 bundle 或私有配置里含 `skip-cert-verify: true`，以便回滚后提示用户换节点或重新绑定。

#### M4 前后端常量一旦不一致，风险会被静默降级为通用提示

两个前端遇到未知告警都会回落成「另有固定策略变更……」（`preinstall.js:479`、`debian.js:1339`）。新常量含撇号（`user's`），比其他告警更容易在 JS 字面量里抄错（转义、引号）。一旦键不匹配，用户看到的就是一句无害的通用提示，H1 的同意也就失去了意义。仓库里目前**没有**比对 Python `_SAFE_WARNINGS` 与两张 JS `WARNINGS` 表的测试。

**建议**：T13 改为跨语言断言。用 Python 测试读取两个 JS 文件，抽出 `WARNINGS` 的键，断言它们和 `vpn_store._SAFE_WARNINGS` 完全相等（或至少包含新常量），这样 node 不可用的环境也能跑。

#### M5 方案没有列出需要修改的既有测试断言

见 §4 的表。实施前应把这 4 个测试方法、10 个子项的「旧预期 → 新预期」和理由写进方案 §6，避免实施阶段出现「为了通过而改预期」的观感，也方便代码审查逐条对照。

### 低

- **L1 vless Reality 上的 `skip-cert-verify`**（未核实）：Reality 的服务端认证依赖 `reality-opts` 的公钥，不依赖 CA 证书链。按审查者对 Mihomo 的记忆，Reality 连接会自行处理证书校验，`skip-cert-verify` 可能是空操作，也可能改变回退时的校验语义。方案对 Reality 也照样放行并加告警。建议明确取舍：Reality 节点继续拒绝 `skip-cert-verify: true`（这里没有自签证书场景），或者给出 Mihomo 源码行号证明语义后再放行，并补一条用例。
- **L2 `_check_summary` 新约束只检查单向，威胁模型的表述也过头**：建议改为双向等价，即「summary 含新告警」当且仅当「重放结果含新告警」，保证 summary 如实反映配置。方案 §4 中「防止记录被改写……绕过知情同意」应改成「一致性/损坏检测」：同 UID 写入者同时补上告警，记录就能加载（原型已实测），这与 `vpn_store.py:260` 的现有威胁模型一致。
- **L3 实施细节**：`_tls` 拆开后，`disable-sni` 和 `skip-cert-verify` 必须**各自**做类型校验；签名变更要同时改 `:523`、`:535` 两个调用点和 `:516` 的元组解包；`vpn_store.py:28-31` 要导入新常量；`store_saved` 的 docstring（`:584-593`）要更新。原型已证明以上都可行。
- **L4 YAML 1.1 布尔值的跨平台差异**（未实测）：macOS 上的 Psych 会把 `skip-cert-verify: yes/on` 解析为 true，于是被接受并带告警；Windows 的 `safe_yaml.py:24`、`:181` 会把这些歧义布尔值直接拒绝。这是既有差异，但从此会表现为「同一份文件在 macOS 上关闭了证书校验、在 Windows 上报错」。建议在文档和模板注释里明确只写 `true`/`false`。
- **L5 文档漏项**：除方案 §3.5 已列的文件外，还需要改：`API_CONTRACT.md:54`（「summary has no warnings because nothing is replaced」与 `store_saved` 新行为矛盾）；`VPN_CONFIG.md:46` 的总括句「No … insecure TLS」，以及 `:51` 的同意说明；`examples/vpn/clash.yaml:5`（「不要关闭证书校验」）和 `:69`（AnyTLS 标题「不支持自签证书」）。改 `clash.yaml` 注释时要保持 `#   - type:` / `#     ` 前缀格式，否则 `tests/test_vpn_config.py:535-560` 的模板抽取测试会出错。
- **L6 版本号**：上次发版提交 `0c7fcec` 改了约 10 个文件（`bootstrap.py`、`debian_artifacts.py`、`install_app.py`、`manager.py`、两个测试、Windows 的 csproj/iss、两份 README）。方案只写了「`VERSION` → 1.7.17」，建议注明按既有发版清单执行。
- **L7 门禁测试覆盖**：T12 应逐个覆盖 `oneclick` 的四处门禁（`start`、`execute`、`resume`、`execute_resume`），以及 Debian 的新建（`:294`、`:340`）和绑定（`:402`），每处都用一张含新告警的票据。另外补一条 UI 用例：沿用 VM 节点时会显示新告警并要求确认。
- **L8 替代方案**（建议）：Mihomo 支持证书指纹钉扎（`fingerprint`）。对能拿到证书指纹的用户，这比关闭校验安全得多。方案把它列为非目标是可以的，但建议在告警或文档里提一句「如果服务商能提供证书指纹，优先用钉扎」，并尽快另开 PLAN。

---

## 6. 验证方式与结果

1. **读代码**：逐一阅读了 `vpn_config.py`、`vpn_store.py`，以及 `preinstall_runtime.py`、`oneclick.py`、`debian_registry.py`、`debian_engine.py`、`debian_launcher.py`、`manager.py`、`provisioning.py`、`static/preinstall.js`、`static/debian.js` 中与本方案相关的段落，还有相关测试和文档。
2. **基线测试**（仓库原样）：`python3 -m unittest tests.test_vpn_config tests.test_vpn_store`，共 115 个测试，1 个 ERROR（环境问题，见局限 4），跳过 9 个（没有 Ruby）。
3. **原型**（在 `$TMPDIR` 的副本里，没有写入仓库）：按方案 §3.1、§3.2 改了 `vpn_config.py` 和 `vpn_store.py`（不含 M1、L1 的修订），然后跑同一组测试，得到 4 个测试方法、10 个子项失败，详见 §4；`test_vpn_store` 全部通过。另外有一个 `test_json_template_has_no_nodes` 的 ERROR，是因为副本没有复制 `examples/` 目录，与方案无关。
4. **行为探针**（原型上）：6 种 TLS 协议加 socks5/http TLS，skip true 都输出 `True`、带告警、`normalization_required` 为真，无 DNS 重放逐字节相等；socks5 无 TLS 时输出没有该键；`disable-sni` 的类型和取值校验都保持；`store_submission → load_configuration → store_saved` 往返有效，`store_saved` 的 summary 只含新告警；同 UID 篡改并补上告警后记录能加载（L2）。
5. **没有做的**：JS 测试（没有 node）、依赖 Ruby 的 YAML 测试、Mihomo 源码核对、全量 `unittest discover`。

## 7. 最终结论

**需修订。** 后端设计（告警 → `normalization_required` → 既有门禁，加上 `_check_summary` 的一致性约束和 `store_saved` 的修正）是正确的，所有写入分支都已覆盖，原型验证可以落地。实施前需要：

- 补上 H1：预装端的专用风险确认，至少在前端做到，并更新提示和 409 文案；
- 处理 M1–M5：无 TLS 的 skip 继续拒绝、补全风险文案、写全回滚影响、加跨语言常量测试、在方案里列出既有测试的改动清单。

这些修订完成后可以直接实施，抽查修订点即可。
