# PLAN_009 (v2): `skip-cert-verify: true` 显式知情同意放行

- **版本**：v2（按独立方案审查 `REVIEW_PLAN_009` 结论「需修订；0 阻断 / 1 高 / 5 中 / 8 低」逐条修订；处理结果见文末「审查意见处理表」）
- **日期**：2026-12-10
- **主干基线**：`origin/main` @ `89ac6e4`（`v1.7.16`）
- **目标版本**：`v1.7.17`。**本次不改版本号、不发版**（`manager.py:52 VERSION = '1.7.16'` 及其余版本位置保持不变，见 §7）。
- **产品方向（负责人已定）**：默认仍拒绝；用户看到明确风险说明并**显式确认**后放行；`disable-sni`、私网/保留 IP、53 端口、远程规则集/脚本等其它防线一律不放开。

---

## 1. 背景、目标与非目标

### 1.1 背景
有用户购买的代理服务只提供自签证书，节点必须写 `skip-cert-verify: true`。当前 `vpn_config._tls`（基线 `vpn_config.py:327-329`）、`_chain_only_static`（基线 `:371-372`）与 `_anytls_static`（基线 `:400-401`）对此一律拒绝，整份配置无法使用。

### 1.2 目标
1. 节点**显式**写 `skip-cert-verify: true`（真布尔）时，原样写入私有配置，并在摘要中加入固定风险告警 `_INSECURE_TLS_WARNING`（因此 `normalization_required = true`）。
2. 该风险必须有**独立的知情同意**：前端为它置顶显示风险说明并提供默认不勾选的专用复选框；后端新增独立字段 `acknowledge_insecure_tls`，oneclick 全部 4 个入口与 Debian 全部 3 个检查点强制校验。通用的 `acknowledge_normalization` **不覆盖**这一风险。
3. 未写或写 `false` 时，输出与修复前**逐字节一致**。
4. 沿用已有 VM 的节点（`store_saved`）时，若其中仍有关闭校验的节点，必须**再次**确认。

### 1.3 非目标
- 不放开 `disable-sni: true`、私网/保留/文档 IP、53 端口、IPv6、providers/scripts/远程规则集、文件/路径指令、未审字段。
- 不支持证书指纹钉扎（`fingerprint`）、自定义 CA；钉扎比关闭校验安全得多，列为**优先**后续计划（建议另开 PLAN_010，见 L8）。
- VLESS Reality 不放开 `skip-cert-verify: true`（L1）。
- 未开 TLS 的 SOCKS5/HTTP 落地节点不接受 `skip-cert-verify: true`（M1，fail-closed，不静默丢弃）。
- 不改 `packet_policy.py`、`debian_policy.py`、`safe_yaml.py`、`preinstall_runtime.py`、`debian_launcher.py`、CSS、版本号。

---

## 2. 设计

### 2.1 数据流
```
用户 YAML / 表单 / 沿用 VM
  → vpn_config.parse_submission   （skip-cert-verify: true 原样保留 + 固定告警）
  → vpn_store.store_submission / store_saved   （摘要白名单 + 双向一致性检查）
  → UI 校验结果：告警置顶 + 专用复选框（默认不勾选）
  → 创建 / 继续 / 绑定请求：acknowledge_normalization:true + acknowledge_insecure_tls:true
  → oneclick.start / resume（受理前） → execute / execute_resume（worker 再查）
  → debian create（克隆前 + 发布锁内各一次） / bind（run.lock 内）
```

### 2.2 固定告警常量（英文，作为前端翻译表的键）
`vpn_config._INSECURE_TLS_WARNING`（`vpn_config.py:216`），含 ASCII 撇号 `node's`：

> TLS certificate verification is disabled (skip-cert-verify: true) for at least one node. Anyone on the network path to that node can impersonate it, capture the node's password/UUID, see every destination (domain/IP) you visit, read or modify all non-HTTPS traffic, and change your exit IP. Prefer a certificate that can be verified; certificate fingerprint pinning is safer than disabling verification.

中文风险说明（两份 JS 相同，M2）：有节点关闭了证书校验（skip-cert-verify: true）。到该节点的网络链路上的任何中间人都可以冒充节点、截获节点**密码/UUID**、看到你访问的**全部目标（域名/IP）**、**读取或篡改所有非 HTTPS 流量**，并改变你的出口 IP。仅在服务商只提供自签证书、且你接受这些风险时使用；更安全的做法是请服务商提供可校验的证书，证书指纹钉扎也比关闭校验安全（本版本尚不支持钉扎）。

### 2.3 独立确认字段
- 字段名：`acknowledge_insecure_tls`，只接受真布尔；只有字面 `true` 视为同意。
- 判定「需要该确认」：`vpn_store.insecure_tls_required(stored)`（`vpn_store.py:458`）= 摘要含该告警 **或** 任一节点 `skip-cert-verify is True`（纵深防御；摘要与节点已由双向一致性检查绑定）。
- 校验顺序：先查 `acknowledge_insecure_tls`，再查通用 `acknowledge_normalization`（错误更具体）。`execute_resume` 为保持既有错误码 `unconfirmed-vpn-resume-configuration`，先查通用确认、再查独立确认。
- 前端只在需要时发送该字段，因此不含该风险的请求体与修复前完全一致（也利于回滚，见 §5）。

---

## 3. 实现清单

### 3.1 `vpn_config.py`
- 新增常量 `_INSECURE_TLS_WARNING`（`:216`）。
- `_tls(raw, node, key, default_name, warnings)`（`:338`）拆分两项检查，**各自独立做类型校验**（L3）：先 `skip-cert-verify` 再 `disable-sni`；`disable-sni: true` 仍以原文案拒绝；`skip-cert-verify` 的值原样写入输出，为 `true` 时加告警。
- 两个调用点都补上 `warnings` 参数：HTTP-TLS 落地（`:546`）与加密协议（`:560`）（L3）。
- `_chain_only_static`（`:388`）：`skip-cert-verify` 做类型校验；**未开 TLS 时为 `true` 仍拒绝**（M1）；返回值扩为四元组 `(tls_enabled, username, password, insecure)`，`_node` 中的解包（`:539`）同步更新（L3）；SOCKS5-TLS 写入该值并在为 `true` 时加告警。
- `_anytls_static`（`:419`）：只做类型校验，不再拒绝 `true`；输出与告警由 `_tls` 统一处理。
- `_plan_chain`（`:466`）：VLESS 带 `reality-opts` 且 `skip-cert-verify: true` 时在 Phase 1（任何 DNS 之前）拒绝（L1）；`_node` 的 Reality 分支（`:598`）再兜底一次。

### 3.2 `vpn_store.py`
- 从 `vpn_config` 导入 `_INSECURE_TLS_WARNING`（`:28-31`，L3），并加入 `_SAFE_WARNINGS`（`:46-49`）。
- `_check_summary` 增加**双向一致性检查**（`:450-455`，L2）：摘要含该告警 ⇔ 重放节点得到该告警。它与 `_record_digest` 一样只防损坏或记录错配，**不是**对同 UID 写入者的认证（同 UID 写入者可同时改节点与摘要，这与 `:260` 的既有模型一致，测试中明确覆盖）。
- 新增只读辅助 `insecure_tls_required(stored)`（`:458`），供所有门禁使用。
- `store_saved`（`:603`）：其它告警照旧清空；**保留**该告警并令 `normalization_required = true`，沿用 VM 节点时须再次确认两项；docstring 已同步（L3）。

### 3.3 `oneclick.py`
- `INSECURE_TLS_ACK = 'acknowledge_insecure_tls'` 加入 `KEYS` 与 `RESUME_KEYS`（`:49-52`）。
- `validated_request`：类型校验（`invalid-insecure-tls-consent`，`:326`）；`defer_vpn` 时与其它 VPN 确认一样互斥（`:320`）。
- `_resume_fields`：类型校验（`:538`）。
- 新增 `_require_vpn_consent(stored, details)`（`:241`），四个入口全部校验：`start`（`:417`）、`resume`（`:564`）、worker `execute`（`:1228`）、worker `execute_resume`（`:1277`）。错误码 `explicit-insecure-tls-consent-required`。

### 3.4 Debian：`debian_registry.py` / `debian_engine.py`
- `_check_vpn_normalization(..., acknowledge_insecure_tls)`（`debian_registry.py:231-259`）先查独立确认，返回 409 `insecure_tls_ack_required`；通用 409 `normalization_ack_required` 文案改为覆盖全部规范化类别（含关闭证书校验），不再只写规则/DNS/TUN（H1）。
- 三个检查点全部传入新字段：创建克隆前（`:307`）、创建发布锁内（`:354`）、绑定（`:418`）。
- `debian_engine.create_vm` / `bind_vpn` 接受并做布尔类型校验（`debian_engine.py:1261-1336`）。
- 新增只读 `insecure_tls_vm_names(state_dir)`（`debian_registry.py:537`），回滚前用于列出受影响的 Debian VM（M3）。
- `manager.py` 原样转发请求体，无需改动。

### 3.5 前端与文档（L5）
- `static/preinstall.js`：新增 `INSECURE_TLS_WARNING` 常量与翻译；校验结果中出现该告警时（新建、继续配置 VPN、沿用已有 VM 节点三种路径），在对话框顶部（标题与说明之后）显示 `#preinstall-insecure-tls` 风险框与默认不勾选的 `#preinstall-ackInsecureTls` 复选框；未勾选时最终按钮不可用，`createPayload`/`resumePayload` 也会抛错；任何节点输入变化都会清除勾选。归一化提示（原 `:294`）补充说明「关闭证书校验的风险不在此列，须单独勾选」。告警列表中该项排在首位。
- `static/debian.js`：翻译表同步；绑定对话框里该风险置顶在告警框内，配专用复选框，未勾选时不能保存；请求体加 `acknowledge_insecure_tls: true`。若除该风险外没有其它替换项，则隐藏空的通用替换清单及其复选框，只显示专用复选框（请求仍同时带两个确认字段，因为后端摘要的 `normalization_required` 为 true）。
- `API_CONTRACT.md`：`/vpn/validate`（含沿用 VM 不再「必无告警」）、`/create`、`/resume`、Debian `create`/`vpn` 路由新增字段与 409 码。
- `VPN_CONFIG.md`：新增「Certificate verification」一节；更新 AnyTLS、SOCKS5、HTTP 行、拒绝清单、`store_saved` 段与模板段；说明 Reality 与未开 TLS 落地节点仍拒绝；**只写 `true`/`false`**（L4）。
- `examples/vpn/clash.yaml`：只改文件头第 3 步与 AnyTLS 标题注释；**未改**任何 `#   - type: `、`#     `、`# chain: ` 前缀行，保持 `tests/test_vpn_config.py:535-590` 模板测试依赖的格式（L5）。各节点块仍为 `false`。
- `examples/vpn/AI-fill-prompt.txt`：只有用户明确说明自签时才写 `true`，并提醒风险；Reality 不写 `true`；布尔只写 `true`/`false`。

---

## 4. 安全边界

| 场景 | 修复后 |
|---|---|
| 未写或 `skip-cert-verify: false` | 与修复前逐字节一致（测试以基线哈希锁定，22 个用例） |
| `skip-cert-verify: true`（tuic/trojan/vless-TLS/hysteria2/anytls，HTTP/SOCKS5 且 `tls: true`） | 接受；原样写入；固定告警；需 `acknowledge_normalization` + `acknowledge_insecure_tls` |
| `skip-cert-verify: true` + VLESS Reality | 拒绝（Phase 1，无 DNS） |
| `skip-cert-verify: true` + SOCKS5/HTTP 未开 TLS | 拒绝（Phase 1，无 DNS） |
| `disable-sni: true` | 拒绝（原文案） |
| 非布尔值（`'true'`、`1`、`None`、`yes`…） | 拒绝 |
| 私网/保留 IP、53 端口、IPv6 | 拒绝（与是否写 `true` 无关） |
| providers/scripts/远程规则集/文件指令/未审字段 | 拒绝 |
| 摘要与节点不一致（任一方向） | 票据读取与认领均拒绝 |
| 沿用 VM 节点 | 保留告警，须再次确认两项 |

另：网络围栏只放行入口节点端点，与是否校验证书无关；关闭校验不改变围栏、DNS 或路由策略。

---

## 5. 回滚（回到 1.7.16）

1. **已创建的 VM 不会重放配置**。Debian 启动器直接读取 `vpn-bundle.json`（`debian_launcher.py:1158-1162`），Tart 预装 VM 启动时的 `validate_environment` 也不重放节点；因此回滚后，已用 `skip-cert-verify: true` 创建或绑定的 VM **继续以关闭校验的方式运行**。旧版界面不认识该告警，只会显示通用的「另有固定策略变更」，不再有风险提示。Tart VM 的节点还已由用户导入客机内的 Clash Verge，回滚宿主不会改动客机。
2. **已绑定的票据不会过期**（只有未绑定票据 1 小时过期）。旧版读取含 `true` 的票据时，重放解析会失败（`网络配置记录无效`）。
3. **在途任务**：
   - 已排队、尚未执行的预装任务：旧版 worker 在 `oneclick.py`（基线 `:1214`）读取票据即失败，任务记为失败（`vpn-configuration-unavailable`），暂存盘保留，可归档后重建。
   - 已排队的「继续配置 VPN」任务：旧版 `_resume_fields` 不认识 `acknowledge_insecure_tls`，在基线 `:1261-1265` 失败（`explicit-vpn-resume-consent-required`），暂存盘保留（`recovery_required`），可归档后重做。
   - 不含该风险的任务不受影响：前端只在需要时发送新字段。
   - 旧版「沿用这台 VM 的节点」对含 `true` 的 VM 会重放失败，提示「无法沿用这台 VM 的节点」。
4. **列出含 `skip-cert-verify: true` 的 VM**（只读，回滚前后都可用；私有配置均以 `indent=2` 的 JSON 写入）：
   - 新版本内：`debian_registry.insecure_tls_vm_names(state_dir)` 返回 Debian VM 名称（读不出的配置也列出）。
   - macOS（`STATE="$HOME/Library/Application Support/GoldVMManager"`）：
     - Debian：`grep -l '"skip-cert-verify": true' "$STATE"/debian/vms/*/vpn-bundle.json "$STATE"/debian/vms/*/mihomo-config.json 2>/dev/null`；目录名是 `vm_id`，在 `"$STATE"/debian-registry.json` 中对应 VM 名称。
     - Tart 预装：`grep -l '"skip-cert-verify": true' "$STATE"/environments/*/installers/'Clash 节点配置.yaml' 2>/dev/null`；目录名是 `environment_id`，在 `"$STATE"/registry.json` 的 `vms` 中对应 VM 名称。
   - Windows（PowerShell）：`Select-String -List -Pattern '"skip-cert-verify": true' -Path "$env:LOCALAPPDATA\GoldVMManager\debian\vms\*\vpn-bundle.json"`。
5. **回滚后消除风险**：Debian VM 用不含 `true` 的新票据重新绑定，或删除该 VM；Tart VM 需在客机 Clash Verge 内替换节点，或删除该 VM。

---

## 6. 测试矩阵

### 6.1 既有断言变更（旧 → 新；审查 M5 点名的 10 处）

| 位置（基线行号） | 旧期望 | 新期望 | 理由 |
|---|---|---|---|
| `test_vpn_config.py:192`（`test_no_insecure_tls_or_disabled_sni`，tuic） | `skip-cert-verify: true` 拒绝，含 `Insecure TLS` | 接受；输出 `true`；含固定告警；`normalization_required=true` | 产品决定：显式确认后放行 |
| 同上（trojan） | 同上 | 同上 | 同上 |
| 同上（vless-TLS） | 同上 | 同上 | 同上（Reality 另测仍拒绝） |
| 同上（hysteria2） | 同上 | 同上 | 同上 |
| 同上（anytls） | 同上 | 同上 | 同上 |
| `:193`（未写时输出 `false`） | 不变 | 不变 | 默认行为不变 |
| `:194`（`disable-sni: true` 拒绝） | 不变 | 不变 | 其它防线不放开 |
| `:940`（SOCKS5 未开 TLS + `true` 拒绝） | 拒绝 | **不变**（仍拒绝） | M1：fail-closed，不静默丢弃 |
| `:941`（SOCKS5 `tls: true` + `true` 拒绝） | 拒绝 | 从拒绝列表移出；改由 `PLAN009InsecureTLSTests` 断言接受并告警 | 开 TLS 时该选项有效，按产品决定放行 |
| `:942`（HTTP `tls: true` + `true` 拒绝） | 拒绝 | 同上 | 同上 |
| `:977`（SOCKS5 未开 TLS + `true` 在 Phase 1 拒绝且零 DNS） | 拒绝 | **不变** | M1 |
| `:1259`（AnyTLS `true` 属 Phase 1 拒绝） | 拒绝，含 `Insecure TLS` | 移出 Phase 1 拒绝列表；改由新测试断言接受并告警；错误类型的值（`'false'`、`0`）仍在 Phase 1 拒绝 | 同上 |

实际改动 3 个既有方法共 8 处断言（:192×5、:941、:942、:1259）；:940、:977 按 M1 保持原断言，未改。另在 `:940` 所在列表**新增**一条「HTTP 未开 TLS + `true` 拒绝」。未删除或跳过任何其它测试。

### 6.2 新增测试

| 编号 | 测试 | 覆盖 |
|---|---|---|
| T1 | `test_vpn_config.PLAN009InsecureTLSTests.test_default_output_is_byte_identical_to_the_previous_release` | 22 个默认用例（未写/`false`，含 Reality、链式 SOCKS5/HTTP 有无 TLS）与基线 `89ac6e4` 输出的 SHA-256 一致 |
| T2 | `…test_warning_text_names_every_reviewed_risk` | 告警文案含冒充、密码/UUID、全部目标、非 HTTPS、出口 IP、指纹钉扎 |
| T3 | `…test_explicit_true_is_kept_with_warning_and_same_endpoints` | 5 种 TLS 协议接受；端点不变；重放一致 |
| T4 | `…test_tls_chained_exits_keep_explicit_true_with_warning` | SOCKS5/HTTP 开 TLS 时接受并告警 |
| T5 | `…test_other_guards_still_reject_even_with_explicit_consent_flag` | 未开 TLS 的 SOCKS5/HTTP、Reality（零 DNS）；`disable-sni`、私网/CGNAT IP、53 端口、`ca`、`fingerprint`、`rule-providers`、`script` |
| T6 | `…test_skip_cert_verify_must_be_a_real_boolean_everywhere` | 各协议及 SOCKS5/HTTP 的非布尔值；`disable-sni` 非布尔 |
| T7 | `…test_yaml_upload_keeps_other_warnings_and_adds_the_risk_warning` | YAML 路径多告警合并 |
| T8 | `test_vpn_store.PLAN009InsecureTLSStoreTests.test_js_translation_keys_exactly_match_the_python_allowlist` | 从两个 JS 文件解析 `WARNINGS` 键，与 `_SAFE_WARNINGS` 精确比对，并核对 JS 常量（M4） |
| T9 | `…test_insecure_ticket_round_trips_with_its_warning` | 票据往返；`insecure_tls_required` |
| T10 | `…test_summary_warning_must_match_the_replay_in_both_directions` | 双向一致性检查；同用户同时改写节点与摘要仍可读取（如实体现其边界，L2） |
| T11 | `…test_reusing_a_vms_insecure_nodes_requires_consent_again` | `store_saved` 保留告警；安全 VM 仍无告警 |
| T12a | `test_oneclick.PLAN009InsecureTLSGateTests.test_start_gate_…` | `start` 门禁：缺失、`false`、非布尔、只给独立确认；认领前拒绝 |
| T12b | `…test_execute_gate_rechecks_the_stored_request` | worker `execute` 门禁 |
| T12c | `…test_resume_gate_…` | `resume` 门禁 |
| T12d | `…test_execute_resume_gate_rechecks_the_resume_record` | worker `execute_resume` 门禁 |
| T12e | `…test_reusing_a_vms_insecure_nodes_needs_both_consents_again` | 沿用 VM 节点后创建仍要求两项确认 |
| T12f | `…test_safe_ticket_and_deferral_are_unchanged` | 安全票据不需新字段；`defer_vpn` 互斥 |
| T13a | `test_debian_engine.PLAN009DebianInsecureTLSGateTests.test_create_first_check_…` | Debian 创建第 1 检查点（克隆前，未克隆、票据未认领、非布尔 400） |
| T13b | `…test_create_second_check_under_publish_lock_also_requires_the_ack` | 第 2 检查点（发布锁内）单独生效，无残留 VM |
| T13c | `…test_bind_requires_insecure_tls_ack_and_lists_the_vm` | 绑定检查点；`insecure_tls_vm_names` |
| T14 | `tests/test_preinstall_ui.js` 两个 `PLAN_009` 用例 | 沿用 VM 路径置顶风险 + 专用复选框；继续配置路径；改输入清除勾选（**本环境无 node，未运行**） |

变异检查（只在临时副本中做，不提交）：逐一去掉上述 4 个 oneclick 门禁、3 个 Debian 检查点、双向检查的任一方向、`store_saved` 的保留逻辑、未开 TLS 的拒绝、Reality 的拒绝、告警添加，共 13 个变异，均被对应测试捕获。

### 6.3 本次验证结果
全量 `python3 -m unittest discover -s tests`（Linux 沙箱，Python 3.13）：本改动 **1110 个测试，63 失败 / 276 错误 / 35 跳过**；未改快照 `89ac6e4` **1090 个测试，64 失败 / 276 错误 / 35 跳过**。本改动下失败或出错的 339 个测试在未改快照中同样失败（环境原因：临时目录父目录不满足 `unsafe-parent` 检查、缺少 macOS 工具与 `/usr/bin/ruby`、`ArtifactManifest.url` 夹具等）；快照多出的 1 个失败（`DeferredWorkerTests.test_wrong_job_missing_consent_or_changed_disk_never_claims_ticket`）不稳定，在两棵树中单独运行均 5/5 通过。新增 20 个测试全部通过。本机没有 `/usr/bin/ruby`，依赖 Ruby 的模板与 YAML 测试被跳过；另用 Windows 版 `safe_yaml.py` 按模板测试相同的规则核对了 `examples/vpn/clash.yaml` 的 7 个节点块与链式块（临时脚本，不提交）。本机没有 node，`tests/*.js` 未运行。

---

## 7. 发版（本次不做）
本次不改 `manager.py:52 VERSION` 等任何版本位置。仓库中没有独立的发版清单文件；上一次版本提升 `0c7fcec`（1.7.16）改动了以下文件，发 1.7.17 时应以此为清单：`README.md`、`README.en.md`、`bootstrap.py`、`debian_artifacts.py`、`install_app.py`、`manager.py`、`tests/test_clipboard_defaults.py`、`tests/test_host_tools.py`、`windows/GoldVMManager/GoldVMManager.csproj`、`windows/installer.iss`（L6）。

## 8. 未做 / 遗留
- 没有对真实自签证书节点做端到端连通验证（Mihomo v1.19.33/34 各协议对该字段的运行时行为未在本次实测）。
- `tests/test_debian_ui_regressions.js` 未新增用例（其 DOM 夹具较重，且本机无 node，无法验证）；Debian 门禁由 Python 测试覆盖。
- 证书指纹钉扎：建议尽快另开 PLAN_010（L8）。

---

## 审查意见处理表（REVIEW_PLAN_009）

| 编号 | 严重 | 位置 | 处理 | 理由 | 对应改动 |
|---|---|---|---|---|---|
| H1 | 高 | `static/preinstall.js:127` | 采纳 | 风险不能淹没在通用归一化列表里，也不能由最终按钮隐含 | 前端：新建 / 继续 / 沿用 VM 三条路径置顶风险框 + 默认不勾选的专用复选框，未勾选不能开始/继续（§3.5）；`:294` 提示改写；Debian 弹窗同理。后端：独立字段 `acknowledge_insecure_tls`，oneclick 4 个入口（§3.3）与 Debian 3 个检查点（§3.4）强制校验；`debian_registry` 409 文案更新并新增 `insecure_tls_ack_required`。测试 T12a-f、T13a-c、T14 |
| M1 | 中 | `vpn_config.py:371` | 采纳 | 静默丢弃安全选项违背 fail-closed | 未开 TLS 的 SOCKS5/HTTP 写 `true` 仍拒绝（Phase 1，零 DNS）；`:940`、`:977` 原断言保持；T5 |
| M2 | 中 | `static/debian.js:111` | 采纳 | 原文案漏了流量可见/可改，且凭据不只是密码 | 中英文均补充全部访问目标、非 HTTPS 可读可改、「密码/UUID」、指纹钉扎建议（§2.2）；T2、T8 |
| M3 | 中 | `debian_launcher.py:1158` | 采纳 | 回滚影响需如实说明 | §5 补全：已创建 VM 不重放、绑定票据不过期、在途任务失败点与后果、旧版沿用失败；提供 grep / PowerShell 命令和只读 `insecure_tls_vm_names` |
| M4 | 中 | `static/preinstall.js:479` | 采纳 | 键不一致会把风险静默显示成无害提示 | T8 从两个 JS 文件解析 `WARNINGS` 键并与 `_SAFE_WARNINGS` 精确比对，同时比对 JS 常量；已用弯撇号做反例验证能捕获 |
| M5 | 中 | `tests/test_vpn_config.py:189` | 采纳 | 既有断言的变化需要说明理由 | §6.1 旧→新对照表（10 处逐条） |
| L1 | 低 | `vpn_config.py:571` | 采纳（保持拒绝） | 无法引用 Mihomo 源码行证明 Reality 下该字段的行为 | `_plan_chain` Phase 1 拒绝 + `_node` 兜底；VPN_CONFIG.md 说明；T5 |
| L2 | 低 | `vpn_store.py:438` | 采纳 | 单向检查与「防绕过」表述不符 | 改为双向；文档与注释如实写为一致性检查、非同 UID 认证；T10 覆盖两个方向及其边界 |
| L3 | 低 | `vpn_config.py:327` | 采纳 | 实现细节需在方案中列明 | §3.1/§3.2 列出独立类型校验、两个调用点、元组解包、导入、`store_saved` docstring |
| L4 | 低 | `safe_yaml.py:24` | 采纳（文档） | macOS Psych 与 Windows 解析 `yes/on` 不一致 | VPN_CONFIG.md、模板、AI 提示词均写明只用 `true`/`false`；不改解析器（不在允许范围，且会影响其它字段） |
| L5 | 低 | `API_CONTRACT.md:54` | 采纳 | 文档与新行为矛盾 | §3.5：API_CONTRACT、VPN_CONFIG、模板（保持测试依赖的前缀格式）、AI 提示词 |
| L6 | 低 | `manager.py:52` | 采纳 | 版本提升涉及约 10 个文件 | §7 指向 `0c7fcec` 的文件清单；本次不改版本 |
| L7 | 低 | `oneclick.py:402` | 采纳 | 门禁需逐个测试 | T12a-d（oneclick 4 个）、T13a-c（Debian 3 个）各一条带新告警票据的测试；T12e/T11 证明沿用 VM 要求再次确认；T14 为 UI 测试（未运行）；变异检查逐一确认 |
| L8 | 低 | `vpn_config.py:351` | 采纳（文案）/ 延后（实现） | 钉扎更安全，但不在本次范围 | 告警、UI、文档、模板均建议优先用可校验证书或指纹钉扎；建议另开 PLAN_010 |

**产品负责人倾向**（随任务给出）：H1 采纳并加后端独立字段；SOCKS5/HTTP 未开 TLS 恢复拒绝；Reality 保持拒绝；风险文案补全；双向一致性检查；JS 键比对测试；每个门禁各有测试；回滚章节补全；文档提示只写 `true`/`false`。以上均已按此执行，没有不采纳项。
