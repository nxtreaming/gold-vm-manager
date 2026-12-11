# REVIEW_CODE_009：`skip-cert-verify: true` 显式知情同意放行 — 独立代码与安全审查

- **被审对象**：分支 `fix/insecure-tls-opt-in`，提交 `5c43971`（负责人随任务给出的核心代码 diff，`-U0`）
- **对照基线**：`origin/main` `89ac6e4`（即本工作区快照）
- **审查日期**：2026-12-10
- **审查方式**：只读。只新增本报告，没有改动任何生产代码、测试或方案文件。
- **涉及文件**：`vpn_config.py`、`vpn_store.py`、`oneclick.py`、`debian_engine.py`、`debian_registry.py`、`static/debian.js`、`static/preinstall.js`

## 结论：**APPROVE WITH REVISIONS**

安全边界成立。没有发现阻断级或高危问题。

- 默认值（不写或写 `false`）的输出与修复前逐字节一致。
- `disable-sni: true`、VLESS Reality + `skip-cert-verify: true`、未开 TLS 的 `socks5`/`http` + `skip-cert-verify: true`，以及各类非布尔值，仍然全部被拒绝。
- 单独的 `acknowledge_insecure_tls` 在 oneclick 的 4 个门禁和 Debian 的 3 个检查点都强制校验，而且必须字面等于 `True`。
- `_check_summary` 的双向一致性检查能拦下“去掉告警”和“凭空加告警”两种被改过的记录。
- `store_saved`（沿用已有 VM 的节点）会保留这条告警，因此两种确认都必须重新给出。

需要在合并或发版前处理或确认 3 条“中”级意见：回滚辅助函数没有入口且不覆盖 macOS VM；文档和 API 契约是否已同步；分支测试是否已更新。另有 7 条“低”级意见。

| 级别 | 数量 |
|---|---|
| 阻断 | 0 |
| 高 | 0 |
| 中 | 3 |
| 低 | 7 |

### 审查的局限（请先读）

1. **只拿到核心代码 diff。** 分支里的测试、文档（`VPN_CONFIG.md`、`API_CONTRACT.md`、`SECURITY.md`、`examples/`）和 PLAN_009 本身都不在给出的 diff 里，仓库快照里也没有 `docs/plans/PLAN_009*`。所以对“测试已更新”“文档已同步”只能列为待确认（见 M2、M3）。
2. **前端只读了代码，没有运行。** 环境里没有 `node`，`tests/test_preinstall_ui.js`、`tests/test_debian_ui_regressions.js` 没跑。
3. **Mihomo 上游行为没有核对**，包括 `skip-cert-verify` 在各协议、Reality 下的实际语义。
4. **工作区没有 `git`。** 后端验证的做法是：把基线 `*.py` 和 `tests/` 复制到 `$TMPDIR`，用自写脚本把上面 diff 的 Python 部分按 `-U0` 应用上去。应用时逐行核对了每个 hunk 的删除行，全部与基线一致；注释行做了缩写，不影响逻辑。然后对补丁版和基线版跑同一组探针。仓库本身没有被改动。

### 实际执行的验证

| 验证 | 结果 |
|---|---|
| 解析探针：`tuic`/`vless`/`trojan`/`hysteria2`/`anytls` 各测缺省、`false`、`true`、`"true"`、`1`；`disable-sni`；Reality ± `skip-cert-verify`；`socks5`/`http` 的未开 TLS、`tls:false`、`tls:true` 各配 `true`/`false`/字符串 | 所有缺省和 `false` 的用例，`private_config` 的 JSON 与基线逐字节相同。只有 5 种 TLS 协议，以及 `socks5`/`http` 在 `tls: true` 下的 `skip-cert-verify: true` 从“拒绝”变为“接受并带 `_INSECURE_TLS_WARNING`、`normalization_required: true`”。其余用例与基线一样被拒绝。 |
| 存储与门禁探针（`store_submission` → `load_configuration` → `_require_vpn_consent` / `validated_request` / `_resume_fields` / `_check_vpn_normalization` / `store_saved`） | 结果见第 2、3 节，全部符合预期。 |
| 篡改探针：重算 `record_digest` 后，把不安全票据摘要里的告警删掉，或给安全票据的摘要加上该告警 | 两种都被 `_decode_ticket` 以 `_INVALID_RECORD` 拒绝。 |
| 现有测试：补丁版对比基线 | `test_vpn_store` 34 个用例通过。`test_vpn_config` 在补丁版下多了 8 个失败，都是断言“`skip-cert-verify: true` 必须被拒绝”的旧用例（`test_no_insecure_tls_or_disabled_sni` 5 种协议、AnyTLS T-05 case 25、链式 `socks5`/`http` + TLS 各 1 个），这是预期中的语义变化。另有 1 个 error 是我没复制 `examples/` 造成的，基线也有 1 个同类环境 error。`test_oneclick`、`test_debian_engine`、`test_preinstall_runtime` 在基线和补丁版上失败数完全相同（9 / 4 / 67，都是 macOS 环境依赖），没有新增失败。 |

---

## 1. 安全边界逐项核对（`vpn_config.py`）

| 检查点 | 结论 | 依据 |
|---|---|---|
| 默认输出与修复前逐字节一致 | 成立 | `_tls` 写的是 `node['skip-cert-verify'] = insecure`，缺省时为 `False`，字段位置和值都没变。`socks5`+TLS 分支同理。没有 TLS 的 `socks5`/`http` 仍然不输出这个键。探针结果逐字节一致。 |
| `disable-sni: true` 仍被拒 | 成立 | `_tls` 把原来的短路 `or` 拆成两次独立的 `_boolean`，`disable-sni` 为真时仍走原来的 `_fail`。`tuic` 仍固定输出 `disable-sni: False`。`vless`/`trojan` 不在 `_OPTIONS` 白名单里，会被当作未知字段拒绝。同时写了非布尔 `disable-sni` 和 `skip-cert-verify: true` 时，报错从“Insecure TLS”变成“boolean invalid type”，但仍是拒绝。 |
| VLESS Reality + `true` 被拒 | 成立，有两层 | 第一层在 `_plan_chain`（Phase 1，任何 DNS 之前）：`kind == 'vless' and 'reality-opts' in raw and _boolean(...)`。只要有 `reality-opts` 键就会触发，不依赖它的结构是否合法。第二层在 `_node` 的 Reality 分支：`node['skip-cert-verify'] is not False` 时拒绝。由于 `_tls` 在 Reality 分支之前执行，这个键一定存在，所以这层兜底确实有效。 |
| 未开 TLS 的 `socks5`/`http` + `true` 被拒 | 成立 | `_chain_only_static` 里 `insecure and not tls_enabled` 时 `_fail`。`tls` 缺省和显式 `tls: false` 都已测，都在 Phase 1 拒绝，不会静默丢掉这个选项。 |
| 非布尔值被拒 | 成立 | 所有读取都经过 `_boolean`（要求 `type(value) is bool`）。`_anytls_static` 保留了这次类型检查（返回值不再使用），`_tls` 会再检查一次。 |
| `ss` | 不受影响 | `ss` 的 `_OPTIONS` 里没有 `skip-cert-verify`，写了仍按未知字段拒绝。 |
| 告警必然出现 | 成立 | 所有接受 `true` 的路径（`_tls` 和 `socks5`+TLS 分支）都执行 `warnings.add(_INSECURE_TLS_WARNING)`。`normalization_required = bool(warnings)`，所以一定为真。 |
| 下游重放 | 一致 | `vpn_store._check_policy`、`preinstall_runtime._private_config` 都用 `parse_submission` 重放，现在会接受同一份节点。全仓搜索后，没有其他宿主端或客机端组件要求 `skip-cert-verify == False`。`provisioning.py` 是另一套旧路径，不受影响。 |

## 2. 票据完整性（`vpn_store.py`）

- **`_SAFE_WARNINGS`** 加入了新告警。新代码写出的摘要能通过白名单检查。
- **`_check_summary` 双向检查**：`(W in summary) is (W in normalized)`。重放的是存储里的节点，`_tls` 是否产生告警只取决于节点上的 `skip-cert-verify`，所以两个方向都成立。篡改探针确认两个方向都会拒绝。注释说明了这只防损坏或错配，不防同 UID 的写入者，与 `_record_digest` 的定位一致。
- **`insecure_tls_required`**：摘要和节点任一方显示不安全就返回真（纵深防御）。人为构造“摘要为空、节点为 `true`”的对象，仍返回 `True`。对非 dict、非 list 输入都做了防御。
- **`store_saved`**：`kept` 只保留不安全告警，并据此设置 `normalization_required = bool(kept)`。探针结果：不安全配置返回 `warnings=[W]`、`normalization_required=True`；安全配置仍是 `[]`、`False`，与修复前相同。调用 `_check_summary(summary, normalized.summary)` 时，replay 里一定也有 W，所以双向检查能通过。**沿用节点的路径因此需要两次确认，没有漏洞。**
- **升级兼容**：旧票据不可能带 `true`（以前会被拒绝），双向检查对它们恒成立，不会让存量票据失效。**回退兼容**：旧代码重放带 `true` 的票据或保存配置会失败，属于安全失败（fail closed）。

## 3. 门禁完整性

### oneclick（4 个门禁）

| 门禁 | 校验 | 结论 |
|---|---|---|
| `start` | `_require_vpn_consent(stored, d)` | 成立 |
| `resume` | `_require_vpn_consent(stored, details)` | 成立 |
| `execute`（worker） | `_require_vpn_consent(stored, d)`，`d` 读自 `request.json`，随后 `validated_request` 再查一遍，并有 `stored-request-changed` 比对 | 成立 |
| `execute_resume`（worker） | 内联的 `_need(... INSECURE_TLS_ACK is True ...)`，写在原有的“归一化 + 绑定”检查之后 | 成立（写法不统一，见 L1） |

- `KEYS`、`RESUME_KEYS` 加入了新键。`validated_request`、`_resume_fields` 都要求它是 `bool`，`'true'` 会被拒绝（已测）。
- 延后配置 VPN（`defer_vpn`）的请求禁止携带这个键，连 `False` 也不行（已测）。
- 判定条件是 `details.get(...) is True`，`1` 这类真值不会被接受（已测）。
- 先检查不安全 TLS 确认，再检查归一化确认。只给其中一个都会被拒（已测四种组合）。
- `manager.py` 对 `/api/preinstall/create|resume` 不做额外的键过滤，新键能原样到达上面这些门禁。

### Debian（3 个检查点）

- `create_debian_vm` 的 Phase 1（`state_lock` 内、克隆磁盘之前）和 Phase 3（重新加锁、`claim_configuration` 之前），以及 `bind_debian_vpn`（`run.lock` 内），三处都把 `acknowledge_insecure_tls` 传给了 `_check_vpn_normalization`。
- 在 `_check_vpn_normalization` 里，不安全检查排在归一化检查之前，用的是 `is not True`，返回 409 和独立错误码 `insecure_tls_ack_required`。探针：只给归一化确认时返回 `insecure_tls_ack_required`；只给不安全确认时返回 `normalization_ack_required`；两者都给才放行。
- `DebianController.create_vm` 和 `bind_vpn` 都把新键加进了白名单，并检查 `type(...) is bool`。

### 前端两处专用复选框

- **`preinstall.js`**：`check(insecureBox, 'ackInsecureTls', …)`。`check()` 的默认值是 `checked = false`，`defaults` 快照在它之后才取。这个键不在 `vpnKeys` 里，所以勾选它不会让票据失效，只触发 `update()`。`vpnConsentFields` 要求 `validated.insecureTls !== true || insecureTlsAck === true`，且只有 `insecureTls === true` 时才发送这个键。最终的“同意并开始”按钮不代表勾选了它。
- **`debian.js`**：`insecureInput` 新建时未勾选。每次校验后，以及 `resetTicket` 时都会强制设为 `false`。提交前有单独的 `pendingInsecureTls && !insecureInput.checked` 拦截。
- 两处都把风险说明置顶，带 `role="alert"`。`preinstall.js` 还把它加进了提交按钮的 `aria-describedby`。

## 4. 前端状态重置

| 场景 | `preinstall.js` | `debian.js` |
|---|---|---|
| 修改任一 VPN 输入 | `changed()` → `invalidate()` 清除勾选 | `input`/`change` → `resetTicket()` 清除勾选 |
| 切换输入方式或节点来源 | `syncInputMode` → `invalidate` | `setMode` → `resetTicket` |
| 切换“暂不配置 VPN” | `clearVpnInputs` → `invalidate`；复选框被禁用且隐藏 | 不适用 |
| 票据过期 | `update()` → `invalidate('节点校验已过期…')` | 无本地过期计时（沿用原逻辑），后端会拒绝过期票据 |
| 校验或提交失败 | `invalidate` | 绑定失败时 `resetTicket` |
| 关闭对话框 | `reset()` → `clearVpnInputs` → `invalidate` | 每次打开都重建对话框 |
| 重新校验 | `validate()` 先调用 `invalidate` | 重新校验时 `insecureInput.checked = false` |
| 待续接任务失效 | `clearVpnInputs` | 不适用 |

在 `debian.js` 里，`warnHeading`/`warnList`/`normLabel` 的 `hidden` 状态 `resetTicket` 不会恢复。但能走到 `else if (!normLabel.hidden …)` 的前提是 `pendingTicket` 非空，而它只在会重新计算这三项的分支里被赋值，所以不会读到上一张票据留下的状态。没有发现能“沿用旧勾选去提交新票据”的路径。

`preinstall.js` 的 `validateResponse` 额外要求“含不安全告警则 `normalization_required === true`”，否则当作无效响应。

---

## 5. 发现

### 阻断

无。

### 高

无。

### 中

#### M1 回滚辅助 `debian_registry.insecure_tls_vm_names` 没有调用入口，也不覆盖 macOS VM

- 给出的 diff 里没有任何地方调用它，`manager.py` 和 CLI 都没有。回滚时运维人员没有现成的办法使用它。
- 它只遍历 Debian 注册表。macOS（Tart）一键预装 VM 的节点已经写进客机，宿主上保存的私有配置（`preinstall_runtime.saved_private_config` 读取的那份）也可能带 `skip-cert-verify: true`，这里完全没有列出。
- `debian_launcher` 启动时只读 bundle，不用 `parse_submission` 重新校验（`debian_launcher.py:1158-1162`）。所以如果代码回退，已绑定不安全配置的 Debian VM 会继续以不校验证书的方式联网，不会有任何提示。这正是需要回滚清单的原因。
- **建议**：给它加一个只读入口（诊断导出或一个 CLI 子命令均可），只输出 VM 名称。为 macOS VM 补一个对应的枚举，或在 PLAN 或回滚文档里写明人工核查步骤。路径安全方面没有问题：`vm_id` 已由 `_validate_registry` 按 `VM_ID_RE` 校验，`vm_dir` 会再校验一次，`read_private` 会做 `safe_path` 并拒绝符号链接。

#### M2 文档和 API 契约需确认是否同步（不在给出的 diff 里）

本快照中以下内容仍写着“不支持 `skip-cert-verify: true`”，或缺少新键：

- `VPN_CONFIG.md:39-41`（AnyTLS、`socks5`、`http`）
- `API_CONTRACT.md:55-56`（create/resume 的键清单）、`API_CONTRACT.md:81`（Debian `/vpn` 的键清单）

`examples/vpn/clash.yaml` 和 `guest_setup/README.txt:41` 的措辞也需要核对。这是安全相关的对外契约。**请确认分支已更新**；如果没有，应在合并前补上，写明风险、两种确认的关系，以及 Reality 和明文 `socks5`/`http` 仍被拒绝。

#### M3 分支测试需确认（不在给出的 diff 里）

补丁版会让 `tests/test_vpn_config.py` 里 8 个旧用例失败（见“实际执行的验证”）。这些用例应改为断言新语义，不能删除。另外至少还应新增：

1. 每种协议缺省和 `false` 的金样本逐字节比对；
2. Reality、明文 `socks5`/`http`、`disable-sni`、非布尔值仍然被拒；
3. `_check_summary` 双向篡改；
4. `store_saved` 保留告警；
5. oneclick 4 个门禁、Debian 3 个检查点，各自在只给一种确认时被拒；
6. 两个前端的默认不勾选、各种重置场景、`INSECURE_TLS_WARNING` 文本与后端逐字相等。

这次没有运行 JS 测试，以上都需要负责人在分支上确认。

### 低

- **L1 `execute_resume` 没有复用 `_require_vpn_consent`。** 它的不安全检查写成内联代码，排在归一化检查之后，导致这个门禁的错误码顺序和另外 3 个门禁不一样。安全效果相同。建议改成在 `bound_job` 检查之后调用 `_require_vpn_consent(stored, details)`，保持一致。
- **L2 前端靠比对整段英文告警原文来识别不安全配置。** 只要后端文本改动一个字符，前端就不会显示专用复选框，用户会被 409 卡住。这只影响可用性，安全上是 fail closed。建议保留“前后端文本相等”的测试，并考虑在 API 响应里增加一个结构化标记，比如在 `summary` 之外返回 `insecure_tls: true`。注意不要改动票据的 `_SUMMARY_KEYS`。
- **L3 安全票据带上多余的 `acknowledge_insecure_tls: true` 也会被接受**（oneclick 和 Debian 都是）。这与现有归一化确认的处理方式一致，没有危害。记录在此，供以后决定是否要求“没有风险就不应确认”。
- **L4 `preinstall.js` 的专用复选框在对话框顶部，校验结果和提交按钮在底部。** 未勾选时，就绪检查的异常被吞掉，提交按钮只是被禁用，`vpnConsentFields` 里的中文提示不会显示。`normalizationNotice` 已经提示“须在顶部单独勾选确认”，算是部分缓解。建议校验成功后把焦点移到风险框，或在按钮附近显示原因。另外，沿用 VM 节点时列表里只有这一条风险，而 `normalizationNotice` 说“点击确认也表示同意列出的变更”，紧接着又说“这条不在此列”，读起来有点绕。
- **L5 `insecure_tls_vm_names` 对 bundle 缺失或结构无效（`read_vpn_bundle` 返回 `None`）的 VM 不予列出**，与 docstring 中“无法读取的也列出”不一致。这类 VM 在受保护模式下本来就无法启动（`debian_launcher.py:1159-1160`），实际影响很小。建议在 `vpn_configured` 为真且 `bundle is None` 时也列出，或者修改 docstring。
- **L6 Debian 的确认检查作用于 `load_configuration` 读到的对象，而不是 `claim_configuration` 返回的对象。** 这是沿用原来的写法。票据内容受 digest 和重放保护，两次读取之间被替换只可能来自同 UID 写入者，这不在威胁模型内。可以考虑在 claim 之后对 `claimed` 再调用一次 `insecure_tls_required`，作为纵深防御。
- **L7 `debian.js` 在“只有不安全告警”时隐藏归一化复选框，由专用复选框同时承担两种确认的发送。** 这种情况下唯一列出的变更就是证书风险，语义上没有问题。不过当前手工表单固定发送 `skip-cert-verify: false`，所以只有 YAML 输入能走到这里。建议在测试里固定这个行为。

---

## 6. 合并前需要完成的事项

1. M2、M3：确认分支已更新文档、API 契约和测试；如未更新，需补齐。被语义变化影响的旧测试应改写断言，不能删除或跳过。
2. M1：给回滚清单加只读入口，并补上 macOS VM 的枚举或人工核查说明。
3. L1–L7 可以在本次或后续处理，不影响合并。
