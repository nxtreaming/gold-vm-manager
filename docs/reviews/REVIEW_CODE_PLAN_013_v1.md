# PLAN_013 · Code & Security Review — Round 1

**Verdict：`REQUEST CHANGES`**

| 项目 | 审查范围 |
|---|---|
| 分支 | `feat/plan-013-inplace-claude-upgrade` |
| 基线 | `80ef74a` |
| 实现提交 | `183db88` |
| 发版提交 | `4aea565` |
| 审查依据 | `docs/plans/PLAN_013_debian_inplace_claude_upgrade.md` v1.5 |
| 审查方式 | 只读源码审查、跨模块调用链分析、故障时序推演、局部 Shell 解析验证 |
| 变更规模 | `git diff --stat 80ef74a..HEAD` 输出为 22 个文件，新增 4937 行，删除 200 行 |

## Summary

实现已经建立独立升级事务、跨平台恢复点、维护启动隔离、串口协议、提交决策、控制器门禁和恢复 UI 的主体结构。`evaluate_commit_decision()` 的正常输入决策、macOS `backup_inode` 重放、Windows 未记录可信快照 ID 时拒绝删除、维护模式绕过用户共享等方向正确。

但当前实现存在多条能够破坏 v1.5 核心不变量的路径。

最严重的问题包括：

- 已持久化提交决定后，异常处理可能重新发起回滚。
- 最终串口排空没有得到实际确认，可能漏掉否决提交的尾部数据。
- 损坏但仍满足字段类型的事务可以进入破坏性恢复分支。
- Windows 异常回滚路径跳过 backing chain 校验。
- 删除和配置变更仍存在跨控制器竞态。
- Desktop 候选 URI 校验的生成脚本存在可复现的 Shell 引号错误。
- 客机超时和 CLI 探测失败可能被错误归类为可提交结果。

**建议暂缓合并及 v1.7.21 发版。** 以下阻断项必须完成修复并通过针对性回归。

---

# Findings

## High / Critical（Blocking）

### CR-H01 · 已持久化的提交决定可能被异常处理覆盖并反向回滚

**严重度：Critical**

**位置**

- `debian_upgrade_tx.py:1462-1498`
- `debian_launcher.py:2748-2806`
- `debian_launcher.py:3543-3600`

**违反** INV-E、INV-F、§3.5。

`finalize_upgrade_transaction()` 使用复制出来的 `tx_commit` 写入 `commit_pending`，原始 `upgrade_tx` 仍然保持之前的状态。

Launcher 仅在整个 finalize 函数正常返回后才执行：

```python
upgrade_finalized = True
```

因此，以下故障时序成立：

1. 客机提交谓词全部通过。
2. `commit_pending` 和 `pending_summary` 已完成持久化。
3. 清理备份、复核 backing chain、更新事务或删除事务时发生异常。
4. Launcher 进入外层 `except Exception`。
5. `upgrade_finalized` 仍为假。
6. 使用旧的 `upgrade_tx` 再次调用 finalize，并传入 `force_stop=True`。
7. 第二次 finalize 写入 `rollback_pending`，覆盖先前的提交决定。

若恢复点尚存在，会回滚已经决定提交的磁盘。若恢复点已经删除，则可能将已经提交成功的磁盘错误锁入 `rollback_failed`。

尤其是 Windows 删除快照后的 backing chain 验证异常，以及 `delete_transaction()` 的目录刷盘异常，均能进入这一类路径。

**修复建议**

- 将提交决定实现为不可逆状态转换。
- 进入 finalize 后，异常处理禁止直接使用旧的内存事务重新决策。
- 异常时重新读取并验证磁盘上的事务，根据持久化状态处理。
- `commit_pending`、`cleanup_pending(commit)` 仅允许继续清理及补写摘要。
- 无法确定当前持久化状态时保留现场，禁止再次执行磁盘操作。
- 将初次提交决策、提交后清理和恢复重放拆分为独立接口。

**必要回归**

分别在提交事务写入后、删备份前、删备份后、摘要写入后、事务删除及目录刷盘阶段注入异常，验证后续调用绝不产生新的 `rollback_pending`。

---

### CR-H02 · 最终串口只读一个批次，却直接声明排空完成

**严重度：Critical**

**位置**

- `debian_upgrade_tx.py:697-735`
- `debian_upgrade_tx.py:737-788`
- `debian_launcher.py:2736-2762`
- `debian_launcher.py:3537-3557`

**违反** INV-D、§2.5、§3.4、T-08、T-20。

`poll_file()` 每次最多读取：

```python
to_read = min(remaining, 1024 * 1024)
```

但两个平台在确认子进程退出后都仅调用一次 `poll_file()`，随后直接传入：

```python
serial_drain_completed=child_exited
```

子进程退出无法证明所有日志已完成消费。

**具体场景**

- Launcher 已读取一条合法成功终态。
- 客机随后产生大量未消费日志，末尾存在重复终态或非法阶段。
- 客机立即关机。
- 最终一次读取未覆盖日志末尾。
- Parser 保留最早的成功结果，`protocol_error` 仍为空。
- 宿主机删除唯一恢复点。

另有两个相关缺口：

- `poll_file()` 遇到日志消失直接返回 `False`，即使此前已经读取过合法结果。
- Parser 没有 EOF finalize 操作，末尾未换行的协议残片可能永久留在 `residual`。

**修复建议**

增加明确的 `drain_to_eof()` / `finish()`：

- 子进程退出后重新以安全方式打开日志。
- 验证文件身份、大小以及此前消费位置。
- 在容量上限内循环读取，直到确认 `offset == st_size`。
- 未预期 EOF、读取无进展、文件消失、身份变化均否决提交。
- 对 EOF 残留协议行执行确定性判定。
- 仅在全部检查成功后设置 `serial_drain_completed=True`。

不要使用 `poll_file()` 当前的布尔返回值判断是否已排空。该返回值表达的是协议状态变化，普通日志消费也可能返回 `False`。

---

### CR-H03 · Swift 排空超时或写盘失败仍可能返回正常退出码

**严重度：High**

**位置**

- `GoldDebianVM.swift:139-147`
- `GoldDebianVM.swift:269-287`
- `GoldDebianVM.swift:299-325`
- `GoldDebianVM.swift:333-339`
- `debian_launcher.py:3542-3557`

**违反** INV-D、§2.5、§3.4。

当前实现忽略以下执行结果：

```swift
_ = Darwin.fsync(logFD)
```

```swift
_ = drainGroup.wait(timeout: .now() + .seconds(2))
```

同时，`writeAll()` 失败仅设置 `capReached = true`，随后继续丢弃输出，未将真实 I/O 错误传递给 delegate。

**故障场景**

日志前部已有合法终态，随后发生磁盘满、写入失败或排空超时。Swift helper 仍返回 `exit(0)`，Launcher 可以将其视为正常关机并提交。

即使修复 CR-H02，宿主机也无法从已经丢失的串口内容恢复真实证据。

**修复建议**

- 排空协程记录线程安全的完成状态、读取错误、写入错误及 fsync 错误。
- `flushSerialBeforeExit()` 返回明确的成功或失败结果。
- 等待超时及任何 I/O 失败必须导致非零退出。
- 正常关机仅在 EOF、所有写入和 fsync 成功后返回 `0`。
- 保持强停路径非零退出语义。

---

### CR-H04 · 事务 Schema 缺少状态、决定、摘要和磁盘身份的交叉约束

**严重度：Critical**

**位置**

- `debian_upgrade_tx.py:343-416`
- `debian_upgrade_tx.py:1067-1088`
- `debian_upgrade_tx.py:1102-1114`
- `debian_upgrade_tx.py:1122-1138`
- `debian_upgrade_tx.py:1591-1609`
- `debian_upgrade_tx.py:1649-1710`
- `debian_engine.py:3171-3196`

**违反** INV-E、INV-F、§3.2、§3.5。

当前 `validate_transaction()` 主要验证单字段类型及枚举，没有验证事务整体是否为合法状态。

例如，下列矛盾组合仍可能通过：

| 字段 | 异常值 |
|---|---|
| `state` | `commit_pending` |
| `outcome_decision` | `None` 或 `rollback` |
| `pending_summary` | `None` |
| `backup_inode` | `None` |
| `orig_disk_inode` | `None` |

恢复代码依赖：

```python
if eff_state == 'commit_pending' or ...:
```

这意味着即使没有合法提交决定和完整摘要，也会进入备份清理分支。

macOS 清理还允许：

```python
if tx.get('backup_inode') is not None and ...:
```

当 inode 缺失时会跳过身份比较。

Windows 的 `orig_disk_file_id` 也存在相同的可选校验。

此外，恢复入口没有将事务中的 `vm_id`、`disk_path_name`、`disk_format`、`backing_generation` 与实际 VM 配置完整绑定。

**修复建议**

引入覆盖全部状态的交叉校验矩阵：

- `apfs_cow` 必须对应 `raw`、`disk.raw`，且原盘 inode 有效。
- `qcow2_internal` 必须对应 `qcow2`、`disk.qcow2`，且原盘 FileID 完整。
- `backup_id` 必须从 `transaction_id` 和平台确定性推导并精确匹配。
- `backup_verified` 后必须存在对应恢复点身份。
- `commit_pending` 必须具有 `commit` 和匹配的 committed 摘要。
- `rollback_pending` 必须具有 `rollback` 和匹配的回滚摘要。
- `cleanup_pending` 必须具有明确决定和一致摘要。
- `recovery_required` 必须具有合法且明确的来源状态。
- `pending_summary.result_id`、目标及开始时间必须与事务一致。
- 恢复操作前必须再次绑定当前 VM、当前磁盘和平台。

任何矛盾均作为 corrupt transaction 处理。禁止执行清理、应用快照或替换磁盘。

---

### CR-H05 · Windows 异常回滚跳过 backing chain 校验，清理重放也存在提前成功路径

**严重度：Critical**

**位置**

- `debian_launcher.py:2271-2284`
- `debian_launcher.py:2786-2804`
- `debian_upgrade_tx.py:1066-1089`
- `debian_upgrade_tx.py:1122-1149`
- `debian_upgrade_tx.py:1223-1263`

**违反** INV-F、§3.5、T-16、T-19。

正常 Windows finalize 调用传入 `_verify_chain`，异常处理却显式传入：

```python
verify_backing_chain_fn=None
```

因此，维护过程中发生异常时，快照应用和删除可能完全跳过 backing chain 校验。

另外，`_cleanup_backup_for_commit()` 在发现没有同名快照时直接：

```python
if not same_name:
    return True, None
```

此时尚未复核 backing chain。

**故障场景**

qcow2 顶层文件身份保持不变，但 backing 引用发生异常。异常恢复路径仍可能应用内部快照，或者在快照缺失的重放路径中清除事务并解锁普通启动。

**修复建议**

- Windows 生产路径将 backing chain verifier 设为必需参数。
- 异常 finalize 与正常 finalize 使用完全相同的校验器。
- 任何“快照已删除”的幂等成功判定之前，必须完成 FileID 和 backing chain 复核。
- 比较当前配置、事务记录以及实际 backing generation。
- 清理完成后复核快照确实消失，链仍然有效。

---

### CR-H06 · Windows 快照枚举存在歧义，不能可靠证明快照不存在或归属唯一

**严重度：High**

**位置**

- `debian_upgrade_tx.py:827-849`
- `debian_upgrade_tx.py:989-1013`
- `debian_upgrade_tx.py:1015-1032`
- `debian_upgrade_tx.py:1082-1089`
- `debian_upgrade_tx.py:1133-1145`
- `debian_upgrade_tx.py:1625-1646`

**违反** INV-A、INV-F、§3.3、§3.5。

使用 `qemu-img info --output=json` 枚举快照本身可以接受，但当前实现对异常结构采取静默忽略：

```python
if not isinstance(snaps, list):
    return []
```

缺少合法字符串 `id` 的快照条目也会被过滤。

这会把“快照信息无法可靠解析”转换成“没有快照”。

此外，`_verify_windows_disk_and_snapshot()` 仅要求名称与 ID 同时匹配的记录数量为一，未要求同名快照总数也为一。后续实际 `-a`、`-d` 使用名称操作。

若枚举结果存在同名不同 ID 的记录，验证对象和实际操作对象可能发生歧义。

`-c` 返回非零且枚举未发现快照时，代码也直接删除事务，没有再次证明镜像完整。

**修复建议**

- 区分合法无快照、枚举失败、格式损坏。
- 存在无法解析的快照条目时保留事务并拒绝自动恢复。
- 要求目标名称唯一、ID 唯一、二者精确对应。
- 操作时使用已核验且无歧义的选择方式。
- 创建快照失败后，必须复核原盘身份和链完整性，必要时执行可信的只读完整性检查。
- `preparing_backup` 中存在同名但未记录可信 ID 的快照，继续保持人工恢复模式。

当前针对正常 JSON 中 `snapshot_id=None` 的拒绝删除逻辑是正确的，但不足以覆盖上述异常枚举场景。

---

### CR-H07 · 删除操作提前释放 `control.lock`，可能删除未决事务及唯一恢复材料

**严重度：Critical**

**位置**

- `debian_engine.py:2199-2223`
- `debian_registry.py:801-826`
- `debian_engine.py:3471-3498`

**违反** INV-B、INV-F、§5.1、§5.2、T-23。

`delete_vm()` 在控制锁内执行最后一次检查，但实际删除调用已经离开锁作用域：

```python
with pcompat.control_lock(...):
    ...
res = dreg.delete_debian_vm(...)
```

底层 registry 虽然获取 `run.lock`，但在最终目录移动或 Windows 文件删除前没有检查升级事务。

**竞态场景**

1. 控制器 A 检查无事务，释放 `control.lock`。
2. 控制器 B 获得控制锁并启动升级。
3. 升级进程完成恢复点创建后异常退出，留下未决事务并释放运行锁。
4. 控制器 A 继续进入 registry，取得空闲 `run.lock`。
5. 整个 VM 目录连同事务及恢复点被删除。

另一个窗口是 B 已写入维护预约但尚未获取运行锁。此时 A 也可能删除已预约的 VM。

**修复建议**

- 将控制锁覆盖至实际删除提交点。
- 在持有控制锁及运行锁后重新验证事务、活跃进程、有效预约和 VM 身份。
- POSIX 在目录 rename 前完成最终校验。
- Windows 在 registry 删除及实际文件清理前完成最终校验。
- 统一定义 registry lock、control lock、run lock 的获取顺序，并针对 Windows 持有目录内锁文件时的删除语义设计专门处理。

仅调整外层缩进仍需验证 Windows 文件句柄和锁顺序。

---

### CR-H08 · 维护预约未被所有变更入口正确识别，迟到 launcher 也可能重新获得启动权

**严重度：High**

**位置**

- `debian_engine.py:1966-1987`
- `debian_engine.py:2015-2026`
- `debian_engine.py:2213-2223`
- `debian_launcher.py:2120-2137`
- `debian_launcher.py:2172-2184`
- `debian_launcher.py:2902-2910`

**违反** INV-B、§5.2。

`bind_vpn()` 和 `delete_vm()` 在控制锁内复核时将状态硬编码为：

```python
self._guard_maintenance_and_recovery(
    vm_id, 'stopped', st_now, None, None, ...
)
```

而公共门禁通过传入的 `vm_state` 判断维护是否活跃。

因此，若另一个控制器刚好在初次检查后写入维护预约，但 Launcher 尚未获得 `run.lock`，新的维护预约会被忽略。

`_verify_launcher_reservation()` 还存在以下 fail-open 行为：

- 未传 `run_instance_id` 直接通过。
- `status.json` 不可读时通过。
- 不同实例 ID 仅在限定时间以及特定状态下拒绝。
- 更新实例已经结束时，旧 launcher 仍可能重新启动一次过期操作。

**修复建议**

- 持有控制锁后重新调用真实 `_live_state()`，不能传入固定的 `stopped`。
- 建立统一的预约有效性及归属检查函数。
- 携带实例 ID 的 launcher 必须精确匹配其预约，归属不明即退出。
- 直接 launcher 也必须在控制锁下检查有效预约。
- 旧实例不能因为新实例已经停止而自动重新获得执行权。
- 校验预约时同时核对维护目标、启动模式和 VM 身份。

---

### CR-H09 · Desktop 候选 URI 校验存在实际 Shell 引号错误，并允许空 URI 继续

**严重度：High**

**位置**

- `debian_launcher.py:1563-1578`
- `tests/test_debian_inplace_claude_upgrade.py:153-200`

**违反** §2.2、T-05、T-22。

Python 三引号字符串中的 awk 单引号转义没有正确保留到生成的 Bash 脚本。

对源码该行进行只读局部展开并使用 Bash 与模拟 `apt-get` 输出验证，实际生成的 awk 表达式包含：

```bash
gsub(/^'''|'''$/, "", $1)
```

局部执行产生：

```text
awk: non-terminated regular expression
rc=127 uri=
```

脚本启用 `set -u -o pipefail`，但未开启 `set -e`，也未显式检查该赋值的返回码。

接下来的判断又允许 URI 为空：

```bash
if [ -n "$CAND_URI" ] && [[ "$CAND_URI" != ... ]]; then
```

因此，候选来源验证实际可能完全失效。

此外，当前查询使用 `apt-get install --print-uris`，并匹配任何包含 `claude-desktop` 的输出行，可能匹配普通包列表、已安装提示等文本，不能证明唯一候选来源。

**修复建议**

- 从隔离且已签名的索引中获取确定性的候选记录。
- 将版本、架构、SHA-256、来源与同一条记录绑定。
- 拒绝空 URI、解析错误、多来源或歧义记录。
- 避免嵌套字符串引号转义，采用独立解析函数或安全的字符表示。
- 对最终生成的脚本运行行为测试，不能仅依赖 `bash -n`。

---

### CR-H10 · APT 刷新、健康检查及临时目录创建没有完全 fail-closed

**严重度：High**

**位置**

- `debian_launcher.py:1181-1184`
- `debian_launcher.py:1394-1398`
- `debian_launcher.py:1486-1530`
- `debian_launcher.py:1555-1569`
- `debian_launcher.py:1633-1669`

**违反** §2.2、§4.2、T-05、T-12、T-22。

存在多处静默继续执行的路径。

#### A. 临时目录创建失败没有中止

```bash
UP_APT="$(mktemp -d /var/cache/gold-upgrade.XXXXXX)"
chmod 0700 "$UP_APT"
mkdir -p "$UP_APT/lists/partial" ...
```

若 `mktemp` 失败，空字符串展开后路径可能变成 `/lists`、`/archives`、`/pkg` 等非预期目录。

`UP_RUN` 存在同类问题。

#### B. 未强制拒绝部分索引刷新失败

两个阶段仅根据 `apt-get update` 的退出码判断成功，没有显式要求所有索引刷新成功。

v1.5 明确要求禁止部分刷新后继续安装。

#### C. `dpkg --audit` 退出码被吞掉

```bash
_post_audit="$(dpkg --audit 2>&1 || true)"
```

当命令非零退出但没有产生输出时，会通过该检查。

前置审计同样存在此问题。

#### D. 已有错误指纹的 keyring 被自动替换

```bash
if ! [ -f "$KEYRING_PATH" ] || ! check_keyring_fpr "$KEYRING_PATH"; then
```

此处没有区分合法缺失与已有内容损坏、空文件、多主密钥、错误指纹。

与 T-05 和 T-12 的区分要求不符。

**修复建议**

- 所有关键 `mktemp`、目录创建、权限设置、复制及配置写入显式检查返回码。
- 验证临时目录绝对路径及预期前缀，失败立即退出。
- 使用支持严格刷新错误处理的 APT 配置，例如 `APT::Update::Error-Mode=any`，并验证必需索引实际存在。
- 单独保存 `dpkg --audit` 的退出码和输出，两项均须符合预期。
- 现有异常 keyring 直接报错，仅合法缺失允许可信自愈。
- 将前置 `apt-get check` 的配置环境与计划要求统一。

---

### CR-H11 · CLI 探测通过管道掩盖真实退出码，可能错误提交失败升级

**严重度：High**

**位置**

- `debian_launcher.py:1420-1449`
- `debian_launcher.py:1691-1749`
- `debian_launcher.py:1762-1778`
- `debian_upgrade_tx.py:1370-1383`

**违反** §2.3、T-06、T-11。

CLI 探测在新的 `bash -c` 中执行：

```bash
"$bin" --version 2>/dev/null | head -n 1 | awk ...
```

该子 Shell 没有显式开启 `pipefail`。因此外层获得的返回码可能来自 `awk`。

**具体场景**

CLI 更新命令返回成功，但后置探测打印一行错误信息后以非零状态退出。`head` 和 `awk` 仍可能成功，`_ca` 非空，随后被标记为 `updated` 或 `already_latest`。

此外：

- 探测结果只检查非空。
- `sanitize_ver()` 将非法版本转换为 `none`，但可能保留成功状态。
- 更新阶段重新选择 CLI 二进制，没有复用探测阶段的完整 realpath 和属主校验。
- 用户可写目录位于 PATH 最前方，`timeout`、`bash` 等管理命令可能被同名用户程序覆盖，破坏预算和探测可靠性。

**修复建议**

- 单独捕获受限版本探测命令的原始退出码，再解析输出。
- 明确验证返回的版本字段，成功状态不得对应空或非法版本。
- 探测与更新统一使用已解析且通过校验的 CLI 路径。
- 管理工具使用可信绝对路径或固定系统 PATH。
- 仅允许经过明确验证的用户安装路径。
- CLI 下载、执行、更新、后置探测分别保留真实错误码。

---

### CR-H12 · 超时可能落入 `partial` 提交，宿主总截止时间也没有严格执行

**严重度：High**

**位置**

- `debian_launcher.py:1350-1366`
- `debian_launcher.py:1563-1572`
- `debian_launcher.py:1605-1641`
- `debian_launcher.py:1662-1665`
- `debian_launcher.py:1691-1749`
- `debian_launcher.py:2489-2519`
- `debian_launcher.py:2577-2593`
- `debian_launcher.py:3253-3280`
- `debian_launcher.py:3329-3345`
- `debian_upgrade_tx.py:1332-1368`

**违反** INV-D、§3.4、§4.1。

存在三类超时语义问题。

#### A. CLI 更新和回退超时没有被保留为超时

`timeout` 返回非零时，更新分支直接尝试 fallback，fallback 失败后统一归为 `cli_upgrade_failed`。

在 `target=all` 且 Desktop 已成功时，可能生成 `partial`，随后按 P3 提交。

这与“任意超时一律回滚”的要求冲突。

#### B. 部分耗时步骤没有使用统一预算

候选查询、URI 查询、两次模拟安装、审计、APT check 等没有完整套用动态剩余时间。

代理循环的单次 `curl --max-time 8` 也没有限制为本次循环实际剩余时间。

#### C. 宿主总截止时间在收到结果后失效

两个平台的检查均包含：

```python
if result_received_at is None and ... > upgrade_timeout:
```

收到结果后，仅剩独立关机计时。

此外，Windows 的 `t_start` 位于 QMP 接受连接与 `cont()` 之后，macOS 也在进程创建和其他初始化操作之后设置。

还有诊断优先级问题。Launcher 超时分支同时设置 `force_stop=True`，而 `evaluate_commit_decision()` 优先返回 `upgrade_interrupted`，导致真实超时错误码丢失。

**修复建议**

- 在 VM 进程创建时建立统一绝对截止时间。
- 收到终态后继续执行总截止时间检查。
- 将用户强停和宿主因超时执行的强制终止区分为不同原因。
- 每个耗时操作通过统一预算函数执行。
- 捕获 `timeout` 的真实状态，超时禁止进入可提交 `partial` 分支。
- 明确处理版本探测、安装、回退各阶段的超时与强制回收。

---

## Medium

### CR-M01 · Windows 控制请求没有绑定 `run_instance_id`

**位置**

- `debian_engine.py:3034-3036`
- `debian_engine.py:3056-3058`
- `debian_launcher.py:2186-2192`
- `debian_launcher.py:2570-2575`

**违反** §5.2。

控制器写入的 `shutdown.request` 和 `forcestop.request` 没有携带当前运行实例 ID。

Launcher 只检查请求文件是否存在。

即使启动前清理旧请求，仍存在旧请求在新实例完成清理后才实际落盘的竞态。

**后果**

前一次运行的停止动作可能终止后一次正常启动或维护任务。

**修复建议**

请求写入时绑定 VM ID、`run_instance_id` 和目标 launcher 身份。消费前执行严格 JSON 校验并精确匹配当前实例，忽略过期请求。

---

### CR-M02 · 孤儿维护进程与未决事务同时存在时，UI 无法完成恢复

**位置**

- `debian_engine.py:1298-1300`
- `debian_engine.py:1342-1369`
- `debian_engine.py:1977-1983`
- `debian_engine.py:3020-3030`
- `static/debian.js:2729-2739`
- `static/debian.js:2774-2782`

`orphaned` 不属于 `is_active`，因此存在未决事务时：

```python
upgrade_recovery_required = True
```

UI 优先进入事务恢复分支，隐藏原有的孤儿回收按钮。

但 `recover-upgrade` 要求 VM 已经 stopped，因此点击后返回 `wrong_state`。

后端允许先执行独立 `recover`，前端却没有提供对应入口。

**修复建议**

恢复 UI 的顺序应为：

1. 已确认孤儿进程，先显示安全回收。
2. 进程身份不确定，显示诊断并禁止磁盘操作。
3. 已确认停止，再显示事务恢复或清理按钮。

增加从孤儿状态到事务恢复完成的连续 UI 测试。

---

### CR-M03 · `recovery_required` 来源为提交清理时，前端可能错误承诺恢复旧盘

**位置**

- `debian_upgrade_tx.py:476-486`
- `debian_upgrade_tx.py:1478-1485`
- `debian_upgrade_tx.py:1591-1594`
- `debian_upgrade_tx.py:1649-1669`
- `static/debian.js:1202-1221`
- `static/debian.js:2729-2736`

提交后发现备份身份不匹配时，事务进入：

```text
state = recovery_required
recovery_from_state = commit_pending
outcome_decision = commit
```

恢复逻辑会依照来源状态执行提交后清理，但 `recovery_mode_for_tx()` 对该状态直接返回 `rollback_or_recover`。

用户看到的是“恢复升级前磁盘”，实际代码禁止回滚。

**修复建议**

恢复模式与恢复执行器共用经过验证的 effective state 计算逻辑。提交来源禁止展示回滚按钮。身份不确定时，单独显示需要人工核验的锁定状态。

---

### CR-M04 · 串口权限设置和 VPN 介质消费回执缺少实际成功确认

**位置**

- `debian_launcher.py:1132-1157`
- `debian_launcher.py:1175-1182`
- `debian_launcher.py:2546-2560`
- `debian_launcher.py:3374-3384`

脚本忽略串口权限设置失败：

```bash
chown root:root "$SERIAL_DEV" ... || true
chmod 0600 "$SERIAL_DEV" ... || true
```

VPN 介质复制也未检查每条 `install` 的返回值，即使失败仍设置 `VPN_STAGED=1`。

卸载失败被忽略，随后无条件发送 `GVM_SECRETS_CONSUMED`。

这会削弱串口隔离前提，并使可信消费回执无法证明复制和卸载成功。

**修复建议**

- 串口权限修改后核验设备类型、属主和权限，失败立即中止。
- 两个 VPN 文件复制均成功后才能置 `VPN_STAGED=1`。
- 确认介质卸载后发送消费回执。
- 保留宿主侧当前的真实删除检查与失败告警。
- 将消费失败、介质弹出失败、宿主删除失败区分记录。

---

### CR-M05 · QMP 最终事件读取有固定数量上限，且发生在最终退出确认之前

**位置**

- `qemu_net_relay.py:371-404`
- `qemu_net_relay.py:466-480`
- `debian_launcher.py:2565-2568`
- `debian_launcher.py:2730-2747`

`drain_events()` 默认最多消费 32 个事件。最终调用发生在 `_confirm_child_exited()` 之前。

若 `SHUTDOWN` 事件位于尚未消费的队列尾部，或者在最终 drain 后、退出确认前到达，可能丢失正常关机证据，导致健康升级被回滚。

该函数还临时修改 socket timeout，并直接消费共享 `_buf`。当前 Launcher 调用主要位于同一监控线程，未发现必须认定为已经发生的并发读取问题，但 `QmpClient` 本身没有线程安全保护。

**修复建议**

- 在最终退出确认后增加有界的事件排空操作。
- 读取至 EOF、无可读数据或明确的最终截止时间。
- 将 socket 错误、缓冲区异常与正常无事件区分。
- 明确声明单线程所有权，或使用同一互斥锁保护读取、命令执行、timeout 修改与关闭。
- 保留 `data.get('guest') is True` 判定。

---

### CR-M06 · 磁盘工具退出确权没有贯穿全部异常路径和跨进程恢复

**位置**

- `debian_upgrade_tx.py:795-824`
- `debian_upgrade_tx.py:974-985`
- `debian_upgrade_tx.py:1033-1045`
- `debian_upgrade_tx.py:1082-1085`
- `debian_engine.py:3163-3196`

`_run_tool_bounded()` 在超时后确实执行 kill、communicate 和 poll 检查，这是正确的。

但其他异常并未统一保证回收：

- `communicate()` 的非 timeout 异常。
- Launcher 在磁盘工具运行时异常终止。
- 磁盘工具无法确认退出后，下一次控制器恢复缺少独立的工具存活确权。
- macOS 备份异常分支无条件尝试删除克隆及事务。

在工具存活性未知的情况下，仅持有 Launcher 的运行锁还不能证明不存在脱离原 Launcher 的工具进程。

**修复建议**

统一管理磁盘工具生命周期，使用可跨 Launcher 生命周期验证的锁或受控进程容器。无法确认工具退出时保留事务及恢复材料，后续恢复再次确认工具已退出。

---

### CR-M07 · `cleanup_pending(rollback)` 重放缺少恢复后磁盘身份再确认

**位置**

- `debian_upgrade_tx.py:1102-1106`
- `debian_upgrade_tx.py:1203-1221`
- `debian_upgrade_tx.py:1525-1536`
- `debian_upgrade_tx.py:1671-1691`

macOS 完成 `os.replace()` 后，若历史摘要写入失败，状态转为 `cleanup_pending(rollback)`。

恢复时调用通用清理函数。若备份路径不存在，直接返回成功，不再确认当前磁盘是否仍然具有原 `backup_inode` 和预期大小。

这条路径绕过了正常 rollback replay 中已经实现的强身份检查。

**修复建议**

对 rollback 来源的清理重放单独核验恢复后磁盘身份。macOS 要求当前磁盘 inode 等于记录的 `backup_inode`，大小一致且为安全普通文件。Windows 要求 FileID、链和快照清理状态一致。

---

### CR-M08 · 事务读取使用 `lexists()`，部分不可判定错误可能被解释为无事务

**位置**

- `debian_upgrade_tx.py:187-224`
- `debian_upgrade_tx.py:427-440`
- `debian_upgrade_tx.py:1103-1105`
- `debian_upgrade_tx.py:1178-1185`

`os.path.lexists()` 不能区分真正不存在与部分路径访问或元数据读取异常。

`inspect_transaction()` 将 `lexists() == False` 作为没有事务的依据。该函数又直接参与普通启动、维护启动及控制器变更门禁。

**修复建议**

使用显式 `lstat()` 或安全打开操作，仅将 `FileNotFoundError` 视为不存在。权限错误、元数据错误、路径异常及其他未知错误统一进入 fail-closed 状态。

对于恢复点存在性判断也采用相同策略。

---

### CR-M09 · Windows `serial.log` 未看到明确的文件级 Protected DACL 验证

**位置**

- `debian_launcher.py:2047`
- `debian_launcher.py:2428`
- `debian_launcher.py:2481-2495`
- `debian_upgrade_tx.py:743-759`

Windows 将 `serial.log` 路径直接作为 QEMU 文件串口目标，Parser 打开时主要检查普通文件和 inode。

审查范围内未见对此日志进行明确的文件级 Protected DACL 设置及实际校验。

父目录的权限继承可能提供一定保护，但严格满足 v1.5 的文件级要求仍未得到证实。

**修复建议**

启动前安全创建或验证日志文件，拒绝 reparse point、异常硬链接及错误属主。QEMU 打开后重新验证文件身份与实际 ACL，并确保 Parser 使用相同身份。

此项需要 Windows 实机确认，当前未证明已经发生凭据泄露。

---

## Low / Nit

### CR-L01 · 单目标失败摘要仍允许目标组件为 `skipped`

**位置**

- `debian_upgrade_tx.py:277-289`
- `debian_upgrade_tx.py:501-517`
- `debian_launcher.py:1188-1197`

`desktop` 单目标只要求 CLI 为 `skipped`，没有在所有失败状态下要求 Desktop 为非 `skipped`。CLI 单目标同理。

因此两个组件均为 `skipped` 的单目标失败摘要仍可能通过。

**修复建议**

统一失败摘要构造与 §5.3 约束。尚未执行的目标组件应按审定语义明确标记为失败，或者由方案明确增加 `not_attempted` 类状态。

---

### CR-L02 · 正常失败决策进入回滚时没有及时更新 `rolling_back` 阶段

**位置**

- `debian_launcher.py:2736-2769`
- `debian_launcher.py:2778-2783`
- `debian_launcher.py:3537-3562`
- `debian_launcher.py:3575-3580`

`rolling_back` 主要在外层异常处理时设置。

对于正常进入 finalize 后决定回滚的情况，UI 可能长时间停留在 `finishing`、`verifying` 等客机阶段。

**修复建议**

在进入实际磁盘回滚前发布宿主阶段事件，并同步关闭 `can_force_stop`。清理和恢复阶段同样应具备明确状态。

---

### CR-L03 · `control_lock()` 在 Windows 权限初始化异常时可能泄漏文件描述符

**位置**

- `platform_compat.py:1054-1081`

文件描述符在进入主要 `try/finally` 之前完成 Windows 权限加固。

若 `harden_private_path()` 或权限查询抛出异常，可能跳过统一关闭逻辑。

**修复建议**

在 `open_nofollow()` 成功后立即进入 `try/finally`，将权限初始化、锁获取和释放全部纳入同一资源生命周期。

---

### CR-L04 · 当前测试名称及注释高估了实际覆盖范围

**位置**

- `tests/test_debian_inplace_claude_upgrade.py:150-200`
- `tests/test_debian_inplace_claude_upgrade.py:714-755`

例如，T-04 测试在 `create_verified_backup()` 注入异常，执行流会在进入共享处理分支之前退出。

即使维护模式成功路径未来错误创建 WebDAV 服务，该测试仍可能保持通过。

同样，Boot Script 测试主要依赖字符串存在性和 Bash 语法检查，无法证明参数最终执行语义正确。

**修复建议**

按实际覆盖内容重命名测试，补充可执行的行为级断言，避免以测试名称和注释替代验收证据。

---

# 正向审查结果

以下部分在本轮静态审查中方向正确，建议保留。

| 模块 | 审查结论 |
|---|---|
| `debian_upgrade_tx.py:1332-1383` | P1–P4 核心提交条件较清晰，正常传入的强停、错误健康状态、非零退出及串口错误能够否决提交。 |
| `debian_upgrade_tx.py:1170-1221` | macOS 正常回滚及 `backup_inode` 掉电重放具备有效身份验证。 |
| `debian_upgrade_tx.py:1243-1263` | Windows 快照应用后先持久化 cleanup 状态，再删除快照，顺序正确。 |
| `debian_upgrade_tx.py:1614-1635` | 对有效枚举结果中存在同名快照且缺失可信 ID 的情况，明确拒绝自动删除。 |
| `debian_upgrade_tx.py:614-695` | `\|` 协议、Debian epoch、nonce 关联、枚举及重复终态检查的主要逻辑正确。 |
| `platform_compat.py:900-1051` | 已实现 Windows FileID、WRITE_THROUGH、文件 FlushFileBuffers、原子替换及目录刷盘路径。实际 Windows 耐久性仍需实机验证。 |
| `debian_launcher.py:1798-1821` | seed 脚本使用封闭 profile 白名单，脚本内容通过 Base64 写入。 |
| `debian_launcher.py:2309-2318,3073-3078` | 维护模式在读取用户共享及创建共享服务前完成分派。 |
| `debian_launcher.py:2152-2167,2882-2895` | 维护模式强制后台运行并关闭剪贴板。 |
| `debian_launcher.py:2546-2560,3301-3306` | 新增的宿主机密清理成功判定具有实际文件删除检查。 |
| `debian_engine.py:2919-2933` | `upgrade-claude` 与 `recover-upgrade` 请求字段白名单严格。 |
| `static/debian.js:2665-2703` | 失败横幅根据 `disk_outcome` 判断回滚文案，使用文本节点，并按 VM 与结果 ID 管理关闭状态。 |
| `static/debian.js:2478-2488,2529-2535,2793-2810,3149-3152` | 已纳入维护阶段、密码隐藏、卡片与侧栏更新所需字段。未发现新增 `innerHTML` 注入入口。 |
| `install_app.py:23`、`windows/build_windows_bundle.py:43` | 两个平台打包清单均已加入 `debian_upgrade_tx.py`。 |

---

# Test & Coverage Gaps

## 1. 建议作为下一轮审查准入条件的故障注入测试

| 关联问题 | 必须新增的测试 | 预期结果 |
|---|---|---|
| CR-H01 | `commit_pending` 持久化成功后，在每个清理步骤注入异常 | 已提交决定永不被改写为 rollback |
| CR-H02 | 成功终态后保留超过单次读取上限的日志尾部，末尾加入重复终态 | 拒绝提交 |
| CR-H02 | 成功终态后删除日志、替换日志或留下未换行协议残片 | 拒绝提交 |
| CR-H03 | Swift `write`、`fsync`、排空超时故障 | helper 非零退出，宿主回滚 |
| CR-H04 | 状态与决定矛盾、缺失 inode/FileID、摘要身份错配、跨 VM 事务 | 拒绝全部破坏性恢复操作 |
| CR-H05 | Windows 异常 finalize 时构造 backing chain 错误 | 不执行 `snapshot -a/-d` |
| CR-H06 | 不合法快照列表、缺失 ID、同名不同 ID、创建失败后镜像异常 | 保留事务及恢复材料 |
| CR-H07 | 两个控制器在最终删除前交错预约和创建事务 | 删除被拒绝 |
| CR-H08 | 预约后配置写入、迟到 launcher、直接 launcher、损坏预约 | 不抢占有效预约 |
| CR-H09 | 执行真实生成脚本的候选来源解析函数 | 正确来源通过，空值和歧义来源拒绝 |
| CR-H10 | 临时目录创建失败、部分索引刷新失败、静默审计失败 | 立即失败且不提交 |
| CR-H11 | CLI `--version` 输出文本后非零退出 | 不得标记成功 |
| CR-H12 | Desktop 成功后 CLI 更新及 fallback 超时 | 超时回滚，禁止 partial 提交 |
| CR-M01 | 旧实例请求延迟到新实例启动后抵达 | 新实例忽略旧请求 |
| CR-M02 | 孤儿 VM 与未决事务同时存在 | UI 先回收进程，再进入事务恢复 |
| CR-M03 | `recovery_required` 来源为 `commit_pending` | 不展示回滚旧盘承诺 |

## 2. 现有测试的主要不足

### 客机实际执行语义

`tests/test_debian_inplace_claude_upgrade.py:153-200` 已覆盖各目标的 Bash 语法及关键字符串，但没有充分覆盖执行行为。

本轮发现的 awk 引号错误正好说明，`bash -n` 成功无法证明生成脚本能正确完成候选解析。

建议使用隔离 Debian 13 测试环境及可控命令替身，覆盖：

- GPG 指纹解析与多主密钥拒绝。
- 本地 `.deb` SHA-256 绑定。
- Stage 1 与 Stage 2 的完整实际参数。
- APT 索引部分失败。
- CLI 返回码及超时传播。
- Mihomo 提前退出。
- `EXIT` trap 清理和唯一终态输出。

### 两个平台的真实启动隔离

现有 `T-04` 测试在备份阶段中止，需要补充备份成功后的维护启动路径。

应实际捕获：

- macOS helper argv。
- Windows QEMU argv。
- 用户共享读取调用。
- WebDAV Server 构造调用。
- VNC 密码读取调用。
- 剪贴板桥创建调用。
- seed profile 与执行脚本路径。

### 并发与进程生命周期

当前测试尚不足以证明跨进程互斥成立。

建议使用真实独立控制器进程、同步屏障及可控暂停点，覆盖：

- `control.lock → run.lock` 与 Launcher 反方向获取锁。
- 预约写入和 Launcher 获取运行锁之间的窗口。
- 删除最终提交点。
- Launcher 被终止但 VM 或磁盘工具仍然存活。
- 事务恢复期间的新启动及配置写入。

当前锁获取使用有限重试，未发现能够直接确认的无限等待死锁。但现有设计仍有锁顺序反转和竞争超时风险，不能据此宣称已完成并发闭环。

## 3. 发版与商业隔离

源码差异中以下版本信息一致：

| 文件 | 结果 |
|---|---|
| `bootstrap.py:22,25` | `1.7.21` / Build `37` |
| `manager.py` | `1.7.21` |
| `debian_artifacts.py` | User-Agent 更新至 `1.7.21` |
| `install_app.py:99-100` | Bundle Version `37`，Short Version `1.7.21` |
| `windows/GoldVMManager/GoldVMManager.csproj` | `1.7.21` / `1.7.21.37` |
| `windows/installer.iss` | `1.7.21` / Build `37` |
| `README.md`、`README.en.md` | 下载链接已切换至 `v1.7.21` |

相应测试中的版本期望和 mutation fixture 也已更新。

本次变更清单中未发现直接新增商业闭源实现或商业包资产。但这仅是本轮源码差异审查结论。

以下结果均**未实测核实**：

- GitHub Release 下载链接实际可用性。
- DMG、Windows 安装程序及 Portable ZIP 的真实内容。
- 发布产物 SHA-256。
- Windows NTFS 目录句柄刷盘行为。
- Windows 文件级 Protected DACL。
- APFS 实机克隆与断电恢复。
- QEMU/WHPX 快照应用及删除。
- 完整 Python、Node 回归套件。
- `scripts/check_commercial_isolation.py` 的执行结果。

本轮遵守只读要求，未创建测试文件、修改源码、生成编译缓存或运行需要写入临时目录的完整测试套件。

---

# Final Verdict

**`REQUEST CHANGES`**

首要修复顺序建议为：

1. **事务与恢复安全** — CR-H01、CR-H04、CR-H05、CR-H06、CR-H07。
2. **提交证据完整性** — CR-H02、CR-H03、CR-H12。
3. **跨控制器互斥** — CR-H08、CR-M01、CR-M02。
4. **客机供应链及执行语义** — CR-H09、CR-H10、CR-H11。
5. **恢复展示、机密生命周期及平台实测** — 其余 Medium / Low 项。

目前尚不能证明“提交决定不可逆、未排空绝不提交、身份不明绝不删除、未决事务绝不被普通操作破坏”这些核心安全属性成立。

**不建议合并 `4aea565`，不建议基于当前 HEAD 发布 v1.7.21。**