# REVIEW_PLAN_013_v1 · Debian 旧机原地升级 Claude 独立方案审查

| 审查项 | 内容 |
|---|---|
| 审查对象 | `docs/plans/PLAN_013_debian_inplace_claude_upgrade.md` |
| 方案版本 | v1.0 |
| 方案声明基线 | `39dd8a6` |
| 实际审查 HEAD | `0da88d2` |
| 目标版本 | `v1.7.21` / Build `37`，以方案声明为准 |
| 审查性质 | 只读、独立安全与系统架构审查 |
| 审查日期 | 2026-12-22 |
| **审查结论** | **REVISE_REQUIRED** |

---

## 1. 执行摘要

方案的总体技术方向可行。利用一次性 cloud-init 维护启动完成系统级 Desktop 更新，并以 `golduser` 身份完成 CLI 更新，可以避免向普通用户开放 root 密码、sudo、SSH 或常驻 Guest Agent。

但当前版本**尚未形成可证明的数据安全闭环，不建议进入实现阶段**。

最主要的阻断问题如下。

- 备份失败后仍允许原地升级，与自动回滚承诺直接冲突。
- 掉电恢复依赖会被下一次启动覆盖的 `status.json`，存在误删唯一有效备份的路径。
- 宿主机把收到客机结果与升级事务提交混为一谈，可能在客机尚未完成同步或异常退出时保留损坏磁盘。
- APT 指纹钉扎没有贯穿最终软件包候选选择与安装过程。
- 普通 headless 路径仍会创建宿主机共享服务、挂载用户共享并执行用户自启动脚本，维护模式必须建立独立执行路径。
- macOS 串口日志实际容量与方案假设不一致，可能直接丢失终态消息。

### 1.1 审查范围与证据

已实际读取并交叉核对以下源码。

| 文件 | 重点审查范围 |
|---|---|
| `debian_launcher.py` | 启动锁、维护脚本复用、串口、网络策略、VZ/QEMU 生命周期、退出清理 |
| `debian_engine.py` | `operations`、`_live_state`、`action`、能力检查、启动预约、状态聚合 |
| `debian_builder.py` | 现有模板的 Anthropic APT、CLI 安装、APT 列表清理 |
| `debian_registry.py` | VM 文件布局、磁盘格式、backing generation、运行锁与删除策略 |
| `debian_artifacts.py` | 指纹常量、APFS 克隆、Windows 启动能力状态 |
| `manager.py` | Debian HTTP 路由、响应状态码与异常处理 |
| `static/debian.js` | 卡片渲染、操作菜单、启动预约、强停和密码显示 |
| `GoldDebianVM.swift` | VZ 串口实际容量及强停退出码 |
| `platform_compat.py` | 跨平台防符号链接、ACL、原子替换及目录同步 |
| `managed_registry.py` | 私有 JSON 文件写入与原子替换 |

实际执行的 `git diff --stat 39dd8a6 HEAD -- debian*.py static/debian.js manager.py` 未返回上述范围内的源码差异。

本报告为设计阶段静态审查。没有修改文件，没有执行客机升级、真实掉电、APFS 故障注入或 Windows 快照破坏性测试。方案中的耗时、空间阈值和跨平台运行效果均未经过此次实机验证。

### 1.2 风险分级

| 等级 | 判定标准 |
|---|---|
| P0 | 可能导致不可恢复的数据损失、安全边界突破或错误提交事务，必须在实现前修订 |
| P1 | 可能造成升级失败、错误回滚、错误上报、并发竞态或重要兼容性问题，必须在发版前闭环 |
| P2 | 可维护性、可观测性、兼容性与交互改进建议 |

---

# 2. P0 阻断问题

## P0-01　备份失败后继续升级，违反自动回滚承诺

**方案定位**

- §1.2 第 3 项，L21
- §5.1，L298–306
- §5.2，L309–316
- §6，L331、340

**源码定位**

- `debian_artifacts.py:2070–2095`，`apfs_clone_file`
- `debian_registry.py:389–401`，磁盘创建路径
- `debian_launcher.py:1483–1495`，Windows 磁盘格式与 backing 校验

**问题**

方案明确允许 macOS 克隆失败后设置 `backup_created=False` 并继续升级，Windows 同样允许快照创建失败后继续。

与此同时，用户确认窗口与强制停止提示承诺异常自动回滚。

备份失败并不只代表文件系统不支持 APFS，还可能意味着：

- 宿主机剩余空间不足。
- 磁盘或目录权限异常。
- 文件系统出现 I/O 错误。
- Windows 镜像处于占用或不一致状态。
- 快照操作部分完成后失败。

既有 `apfs_clone_file()` 已经对超时及非零退出码执行失败处理。新方案反而降低了保护强度。

一旦此时发生 `dpkg` 解包中断、客机强停或宿主机掉电，宿主机将无法履行自动恢复承诺。

**修订要求**

1. 将成功创建并验证备份设为维护启动的必要条件。
2. 备份失败时禁止启动客机，返回 `backup_failed` 或更具体的错误码。
3. 对备份文件验证类型、权限、逻辑大小及与原盘的身份关系。
4. Windows 创建快照后重新枚举确认目标快照确实存在。
5. 未经可靠保护的磁盘不得进入维护写入阶段。
6. 删除“备份失败仍继续”的默认策略。

建议状态不变量：

```text
maintenance_guest_started
    => backup_created
    && backup_verified
    && recovery_record_durable
```

**验收要求**

注入 APFS 克隆失败、克隆超时、宿主机磁盘满、Windows 快照失败及权限错误，验证 VM 子进程从未启动，原盘仍可正常打开。

**等级：P0**

---

## P0-02　依赖 `status.json` 恢复掉电事务，存在误删唯一备份的确定性路径

**方案定位**

- §3.3，L129–140
- §5.3，L318–321

**源码定位**

- `debian_engine.py:1243–1281`，`_live_state`
- `debian_engine.py:3073–3107`，`status_reservation`
- `debian_launcher.py:1429–1446`，Windows 初始状态写入
- `debian_launcher.py:1966–1978`，macOS 初始状态写入
- `managed_registry.py:97–116`，`write_private`

**问题**

当前控制器在 `subprocess.Popen()` 之前写入新的 `status.json`。

方案要求下一次启动器获取 `run.lock` 后读取上次 `status.json`，判断是否恢复旧备份。两者存在直接冲突。

实际故障序列如下。

```text
升级任务创建备份
    ↓
客机正在修改 dpkg 数据库
    ↓
宿主机掉电
    ↓
重启后 launcher 和 VM 进程均不存在
    ↓
_live_state() 返回 stopped
    ↓
用户点击普通启动
    ↓
_spawn_launcher() 写入新的普通启动预约
    ↓
上一次 maintenance_mode 和升级状态被覆盖
    ↓
启动器无法可靠判断原备份的事务归属
```

此时即使仍存在 `disk.raw.pre-upgrade`，也无法判断其是否必须恢复。

Windows 方案还明确提出下次维护启动前先清理旧快照，可能直接删除尚未恢复的唯一恢复点。

这是当前方案中最严重的数据恢复缺陷之一。

**修订要求**

新增独立于 `status.json` 和历史摘要的持久化升级事务日志，例如：

```json
{
  "version": 1,
  "transaction_id": "<host-generated-id>",
  "vm_id": "<vm-id>",
  "target": "all",
  "disk_format": "qcow2",
  "backup_kind": "qcow2_internal",
  "backup_id": "<verified-snapshot-id>",
  "phase": "guest_running",
  "commit_decided": false,
  "rollback_required": true
}
```

文件名建议为：

```text
claude-upgrade-transaction.json
```

该文件必须满足：

- 仅由持有 `run.lock` 的启动器修改。
- 独立于运行状态预约。
- 在磁盘首次可能被修改之前完成持久化。
- 所有普通启动、维护启动及孤儿进程回收后的恢复路径均检查该文件。
- 仅在确认提交或回滚成功后清理。
- 文件损坏、备份归属不明或磁盘身份不匹配时进入 `recovery_required`。

**禁止仅凭 `state == 'stopped'` 删除备份。**

历史摘要可以损坏后忽略，事务日志损坏则必须阻止继续写盘。这两种文件的安全语义必须分离。

**等级：P0**

---

## P0-03　终态结果不能作为磁盘提交凭据，强停与异常退出优先级存在冲突

**方案定位**

- §4.1，L226–233
- §4.2，L283–285
- §4.3，L288–292
- §5.2，L309–316

**源码定位**

- `debian_launcher.py:1839–1854`，Windows 退出判定
- `debian_launcher.py:2447–2461`，macOS 退出判定
- `debian_launcher.py:1385–1399`，`_stop_proc`
- `GoldDebianVM.swift:133–139、347–357`

**问题**

方案规定客机先输出：

```text
GVM_UPGRADE_RESULT=...
```

随后才执行：

```bash
sync
systemctl --no-block poweroff
```

但 §4.3 又认为收到终态后客机已经完成同步，允许超时后停止子进程。

这两个时序不一致。

`RESULT` 到达宿主机时，客机可能仍处于：

- 尚未执行 `sync`。
- 文件系统同步阻塞。
- 软件包触发器尚未收尾。
- systemd 正在执行关机任务。
- 关机失败或内核发生异常。

此外，既有启动器在 `force_stop=True` 时可以把最终状态标为 `stopped`，无法单凭该字段判断客机是否干净退出。

macOS helper 明确通过 `exit(143)` 区分强停和正常关机。维护逻辑必须保留这一语义。

方案的 `partial` 行还缺少 `not force_stop` 条件，与强停回滚规则重叠。

**修订要求**

把宿主机提交条件明确为：

```text
commit_allowed =
    valid_unique_result
    && result_semantically_consistent
    && guest_health_verified
    && child_exit_code == 0
    && clean_shutdown_confirmed
    && !force_stop
    && !upgrade_timeout
    && !backend_error
    && !serial_error
    && !dpkg_broken
```

客机建议先完成健康检查及 `sync`，再发结果，然后请求正常关机。

即使调整了这一顺序，宿主机仍须等待正常退出证据。

结果判定必须具有固定优先级：

1. 子进程仍存活或退出状态未知，禁止操作磁盘。
2. 强停、超时、后端故障、异常退出、终态协议异常，执行回滚。
3. `dpkg_broken`，执行回滚。
4. 满足全部提交条件后，才根据组件结果决定保留或回滚。

所有宿主机主动强制终止路径均须标记非干净退出，包括收到结果后的关机超时。

**等级：P0**

---

## P0-04　APT 指纹验证没有贯穿最终候选包选择与安装

**方案定位**

- §2.2，L51–57
- §4.2，L255–267

**源码定位**

- `debian_artifacts.py:195`，`ANTHROPIC_APT_GPG_FPR`
- `debian_builder.py:1194–1216`，现有指纹校验及仓库配置

**核查结果**

方案声明的指纹与仓库常量一致：

```text
31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
```

该结论仅表示与当前源码一致。此次未独立核实上游当前密钥轮换状态。

**问题**

方案首次执行 `apt-get update` 时限定了 Anthropic 源：

```bash
-o Dir::Etc::sourcelist=/dev/null
-o Dir::Etc::sourceparts="$UP_DIR/sources.d"
```

但紧接着执行的 `apt-get install` 没有继承相同源限制。

全量依赖回退时更会恢复使用机器上的全部 APT 源。

因此，即使刚刚成功校验了官方 keyring，也无法据此证明最终安装的 `claude-desktop` 一定来自该官方源。

旧 VM 可能存在：

- 重复的 Anthropic 仓库条目。
- 额外第三方源及同名包。
- 旧缓存中的候选版本。
- 自定义 APT preferences。
- 非标准信任配置及过期索引。

此外，`DESKTOP_AFTER != DESKTOP_BEFORE` 无法区分正常升级与版本降级。

**修订要求**

1. 官方仓库元数据更新与目标包候选解析使用一致、隔离的 APT 配置。
2. 确认目标包候选来源、架构与版本。
3. 依赖回退只扩展允许的 Debian 依赖来源，不得解除目标包来源约束。
4. 安装前检查模拟解析结果，拒绝非预期删除、降级及超出允许范围的系统包变更。
5. 通过 `dpkg --compare-versions` 判断版本方向，禁止用字符串不相等直接表示升级。
6. 软件源更新失败时禁止依靠旧候选版本宣称“已是最新”。
7. 对签名失败、来源异常和候选冲突设置独立错误码，不进入普通依赖回退。

可参考 Debian 官方 [apt-get 手册](https://manpages.debian.org/bookworm/apt/apt-get.8.en.html) 的更新、模拟安装及错误处理语义。

**等级：P0**

---

## P0-05　维护启动不能直接复用普通 headless 分支

**方案定位**

- §2.1，L34–48
- §3.2，L124–127
- §4.2，L237–245

**源码定位**

- `debian_launcher.py:747–809`，headless hook
- `debian_launcher.py:1087–1116`，`build_seed_iso`
- `debian_launcher.py:1349–1368`，`_vm_policy`
- `debian_launcher.py:1499–1518`，Windows WebDAV 与网络放行
- `debian_launcher.py:2061–2119`，macOS 用户共享及启动脚本

**问题**

现有 `headless=True` 只解决了部分隔离需求。

| 边界 | 当前 headless 行为 | 维护模式要求 |
|---|---|---|
| VNC 口令读取与投递 | 关闭 | 关闭 |
| VNC 网络放行 | 关闭 | 关闭 |
| 剪贴板 | 不适用 | 不适用 |
| macOS 用户 VirtioFS | 仍启用 | 完全禁止 |
| Windows WebDAV | 仍可能创建 | 完全禁止 |
| `gold-headless/autostart` | 执行 | 完全禁止 |
| cloud-init 脚本路径 | 固定 GUI 脚本路径 | 独立维护脚本 |

Windows 在生成客机挂载脚本之前已经创建 `LoopbackShareServer`，并把端口传递到 `_vm_policy()`。

因此，仅向脚本构造器提供 `share_mounts=[]` 无法关闭宿主机 WebDAV 服务和对应网络例外。

macOS 同理。用户共享参数通过 `share_args` 独立生成。

另外，`build_seed_iso()` 当前将写入路径和执行路径全部硬编码为：

```text
/usr/local/bin/gold-start-gui.sh
```

方案没有明确修改这一契约。

**修订要求**

在启动入口建立明确的模式分派：

```text
desktop
headless
maintenance_upgrade_claude
```

维护模式必须在读取共享配置和创建共享服务之前完成分支选择。

要求：

- 不读取或解析用户共享路径用于启动。
- Windows 不实例化 `LoopbackShareServer`。
- `host_share_port=None`。
- macOS 仅允许维护需要的 `gvm-vpn` 私有共享。
- 不走普通 `_build_guest_boot_script()` 的 headless hook。
- `build_seed_iso()` 使用内部固定白名单选择维护脚本路径。
- 不通过 API 接受任意脚本路径或脚本内容。
- 禁止将普通启动的输入法、时区探测、桌面初始化等后台工作带入维护环境。

验证必须覆盖最终 QEMU/VZ 参数和宿主机服务创建行为，不能仅检查生成的 shell 脚本文本。

**等级：P0**

---

# 3. P1 高危问题

## P1-01　跨平台备份生命周期与回滚失败处理不完整

**方案定位：** §5.1–§5.3。

**源码定位：**

- `debian_launcher.py:99–121、1203–1271、1416–1417、1930–1933`
- `debian_launcher.py:2186–2207`
- `debian_registry.py:175–202、431–437、849–851`
- `platform_compat.py:525–543、783–806、860–883`

### macOS

`cp -c` 成功不能作为“零额外物理空间”的长期保证。后续 CoW 写入仍需分配物理空间。

现有方案缺少：

- 宿主机剩余空间检查。
- 克隆结果持久化确认。
- 固定备份文件名的历史归属判断。
- `os.replace()` 后目录元数据同步。
- 替换失败后的安全隔离状态。
- 原盘与备份文件的普通文件及硬链接检查。

建议使用事务绑定的备份名称，并在私有目录内完成创建、验证和替换。

### Windows

`_verify_vm_qcow2_backing_chain()` 实际支持两种情形：

- 独立 qcow2。
- 带指定母盘代际的 overlay。

方案把 `chain_len == 2` 当作所有 Windows VM 的固定约束，与源码不完全一致。

此外，原有 `vm_disk_path()` 还保留 raw 路径。维护功能需要明确定义不受支持磁盘的拒绝策略。

内部快照恢复与删除属于不同操作：

```text
snapshot -a
snapshot -d
```

中间可能掉电或失败。不能将其描述为整体原子操作。

建议：

1. 使用事务唯一快照标识，记录实际快照 ID。
2. 不删除无法证明属于当前事务的同名快照。
3. 创建前、恢复后及删除后复核 backing chain 与镜像身份。
4. 恢复成功但删除失败时保留 `cleanup_pending`。
5. 恢复失败时保留快照，进入 `recovery_required`。
6. 所有 `qemu-img` 修改操作必须确认 QEMU 已退出，禁止使用绕过镜像锁的选项。

QEMU 官方明确要求避免修改正在使用的磁盘镜像，详见 [QEMU disk image utility](https://www.qemu.org/docs/master/tools/qemu-img.html)。

**等级：P1**

---

## P1-02　子进程退出与锁生命周期仍存在异常路径缺口

**方案定位：** §2.2 第 5 项、§5.2。

**源码定位：**

- `debian_launcher.py:1385–1399`
- `debian_launcher.py:1847–1900`
- `debian_launcher.py:2186–2207`
- `debian_launcher.py:2450–2497`
- `debian_engine.py:2622–2706`

**问题**

`_stop_proc()` 当前捕获部分进程终止异常后直接返回，并不提供“进程已经确认退出”的强保证。

若依靠调用 `_stop_proc()` 完成作为回滚条件，仍可能对存活中的磁盘执行替换或快照操作。

macOS helper 通过继承 `lock_fd` 延长锁生命周期，Windows 则采用 Job Object 管理，两者在 launcher 被强杀后的行为不能简单视为等同。

现有孤儿进程回收流程也未包含升级事务恢复。

**修订建议**

- 回滚前再次验证 `child.poll() is not None`。
- 对无法确认退出的进程禁止回滚和清理备份。
- 在持有 `run.lock` 时完成恢复、最终结果持久化，再释放锁。
- 对快照工具本身设置超时，并等待工具完全退出。
- 孤儿进程回收完成后检查升级事务。
- 增加启动器被杀、helper 残留、QEMU 残留及 `qemu-img` 操作中断测试。

**等级：P1**

---

## P1-03　keyring 与 `.sources` 的路径安全和原子写入定义不足

**方案定位：** §2.2 第 1 项、§4.2 第 4 项。

**源码定位：**

- `debian_builder.py:1194–1213`
- `debian_artifacts.py:195`

**问题**

方案要求拒绝符号链接并原子写入，方向正确，但 `[ ! -L "$path" ]` 只能检查某一时刻的末级路径。

仍需考虑：

- 父目录是符号链接。
- 父目录所有者或写权限异常。
- 目标是非常规文件。
- 校验与实际使用之间发生替换。
- `/run` 与 `/etc` 位于不同文件系统。
- 验证输入文件与最终落盘 keyring 内容不一致。
- GPG 解析命令自身失败，但管道错误未被正确传播。

尤其需要明确：从 `/run` 直接移动至 `/etc` 不保证获得同文件系统的原子替换语义。

**修订建议**

1. 检查 `/etc/apt`、`keyrings`、`sources.list.d` 的真实目录、root 所有权及写权限。
2. 确认已有目标为可信普通文件，拒绝符号链接、异常硬链接与可被普通用户写入的文件。
3. 下载和解析位于 root 私有工作目录。
4. 在最终目标目录内建立独占临时文件，完成写入、权限设置、同步和原子替换。
5. 对 dearmor 后的最终 keyring 再次执行唯一主指纹校验。
6. 明确拒绝多主密钥、解析失败、无主指纹及空 keyring。
7. 如果 keyring 更新成功而 `.sources` 写入失败，整体事务应中止并恢复。
8. 不直接复制 builder 中使用 `/tmp/anthropic.asc` 的模板构建实现。

上述防护以普通客机用户不拥有 root 为信任前提。对于已被 root 控制的客机，无法通过客机自身脚本重新建立可信执行环境，应明确这一威胁模型边界。

**等级：P1**

---

## P1-04　串口日志容量、解析边界和退出后的尾部读取存在遗漏

**方案定位：** §2.2 第 3 项、§4.3、T-05。

**源码定位：**

- `debian_launcher.py:1182–1200`
- `debian_launcher.py:1342`
- `debian_launcher.py:1711–1745`
- `debian_launcher.py:2266–2317`
- `GoldDebianVM.swift:236–282`

**问题一：平台容量不一致**

| 平台 | 源码实际策略 |
|---|---|
| Windows QEMU | `serial.log` 超过 `64 MiB` 时触发 `serial_flood` |
| macOS VZ | Swift helper 设置 `8 MiB` 容量上限，达到后继续排空并丢弃后续输出 |

数字来源分别为 `debian_launcher.py:1740–1741` 和 `GoldDebianVM.swift:236、250–251`。

因此，方案声明复用统一 `64 MiB` 上限并不成立。

macOS 可能在升级成功后因日志早已达到容量上限而永远收不到 `RESULT`。

**问题二：现有 marker 扫描器不能直接用于事务结果**

`_scan_serial_for_marker()` 使用子串匹配及重叠读取，适合简单就绪回执，不能保证：

- 完整行边界。
- 终态消息只消费一次。
- 超长行的有界处理。
- 阶段合法顺序。
- 重复或冲突结果的拒绝。
- 文件被截断或替换后的安全处理。

**问题三：子进程退出后可能漏读结果**

当前两端主循环均以 `child.poll() is None` 为继续运行条件。

客机可能在两次扫描之间完成输出并退出，宿主机随即离开循环，最终结果尚未被扫描。

**修订建议**

- 使用独立的有界字节流解析器，保存跨块残行。
- 只接受完整行、严格 ASCII、精确 nonce 和固定字段数量。
- 拒绝内嵌控制字符、非法编码、重复冲突终态和非法阶段跳转。
- 对日志替换、截断、容量达到上限设置明确错误状态。
- 子进程退出后再次排空日志，并确认 VZ 异步串口写入已完成。
- 保证重叠读取不会重复消费同一条记录。
- 将 APT、CLI、curl 的详细输出重定向至受限、限量日志，串口仅输出协议字段。

**等级：P1**

---

## P1-05　nonce 的保密性和串口防伪造承诺过强

**方案定位：** §2.2 第 3 项，L61–72。

**源码定位：**

- `debian_launcher.py:475–477`
- `debian_launcher.py:1087–1138`
- `GoldDebianVM.swift:243–251`
- `debian_launcher.py:1342`

**问题**

方案声称 nonce 仅存在于内存和 `seed.iso`，但协议本身会把 nonce 写入 `serial.log`。

此外，cloud-init 可能在客机中保留 user-data、实例缓存及运行日志。删除 `/usr/local/bin/gold-upgrade-claude.sh` 不足以证明所有副本已经清除。

串口设备设置 `0600 root:root` 也不能撤销之前已经打开的文件描述符。非特权 CLI 进程还可能继承 shell 或 cloud-init 的输出通道。

nonce 提供的是单次运行关联能力，不能独立证明消息一定来自可信 root 更新逻辑。

**修订建议**

- 将安全声明修订为 nonce 不进入公开 API、历史结果及普通诊断输出。
- 宿主机串口日志必须使用私有权限或 Windows 专属 ACL。
- 不将 nonce 放入 CLI 环境、进程参数、调试输出及 `set -x` 日志。
- 明确关闭非特权子进程继承的串口描述符，重定向 stdin、stdout、stderr。
- 验证实际串口设备类型及所有权。
- 对 seed、cloud-init 缓存、串口日志建立明确生命周期。
- 区分 `upgrade_nonce`、`secrets_nonce` 和宿主机事务 ID。

**等级：P1**

---

## P1-06　`dpkg --configure -a` 与全量依赖回退可能扩大系统变更范围

**方案定位：** §1.3 第 3 项、§4.2 第 4 项。

**源码定位：**

- `debian_builder.py:1180–1216`
- `debian_builder.py:1245–1248`
- `debian_launcher.py:653–664`

**问题**

`dpkg --configure -a` 会处理系统中所有待配置的软件包，不限于 Claude。

对于长期运行的旧 VM，既有 dpkg 异常可能来自用户自行安装的软件包。自动执行配置脚本会改变原本与升级无关的系统状态。

方案还把任意首次 `install` 失败都作为全量更新与重试的触发条件，包括：

- 依赖缺失。
- 软件包签名失败。
- dpkg 锁占用。
- maintainer script 失败。
- 文件系统空间不足。
- 部分软件包已经解包。

这些错误的处置方式完全不同。

**修订建议**

1. 维护前记录初始 dpkg 健康状态。
2. 对既有异常默认返回 `dpkg_preexisting_dirty`，停止升级。
3. 如确需自动修复，应明确告知其影响范围，并单独定义恢复策略。
4. 只有确认属于依赖解析问题且未进入实际软件包修改阶段，才允许执行全量依赖回退。
5. 对所有真实安装尝试完成后统一执行：

```bash
dpkg --audit
apt-get check
```

6. 同时检查命令退出状态及诊断内容，不能只判断 stdout 是否为空。
7. 不建议对用户长期使用的 VM 无条件执行全量 `apt-get clean` 和清空整个 `/var/lib/apt/lists/`。应尽量限制到本事务产生的缓存。

builder 清理 APT 列表属于模板构建阶段行为，不能直接作为旧机维护行为的依据。

**等级：P1**

---

## P1-07　`partial`、`failed` 与 `dpkg_broken` 的回滚判定未穷尽

**方案定位：** §4.1、§4.2 第 6 项、§5.2。

**源码定位：**

- `debian_launcher.py:1847–1859、2450–2465`
- `debian_builder.py:1215–1231`

**问题**

现有判定表没有覆盖若干常见情况。

| 故障 | 当前方案缺口 |
|---|---|
| Desktop 安装失败，`dpkg --audit` 为空，CLI 成功 | 仍可能已经变更依赖或配置 |
| CLI 单独升级失败 | `failed` 的备份处置未明确 |
| Desktop 与 CLI 均失败 | 无统一回滚判定 |
| 已收到 `partial`，随后强停 | 保留与回滚规则重叠 |
| 已收到 `ok`，随后 VM 异常退出 | 提交条件不明确 |
| GPG 错误发生在源文件变更后 | 被归入未写盘预检失败 |
| 回滚执行失败 | 无独立持久化状态 |
| 初始 dpkg 就已损坏 | 无法区分升级引入和原有故障 |

特别需要指出，方案所谓 `FailedNoMutate` 很难成立。cloud-init 启动、日志、Mihomo 配置投递及 CLI 版本探测都可能产生磁盘写入。

**修订建议**

采用以下判定矩阵，并按表中顺序匹配。

| 条件 | 决策 |
|---|---|
| VM 或磁盘工具仍存活 | 等待或进入恢复待处理 |
| 回滚失败或事务归属不明 | `recovery_required`，保留恢复点 |
| 强停、超时、异常退出、无有效终态、协议异常 | 回滚 |
| dpkg 健康检查失败 | 回滚 |
| 目标全部成功且正常退出 | 提交 |
| Desktop 成功、CLI 失败，系统健康且正常退出 | 可保留 `partial` |
| Desktop 失败、CLI 成功 | 仅在证明系统级变更安全时允许保留，否则回滚 |
| 所有目标失败 | 默认回滚 |
| 已经启动客机后的预检失败 | 默认回滚，或给出可证明安全的例外 |

若保留 `partial`，应明确 CLI 属于用户态更新，无法单靠 dpkg 健康检查证明 CLI 文件及配置完整。

建议将业务结果与磁盘事务结果分开：

```text
overall_status:
    ok | already_latest | partial | failed

disk_outcome:
    unchanged | committed | rolled_back |
    rollback_failed | recovery_required
```

**等级：P1**

---

## P1-08　CLI 更新存在管道假成功与错误版本判断

**方案定位：** §4.2 第 3、5 项。

**源码定位：**

- `debian_builder.py:1220–1231`
- `debian_launcher.py:800–806`

**问题**

方案中的回退命令：

```bash
curl -fsSL ... https://claude.ai/install.sh | bash
```

未明确设置管道失败传播。下载失败而下游 shell 正常结束时，整体退出状态可能被错误判断。

同时，方案在更新后仅检查：

```text
command -v claude
CLI_AFTER != none
```

旧二进制仍存在时，即使所有更新尝试失败，也可能被判定为 `already_latest`。

其他风险包括：

- `--version` 探测没有独立超时。
- `command -v` 命中的可执行文件未必是预期安装路径。
- 用户自定义 `.curlrc` 仍会影响 curl。
- CLI 失败后安装脚本可能产生部分写入。
- `/home/golduser` 存在不代表用户 UID、HOME 及目录所有者均可信。
- `desktop` 单目标不应无条件执行用户可控 CLI 二进制。

**修订建议**

- 仅在目标包含 CLI 时运行 CLI 探测和更新。
- 校验 `golduser` UID 非 root，并核对 HOME、目录类型和所有者。
- 全程以 `golduser` 执行 CLI、下载与安装脚本。
- 使用经过清理的环境和显式代理设置。
- 显式禁止 curl 默认配置影响下载。
- 将下载和执行拆成独立、可验证退出码的步骤。
- CLI 探测、更新和回退分别设置超时，并处理子进程组。
- 只有更新程序成功返回且后置验证成功，才允许报告 `updated` 或 `already_latest`。
- 所有尝试失败而旧版本仍可运行时，必须报告 `cli_upgrade_failed`。

版本协议要区分原始比较值与展示值。Debian 版本可能包含 epoch 分隔符或 `~`，不能先把版本清洗为 `unknown` 再用于判断升级方向。

**等级：P1**

---

## P1-09　Mihomo 就绪条件不足，机密擦除状态存在假成功

**方案定位：** §2.2 第 4 项、§4.2 第 2 项。

**源码定位：**

- `debian_launcher.py:497–513`
- `debian_launcher.py:622–629`
- `debian_launcher.py:668–672`
- `debian_launcher.py:1691–1706`
- `debian_launcher.py:1777–1782`
- `debian_launcher.py:2302–2308`

**问题**

当前普通启动会将 Mihomo 和配置安装至客机持久化路径：

```text
/usr/local/bin/mihomo
/etc/mihomo/config.yaml
```

如果维护启动直接复用，既会修改磁盘，也无法满足严格的一次性秘密生命周期。

仅检查 `kill -0` 与回环端口可连接，无法证明：

- 监听端口属于预期 Mihomo 实例。
- 节点已经可用。
- 目标仓库能够通过代理正常访问。
- 代理中途退出后更新流程能及时停止。

另一个具体问题是 Windows `_eject_and_wipe_secrets()` 在尝试弹盘前即设置 `ejected_secrets=True`。弹盘失败后可能不再重试。

macOS 现有路径在 `_cleanup_stage_secrets()` 调用前即把 `secrets_wiped` 设置为真，同样不能证明每个文件均清理成功。

**修订建议**

- 尽可能将维护专用 Mihomo 配置及临时状态放在 root 私有 `/run` 目录。
- 明确区分启动成功、代理可用、秘密已消费、介质已卸载、宿主机文件已删除。
- 通过显式代理进行受限 HTTPS 可用性检查，保持正常证书校验。
- 保留 `_vm_policy` 数据包硬锁，不允许直连回退。
- 对 `NO_PROXY` 等可能影响代理行为的环境变量显式处理。
- 维护启动期间持续监视 Mihomo 存活。
- 以实际清理成功作为 `secrets_wiped` 判据。
- 弹盘或删除失败应重试并留下明确告警，不能吞掉失败状态。

**等级：P1**

---

## P1-10　总超时预算与客机分阶段超时没有协调

**方案定位：** §3.2、§4.2、§4.3。

**源码定位：**

- `debian_launcher.py:69–97`，`_AcpiShutdownTracker`
- `debian_launcher.py:1708–1729`
- `debian_launcher.py:2247–2250、2274–2296`
- `debian_builder.py:1229`

**问题**

方案默认总超时为 `600s`，CLI 主更新和回退分别允许 `240s`。此外还有启动、代理等待、APT 更新、重试、锁等待和关机。

这些时间全部来自方案配置，尚未实测。

可能发生各步骤仍处于自身允许范围内，宿主机总超时却已触发的情况。

macOS ACPI tracker 依赖 `vm_ready`，Windows 使用 QMP。两端就绪依据不同，维护模式不能仅依靠普通 headless ready marker。

**修订建议**

- 明确定义宿主机总截止时间，从何时开始计时。
- 使用 `time.monotonic()`。
- 单独区分启动超时、步骤超时、整体升级超时和关机超时。
- 各步骤在剩余时间不足时避免发起新的长事务。
- 所有错误出口统一汇总并尝试正常关机，包括 shell 异常退出。
- 强停一律进入回滚路径。
- 关机期间继续读取串口和处理后端错误。
- 真实测量 VZ、WHPX 及开发用 TCG 环境耗时后，再确认默认参数。

**等级：P1**

---

## P1-11　`operations`、启动预约与维护状态存在竞态

**方案定位：** §3.1、§3.3、§3.5、§8.1。

**源码定位：**

- `debian_engine.py:243–252`
- `debian_engine.py:1243–1281`
- `debian_engine.py:1293–1333`
- `debian_engine.py:2734–2765`
- `debian_engine.py:2782–2805`
- `debian_engine.py:2843–2859`
- `debian_engine.py:3073–3127`

**问题**

当前 `operations[name]` 主要用于控制器执行操作期间的互斥。实际启动工作在 `self.lock` 外执行，并在操作结束后清理预约。

维护任务的时间跨度远超过 `_spawn_launcher()` 调用周期，因此不能只依赖 `operations`。

现有逻辑还有以下冲突：

- `cur_op` 存在时，普通 busy 分支可能优先返回，导致维护专属错误码失效。
- 普通 `start` 对活跃 VM 返回幂等成功，维护时可能让用户误以为已启动桌面。
- 启动器 PID 未建立时无法直接强停。
- `_live_state()` 的启动预约宽限为 `5s`，长时间启动或大磁盘备份需要明确锁与状态的覆盖关系。
- 维护结束后 launcher 尚未退出时，`_live_state()` 仍可能返回 `running`。
- 孤儿回收后缺少升级事务收尾。
- Windows 当前通过 `forcestop.request` 文件是否存在决定中止，维护事务需要避免跨运行遗留请求。

**修订建议**

明确以下状态权威顺序。

| 数据来源 | 职责 |
|---|---|
| `operations` | 控制器短期操作预约 |
| `_live_state` | 进程身份与运行锁判定 |
| `status.json` | 当前运行实例的实时状态 |
| 升级事务日志 | 恢复与提交决策 |
| `last-claude-upgrade.json` | 已完成的历史结果 |

要求：

1. 控制器在操作预约中同时记录 `headless=True`、维护类型及目标。
2. 启动预约与启动器状态携带相同的运行实例标识。
3. 维护专属互斥判断优先于普通 headless 和幂等启动判断。
4. PID 尚不可用时返回明确的 `can_force_stop=False`。
5. 回滚期间禁止普通启动、删除和其他修改磁盘的行为。
6. 恢复窗口不能向前端报告可正常启动的 `stopped`。
7. 启动器直接调用也必须自行实施维护门禁，不能只信任 HTTP 层。

**等级：P1**

---

## P1-12　API、CLI 能力门禁与实际启动参数契约不一致

**方案定位：** §3.1–§3.2、T-01、T-02。

**源码定位：**

- `debian_engine.py:133–138`
- `debian_engine.py:2707–2729`
- `debian_engine.py:3032–3054`
- `debian_engine.py:3092–3106`
- `debian_artifacts.py:2995–3022`
- `debian_launcher.py:11、2504–2531`
- `manager.py:2432–2443、2469–2475`

**核查结果**

HTTP 路由及正常 `202` 响应已经具备复用条件，无需新增第二条动作路由。

但其余契约存在偏差。

### 参数白名单

方案只扩大全局字段集合，未完全限定升级动作接收的参数组合。

建议升级请求仅允许：

```json
{
  "action": "upgrade-claude",
  "target": "all"
}
```

对升级请求显式拒绝不适用字段，包括 `network_mode`、`headless`、`check_rich_clipboard`、`confirm_name`。

`target` 缺省时默认 `all`。显式 `null`、布尔值、数组、空字符串及非白名单字符串均返回 `400`。

### 剪贴板参数

现有 `_spawn_launcher()` 在 `headless=True` 分支中并不保证传入：

```text
--clipboard-mode off
```

它可能仅使用 `--no-clipboard`，且预约中的剪贴板字段为 `None`。

T-01 与现有参数生成逻辑不一致。应明确维护模式独立构造参数，并同步定义配置值、有效值与不适用状态。

### Windows 能力字段

`golden_status()` 返回的 `qemu_ready` 已综合 QEMU 与 `qemu-img` 可用性。

`qemu_img_ready` 出现在另一个检查结构中，不能假设当前 `gstatus` 直接提供该字段。

应基于真实字段实现门禁，同时保留 `windows_tcg_dev_enabled()` 的现有开发限制。

### 能力检查

`_launcher_supports_capability()` 使用源码正则匹配。它适合版本偏差检查，但不应被定义为安全认证机制。

新 launcher 必须保持真实的 capability 声明与 argparse 参数一致，缺少能力时应在写入启动预约前拒绝。

**等级：P1**

---

## P1-13　旧模板自愈与工具前置条件覆盖不足

**方案定位：** §4.2 第 3–5 项、§9。

**源码定位：**

- `debian_builder.py:1194–1231`
- `debian_builder.py:1245–1250`
- `debian_launcher.py:1087–1116`

**问题**

现有 builder 在模板构建结束时显式清空 APT 列表，因此空索引并非极端异常，而是实际需要覆盖的初始化状态。

方案虽然考虑 keyring 和 `.sources` 缺失，仍未处理：

- `gpg`、`curl`、`runuser` 或必要工具缺失。
- `/etc/apt/keyrings` 目录不存在。
- 历史 `.list` 与 `.sources` 条目重复。
- Debian 基础源失效。
- TLS CA 证书、时间或系统时钟异常。
- 旧 VM 的 cloud-init 实例缓存导致维护脚本未执行。
- CLI 存在但安装路径与当前模板不同。
- `/home/golduser` 位于独立挂载点，空间与根分区不同。
- 旧磁盘不存在预期的用户或架构不匹配。

**修订建议**

建立维护前置检查表，并区分：

| 情况 | 建议行为 |
|---|---|
| 缺少官方 keyring 或 `.sources` | 经可信流程修复 |
| APT 列表为空 | 初始化必要索引 |
| 缺少 GPG 或信任基础 | 拒绝 Desktop 更新，明确原因 |
| 用户不存在或 UID 异常 | 拒绝 CLI 更新 |
| cloud-init 未执行 | 启动阶段超时并回滚 |
| 非支持磁盘格式 | 启动前拒绝 |
| 系统架构不匹配 | 拒绝安装 |
| 已存在重复或冲突软件源 | 禁止默默切换至其他源 |

`cli` 单目标不应要求 Desktop 的所有 APT 工具均可用。

**等级：P1**

---

# 4. P2 中低危与改进建议

## P2-01　历史结果文件的 Schema 校验应加入语义一致性

**方案定位：** §3.4–§3.5。

**源码定位：**

- `debian_engine.py:1152–1165、1283–1333`
- `managed_registry.py:97–116`
- `platform_compat.py:783–806`

**建议**

除了键白名单、版本正则与枚举，还应校验：

- 限制文件读取大小。
- 文件为普通文件且拒绝符号链接和重解析点。
- `version` 为严格整数类型，拒绝布尔值。
- 时间戳格式及先后顺序。
- `rolled_back=True` 必须存在有效备份证据。
- `ok` 不得与组件 `failed` 同时出现。
- `partial` 仅允许双目标且组件状态一致。
- `skipped` 与请求目标一致。
- `error_code` 和 `overall_status` 匹配。

建议增加公开的 `result_id`，用于区分历史结果、刷新与前端关闭记录。该字段不得复用 `upgrade_nonce`。

**等级：P2**

---

## P2-02　前端应区分维护启动、回滚和恢复失败

**方案定位：** §6。

**源码定位：**

- `static/debian.js:1443–1465`
- `static/debian.js:2348–2389`
- `static/debian.js:2504–2565`
- `static/debian.js:2571–2585`
- `static/debian.js:2869–2901`

**问题及建议**

现有 `chipFor()` 和 `actionRow` 依据普通 VM 状态及 `headless_effective` 渲染。

维护判断应早于普通 headless 判断，否则可能显示“无桌面后台运行”及普通关机按钮。

建议补充前端阶段：

```text
preparing_backup
booting
starting_proxy
checking
upgrading_desktop
upgrading_cli
verifying
finishing
rolling_back
cleanup_pending
recovery_required
```

还应处理：

- 预约期间强停按钮不可用。
- 回滚期间禁止再次强停。
- 恢复失败时明确提示磁盘尚未恢复。
- 密码已经显示时进入维护，应清除 `revealedPasswords` 缓存。
- “知道了”按 VM 与 `result_id` 记录，避免轮询重新展示。
- `cardModel()` 仅纳入实际渲染字段，避免因时间和计数器变化导致频繁重绘。
- 导航栏签名若依赖升级状态，同步修改 `static/debian.js:2901` 附近的签名逻辑。
- 不使用 `innerHTML` 渲染客机版本和错误字符串。

**等级：P2**

---

## P2-03　错误码与用户文案存在过度承诺

**方案定位：** §7。

**源码定位：**

- `debian_engine.py:1312–1318`
- `manager.py:2470–2480`
- `static/debian.js:56`

方案目前把 `dpkg_broken`、`upgrade_timeout`、`upgrade_interrupted` 直接映射为“已自动回滚”。

该提示必须由实际回滚结果决定。

建议补充错误码：

| 错误码 | 含义 |
|---|---|
| `backup_failed` | 未能创建有效恢复点 |
| `host_disk_full` | 宿主机空间不足 |
| `unsupported_disk_format` | 无可用安全备份机制 |
| `recovery_required` | 上次事务需要恢复 |
| `rollback_failed` | 恢复未成功 |
| `backup_cleanup_failed` | 备份清理失败 |
| `serial_protocol_error` | 串口协议无效 |
| `serial_truncated` | 串口达到容量或日志被截断 |
| `apt_source_conflict` | APT 来源冲突 |
| `apt_signature_failed` | 仓库签名校验失败 |
| `dpkg_preexisting_dirty` | 升级前已有软件包异常 |
| `guest_prerequisite_missing` | 旧模板缺少必要工具 |
| `shutdown_timeout` | 结果已收到但关机超时 |

错误提示不得拼接未经清洗的客机输出、代理 URL、宿主机路径或命令行。

**等级：P2**

---

## P2-04　明确磁盘空间阈值的适用范围

**方案定位：** §4.2 第 3 项、§7。

**源码定位：** `debian_registry.py:849–860`。

方案将客机根分区 `512 MiB` 设为最低空间要求。该数字来源于方案，实际适用性未经本次验证。

建议：

- 同时检查 `/`、APT 缓存目录及 CLI 所在 HOME 文件系统。
- 检查可用 inode。
- 将 APT 下载及解包需求纳入预估。
- 单独检查宿主机承载 VM 的文件系统空间。
- 对 APFS CoW 后续增长和 qcow2 内部快照增长设置失败处理。
- 使用真实旧模板测量后再确定默认准入阈值。

**等级：P2**

---

## P2-05　单独核实版本升级与回退兼容性

**方案定位：** §8.2–§8.3。

**源码定位：**

- `debian_engine.py:3128–3132`
- `debian_artifacts.py:2995–3022`
- `debian_launcher.py:11`

版本号变更独立提交的设计合理。

但“旧版忽略新增字段，因此降级零兼容破坏”这一结论缺少依据。

只要存在尚未完成的升级事务，旧版本就可能：

- 忽略事务恢复文件。
- 启动未经恢复的磁盘。
- 未处理遗留快照。
- 无法识别升级中的操作语义。

建议将完成全部维护事务和备份清理作为安全降级前置条件，并在发布说明中明确。

目标版本号及全部打包配置的一致性仍需在实现阶段实际核对。

**等级：P2**

---

# 5. 建议修订后的核心状态机

建议将 VM 运行状态与升级事务状态分开维护。

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Reserved: 请求通过门禁
    Reserved --> Recovering: 存在未完成事务
    Recovering --> Stopped: 恢复成功
    Recovering --> RecoveryRequired: 恢复失败

    Reserved --> PreparingBackup: 持有独占运行锁
    PreparingBackup --> FailedBeforeBoot: 备份失败
    PreparingBackup --> BackupVerified: 备份已验证
    BackupVerified --> GuestRunning: 事务记录已持久化

    GuestRunning --> ResultReceived: 收到有效终态
    GuestRunning --> StoppingAbnormally: 超时或异常
    ResultReceived --> WaitingShutdown: 请求正常关机

    WaitingShutdown --> CommitPending: 正常退出且允许提交
    WaitingShutdown --> RollbackPending: 异常退出或健康检查失败
    StoppingAbnormally --> RollbackPending: 已确认子进程退出

    CommitPending --> CleanupPending: 提交决定已持久化
    RollbackPending --> RolledBack: 恢复并验证成功
    RollbackPending --> RecoveryRequired: 恢复失败

    RolledBack --> CleanupPending
    CleanupPending --> Completed: 清理并持久化结果
    Completed --> Stopped
    FailedBeforeBoot --> Stopped
    RecoveryRequired --> Recovering: 安全重试恢复
```

### 5.1 必须满足的系统不变量

| 编号 | 不变量 |
|---|---|
| INV-A | 没有已验证备份，不允许启动维护客机 |
| INV-B | 存在未解决事务，不允许普通写盘启动 |
| INV-C | VM 或磁盘工具未确认退出，不允许回滚或清理恢复点 |
| INV-D | 任何强停、异常退出、协议错误优先于客机成功结果 |
| INV-E | 事务提交决定持久化之前，不删除唯一恢复点 |
| INV-F | 回滚失败时保留原始恢复材料 |
| INV-G | 普通运行状态覆盖不能破坏事务恢复依据 |
| INV-H | 客机输出不能直接决定宿主机磁盘操作路径 |
| INV-I | 维护启动不创建任何宿主机用户共享服务 |
| INV-J | 未验证实际回滚成功，不向用户展示“已回滚” |

### 5.2 持久化职责划分

| 文件 | 作用 | 损坏时处理 |
|---|---|---|
| `status.json` | 当前启动实例实时状态 | 保守判定运行状态 |
| `claude-upgrade-transaction.json` | 磁盘事务与恢复依据 | 阻止进一步写盘并进入恢复状态 |
| `last-claude-upgrade.json` | 最近一次完成结果 | 忽略损坏内容并告警 |
| 平台恢复点 | 原始磁盘或内部快照 | 保留至提交或恢复得到确认 |

---

# 6. 验收测试矩阵补充

现有 T-01 至 T-09 覆盖了主要功能入口，但仍偏重脚本字符串断言和模拟成功路径，不能证明实际隔离及恢复能力。

建议在原矩阵基础上补充以下测试。

## 6.1 安全边界与供应链

| 编号 | 测试场景 | 必须满足的预期 |
|---|---|---|
| T-10 | 配置多个已启用用户共享后维护启动 | VZ 无用户共享参数，Windows 不创建 WebDAV 服务 |
| T-11 | 用户存在 headless autostart | 维护全过程不执行该脚本 |
| T-12 | 用户 HOME 或 CLI 配置存在异常链接 | root 无 HOME 写入，异常路径安全拒绝 |
| T-13 | keyring 多主密钥、空文件、错误指纹、GPG 解析失败 | 拒绝安装，不进入依赖回退 |
| T-14 | keyring、sources 或父目录为不可信链接 | 安全拒绝，不修改目标文件 |
| T-15 | 其他 APT 源提供同名候选包 | 仅接受经过来源验证的官方候选 |
| T-16 | 仓库签名失败但旧索引仍存在 | 不使用旧索引报告最新版本 |
| T-17 | 代理进程退出、端口被占用、节点不可达 | 不发生宿主直连，正确中止 |
| T-18 | CLI 输出污染串口或继承输出描述符 | 不接受伪造结果，日志容量受控 |
| T-19 | Windows QMP 弹盘失败、macOS 暂存文件清理失败 | 不将清理失败记录为成功 |

## 6.2 事务与回滚

| 编号 | 测试场景 | 必须满足的预期 |
|---|---|---|
| T-20 | APFS 克隆失败或超时 | 不启动客机 |
| T-21 | Windows 快照创建失败或存在同名未知快照 | 保留原恢复点并拒绝不安全操作 |
| T-22 | 创建恢复点后、启动客机前中断 | 下次可安全识别并处理事务 |
| T-23 | 客机修改 dpkg 期间宿主机中断 | 普通启动前先恢复 |
| T-24 | 收到成功结果后、同步或关机前中断 | 不提交异常退出磁盘 |
| T-25 | 已收到 `partial` 后用户强停 | 强停优先，执行回滚 |
| T-26 | `snapshot -a` 成功后、`-d` 前中断 | 重启后可幂等完成清理 |
| T-27 | macOS 原盘替换失败 | 保存备份，进入恢复待处理 |
| T-28 | Windows 快照恢复失败 | 不删除快照，不宣称回滚成功 |
| T-29 | VM 子进程仍存活时进入清理逻辑 | 不执行磁盘恢复操作 |
| T-30 | `status.json` 被新启动预约覆盖 | 独立事务日志仍可恢复 |
| T-31 | 回滚完成后历史摘要写入失败 | 不重复破坏性恢复，不丢失事务依据 |
| T-32 | 存在独立 qcow2、overlay 或不支持的 raw 类型 | 分别正确处理或明确拒绝 |

## 6.3 客机脚本与真实升级路径

| 编号 | 测试场景 | 必须满足的预期 |
|---|---|---|
| T-33 | 缺少 keyring、`.sources` 且 APT 列表为空 | 经可信流程完成更新 |
| T-34 | Desktop 新版本需要额外 Debian 依赖 | 受控回退成功，目标来源不变 |
| T-35 | 升级前 dpkg 已损坏 | 明确区分既有故障，不自动扩大修改范围 |
| T-36 | CLI 下载失败但旧二进制仍存在 | 返回失败，不报告 `already_latest` |
| T-37 | `claude --version` 永久阻塞 | 有界超时并安全结束 |
| T-38 | 版本包含 Debian epoch、特殊符号或超长内容 | 内部比较正确，公开展示安全 |
| T-39 | Desktop 单目标，用户 CLI 被替换为异常程序 | 不运行该用户程序 |
| T-40 | `apt-get` 失败后 dpkg 状态异常 | 不继续 CLI 更新，回滚 |
| T-41 | HOME 独立分区空间不足 | CLI 更新安全中止 |
| T-42 | 正常升级后再次普通启动 | 用户项目、登录态、代理配置及共享配置保持预期 |

## 6.4 串口与生命周期

| 编号 | 测试场景 | 必须满足的预期 |
|---|---|---|
| T-43 | 终态分跨读取块，随后客机立即退出 | 最终排空读取后正确识别 |
| T-44 | 重复、冲突、乱序、错误 nonce 终态 | 拒绝不可信结果 |
| T-45 | macOS 触及 helper 实际串口容量 | 明确报告日志截断并安全处理 |
| T-46 | Windows 串口持续洪水 | 触发保护，保证恢复点仍可使用 |
| T-47 | 收到结果但正常关机超时 | 强停后回滚，不提交 |
| T-48 | launcher 被强杀但 helper/QEMU 仍存活 | 拒绝并发写盘，安全处理孤儿进程 |

## 6.5 并发、控制器与前端

| 编号 | 测试场景 | 必须满足的预期 |
|---|---|---|
| T-49 | 并发 `start` 与 `upgrade-claude` | 仅允许一个运行实例获得磁盘写权限 |
| T-50 | 两个控制器并发提交升级 | 不覆盖关键事务数据，不创建重复恢复点 |
| T-51 | 升级期间删除、代理修改、共享修改、再次升级 | 严格执行对应互斥策略 |
| T-52 | 启动预约期间请求强停 | 不错误发送信号，不误报已中止 |
| T-53 | 维护期间重启 manager | 根据持久化状态恢复正确 UI |
| T-54 | 历史结果文件损坏、过大或是重解析点 | 状态轮询继续可用 |
| T-55 | 维护前密码已显示 | 维护卡片不残留密码 |
| T-56 | 用户关闭结果提示后继续轮询 | 旧结果不重复弹出，新结果正常展示 |
| T-57 | 回滚失败 | UI 明确提示需要恢复，不提供普通启动 |
| T-58 | 旧 launcher 不支持维护能力 | 在启动预约及磁盘操作前拒绝 |

---

# 7. 发版与回退建议

## 7.1 实现前门禁

修订方案至少应包含：

- 独立持久化事务日志和恢复流程。
- 备份失败禁止升级策略。
- 终态结果与磁盘提交条件分离。
- APT 目标包可信来源约束。
- 独立维护启动分支。
- 完整回滚决策表。
- 两端真实串口行为说明。
- 崩溃恢复与异常退出测试矩阵。

上述内容完成后建议重新提交方案审查。

## 7.2 实现阶段门禁

按仓库既有工程纪律执行：

1. 在独立功能分支完成实现。
2. 对升级事务、磁盘操作、客机维护脚本和状态 API 进行独立代码安全审查。
3. 逐条整改审查发现并补齐回归用例。
4. 执行完整 Python、Node、语法及打包一致性测试。
5. 校验 `SHA256SUMS` 和商业闭源隔离。
6. 在 macOS VZ 与 Windows QEMU 上分别进行真实升级和故障恢复验证。

脚本字符串检查、mock 快照成功与真实旧 VM 升级验证应同时保留。

## 7.3 发布前实机验证

建议使用可销毁的旧 VM 副本，分别验证：

- Desktop 单独升级。
- CLI 单独升级。
- 双组件升级。
- 已是最新版本。
- 旧模板软件源自愈。
- 下载失败与依赖回退。
- 升级中途强停。
- launcher 异常终止。
- 宿主机重启后的事务恢复。
- 回滚后再次普通启动。

验证记录应保留脱敏后的阶段结果、软件包健康状态、磁盘恢复结果、退出码及相应 SHA-256 校验记录。

本次审查未实际运行这些测试，不对发版可用性作实测背书。

---

# 8. 安全边界最终核查

| 核查项目 | 结论 | 说明 |
|---|---|---|
| 无新增 root 密码 | 设计可保持 | 维护脚本无需新增登录认证 |
| 无新增 sudo | 设计可保持 | cloud-init 已具备必要系统执行权限 |
| 无新增 SSH / Guest Agent | 设计可保持 | 无需引入常驻控制通道 |
| 零 root 写入 `/home/golduser` | 有条件成立 | 必须隔离 CLI 执行环境并禁止复用 builder 的 HOME 写入逻辑 |
| 维护禁用 VNC | 有条件成立 | 现有 headless 机制可复用 |
| 维护禁用剪贴板 | 有条件成立 | 需统一 CLI 参数和状态字段 |
| macOS 禁止用户 VirtioFS | 未闭环 | 需要在宿主机参数生成前截断 |
| Windows 禁止 WebDAV | 未闭环 | 需要在共享服务实例化前截断 |
| 禁止 headless autostart | 未闭环 | 必须独立维护脚本分支 |
| VPN 数据包硬锁 | 设计可保持 | 禁用共享端口例外并禁止直连回退 |
| Anthropic 主指纹一致性 | 已核对源码 | 与 `debian_artifacts.py:195` 一致 |
| APT 最终安装来源可信 | 未闭环 | 受限更新与安装配置不一致 |
| 串口 nonce 防伪造 | 部分成立 | 需补充日志、继承 FD 和协议语义约束 |
| 自动备份 | 不通过 | 当前允许备份失败后继续 |
| 强停自动回滚 | 不通过 | 提交条件及异常优先级存在冲突 |
| 宿主机掉电恢复 | 不通过 | 依赖可被覆盖的运行状态文件 |
| Windows backing chain 保护 | 部分成立 | 缺少恢复后复核及独立镜像兼容 |
| API 与前端互斥 | 部分成立 | 预约、活跃、回滚阶段尚未统一 |
| 旧版本安全降级 | 未核实 | 尚未解决未完成事务的跨版本兼容 |

---

# 9. 最终审查结论

## **REVISE_REQUIRED**

本方案具备继续推进的技术基础，但 v1.0 尚未达到安全实现及发版准入条件。

下一版方案必须优先解决以下阻断项：

- **P0-01**　备份失败禁止启动维护客机。
- **P0-02**　独立持久化事务日志及掉电恢复。
- **P0-03**　以正常退出和完整健康验证作为事务提交条件。
- **P0-04**　APT 官方来源约束贯穿候选解析及最终安装。
- **P0-05**　维护执行路径与普通 headless 启动彻底分离。

完成上述修订，并补齐 P1 问题的状态契约、恢复策略及验收矩阵后，再提交下一轮独立方案审查。

**当前审查意见：暂不批准进入功能实现阶段。**