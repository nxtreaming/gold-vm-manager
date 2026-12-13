# REVIEW_PLAN_011：剪贴板保护（G05）/ 升级失败保护（G04）/ 底座只读自检（G02）方案审查

> 审查对象：`docs/plans/PLAN_011_p0_clipboard_upgrade_preflight.md`（152 行）
> 审查日期：2026-12-13（案子 O20261213-11 第 1 轮）
> 审查方式：逐条对照仓库当前真实源码（行号以当前工作区为准），并运行现有相关回归作为基线。
> 本轮只新建本报告，未改任何源码、测试或其他文档。

---

## 0. 结论（先看这里）

**结论：需先修订，暂不能进入 Step 3 编码。**

| 级别 | 数量 | 编号 |
|---|---|---|
| Blocking（阻断） | 3 | B1、B2、B3 |
| High（高危） | 6 | H1 – H6 |
| Medium（中危） | 8 | M1 – M8 |
| Low（低危） | 7 | L1 – L7 |

三条阻断问题：

1. **B1**：方案让 `host_to_guest` 对外保持 `clipboard_enabled=True`，但从注册表到启动器、`status.json`，再到 `open-vnc` 打开 Viewer，整条运行链路现在只认布尔值。方案没写 `clipboard_mode` 怎么一路传下去。按现有代码，`host_to_guest` 实际会被当成**双向**：Viewer 带 `-AcceptClipboard=1` 启动，正是 G05 要防的那种覆盖。
2. **B2**：方案和 3 处现有测试断言直接冲突（`tests/test_vnc_single_window.py:65`、`tests/test_clipboard_defaults.py:490-492`、`tests/test_host_tools.py:423`），但又声称"现有契约零削弱 / 全量保留"。
3. **B3**：现在 `import_golden_template` 从不删除旧代际。方案要新加"只保留两代"的删除逻辑，却没写谁来删、什么时候删、持哪把锁、怎么认定还在被依赖。Windows 的 qcow2 overlay VM 依赖自己的 base 代际，删错就会**永久无法启动**。

修订版（建议命名为 PLAN_011 v2）先解决 B1–B3 和 H1–H6，再进入编码。

---

## 1. 核验方法与基线

| 项 | 结果 |
|---|---|
| `python3 -B -m unittest tests.test_clipboard_defaults tests.test_vnc_single_window` | 39 个用例，2 failures + 2 errors。4 个都报 `unsafe-parent`（`host_tools.py:106-107` 要求祖先目录属主是 0 或当前用户，而本审查沙箱里 `/tmp` 的属主映射成了 `nobody`）。属于**环境问题**，与 PLAN_011 无关。`test_vnc_single_window` 全部通过。 |
| `python3 -B windows/build_windows_bundle.py --verify-only` | `{"ok": true, "file_count": 36}` |
| `verify_version_and_policy_invariants()` | 6 处版本一致，都是 `1.7.17` |
| `sha256(packet_policy.py)` | `3feded0b…51da10a`，与 `windows/build_windows_bundle.py:197` 的基线一致 |
| `check_opensource_redline.sh` | 本仓库里**没有**这个脚本（`scripts/` 不存在；历史审查 `REVIEW_CODE_006` 也记录"仓库快照里没有对应的词表或脚本"），方案验收第 6 项在本仓库无法执行（见 L2） |

已确认没问题、修订时应保留的现状：

- `_parse_tigervnc_clipboard_mode`（`debian_engine.py:289-319`）对重复、双横线、非数字值、缺值、任何含 `clipboard` 的未知 token 都返回 `unknown`，即 fail-closed。`-MaxCutText=1048576` 不含 `clipboard` 子串，不会误判。
- 串口标记 `GOLD_CLIPBOARD_UNENFORCED` 不包含 `GOLD_CLIPBOARD_ENFORCED` 子串（`debian_launcher.py:332/352`），扫描互不串扰。
- 所有母镜像发布路径都在 `build.lock` 内：Engine 导入 `debian_engine.py:1192-1194`；Builder `debian_builder.py:1872 → 1899 → 1739/2209`。`current.json` 的切换都在 `registry.state_lock` 内（`debian_artifacts.py:2281-2286`）。
- Tart 的 `isolated-clipboard-locked` / `isolated-clipboard-conflict` 硬门禁（`preinstall_runtime.py:1053-1067`，测试 `tests/test_clipboard_defaults.py:374-406`）在方案中明确保持不变，同意。

---

## 2. Blocking（阻断）

### B1｜`clipboard_mode` 在运行链路中无传播定义，`host_to_guest` 会退化为双向 Viewer

**依据（现有链路全部是布尔值）：**

- `debian_engine.py:1777`：`clip_enabled = entry.get('clipboard_enabled', True) is not False`。在方案里 `host_to_guest` 也是 `True`。
- `debian_engine.py:1929, 1957-1959`：`_spawn_launcher` 只在 `False` 时传 `--no-clipboard`，`True` 时**不传任何参数**（为了兼容旧启动器）。
- `debian_launcher.py:1309-1312`（macOS VZ）和 `1766-1769`（Windows QEMU）：启动器在没收到 CLI 参数时，回退到 `config.get('clipboard_enabled', True)`，也就是 `True`。
- `debian_launcher.py:389`：启动脚本只有 `clip_flag = '1'/'0'`；`779/782` 把 Accept 和 Send 都设成同一个 `$CLIP_ENABLED`，也就是 `-AcceptCutText=1 -SendCutText=1`。
- `debian_engine.py:69-76`：`_effective_clipboard()` 返回 `bool`；`1815-1816` 得到 `eff_clip=True`；`1876-1877` 调 `_open_tigervnc(viewer, port, password)`，默认 `clipboard_enabled=True`，于是 `616` 生成 `-AcceptClipboard=1 -SendClipboard=1`。
- `debian_engine.py:1823`：`expected_clip_mode = 'enabled' if eff_clip else 'disabled'`，只有两个值。

**后果**：方案 §1.1 只定义了注册表层的 `resolve_clipboard_mode`，§1.2 只给了目标参数表。从注册表到启动器 CLI、`status.json`、`_effective_clipboard`，再到 `open-vnc`、`_open_tigervnc`、冲突比较，整段都没有说明。只要漏掉任何一层（最可能漏的是启动器回退读 `config.clipboard_enabled`，以及 `_open_tigervnc(clipboard_enabled=True)`），`host_to_guest` 就等于 `bidirectional`。宿主机的 Excel/WPS/Figma 剪贴板照样会被客机覆盖，G05 的核心承诺失效。

**修订要求：**

1. 唯一真源：`debian_registry.resolve_clipboard_mode(entry)`。Engine 和 Launcher **都必须**调用它，禁止任何地方再直接读 `clipboard_enabled` 来决定剪贴板行为。
2. 启动器加 `--clipboard-mode {off,host_to_guest,bidirectional}`，并把 `'clipboard-mode'` 加进 `LAUNCHER_CAPABILITIES`（`debian_launcher.py:11`）。Engine 沿用 `debian_engine.py:1927` 的源码嗅探方式：模式是 `host_to_guest` 而启动器不支持时，**拒绝启动**（409 `launcher_outdated`）或降级为 `off`，**绝不能**落到双向。
3. 启动器把 `clipboard_mode` 写进 `status.json`；Engine 新增 `_effective_clipboard_mode(status, entry)`。
4. `open-vnc` 的 Viewer 模式取"运行态模式"和"当前配置模式"里**更严格的那个**（`off` < `host_to_guest` < `bidirectional`）。Viewer 侧的限制不需要重启客机就能生效，所以用户把运行中的 VM 改成更严格的模式后，再次 `open-vnc` 立即生效；改宽松才需要重启。
5. `_open_tigervnc` 保留 `clipboard_enabled: bool` 参数（`tests/test_clipboard_defaults.py:247-257` 依赖它），另加关键字参数 `clipboard_mode`，两者同时传入且冲突时抛 `ValueError`。
6. 测试加一条端到端断言：注册表是 `host_to_guest` 时，`_spawn_launcher` 的 argv、Launcher 生成的启动脚本、`open-vnc` 的 Popen argv 分别是 `--clipboard-mode host_to_guest`、`-AcceptCutText=1 -SendCutText=0`、`-AcceptClipboard=0 -SendClipboard=1`。

### B2｜与现有测试契约直接冲突，方案却声称"零削弱 / 全量保留"

| 现有断言 | 方案改动 | 冲突 |
|---|---|---|
| `tests/test_vnc_single_window.py:65,74`：`['-AcceptClipboard=0', '-SendClipboard=1']` 必须返回 `'unknown'` | §1.2 改为返回 `'host_to_guest'` | 预期值被改，且方案的涉及文件列表里没有这个测试文件 |
| `tests/test_clipboard_defaults.py:490-492`：`install_app.py` 源码里必须有字面量 `'CFBundleVersion'\s*:\s*'(\d+)'`，且值为 `32` | §2.1 改成 `CFBundleVersion = str(bootstrap.BUILD_NUMBER)`、`BUILD_NUMBER = 100` | 正则匹配不到（`assertIsNotNone` 失败），值也不再是 32 |
| `tests/test_host_tools.py:423`：打包产物 `Info.plist` 的 `CFBundleVersion == '32'` | 同上 | 值变成 `'100'` |

固定要求是"不要为了让测试通过去改测试预期"。这三处属于**有意的契约变更**，必须在方案里逐条写明、获得负责人批准，不能靠编码阶段悄悄改。

**修订建议（二选一，写进方案）：**

- **A（推荐，改动最小）**：`install_app.py` 仍保留字面量 `'CFBundleVersion':'<N>'`；`bootstrap.BUILD_NUMBER = <N>`；在 `verify_version_and_policy_invariants` 和新测试里断言二者相等。`<N>` 必须比 32 大且单调递增（例如 33）。`test_clipboard_defaults.py:492` 和 `test_host_tools.py:423` 里的 `32` 要按发版惯例同步更新（历史提交 `0c7fcec chore(release)` 就改过 `tests/test_clipboard_defaults.py`）。这一点要在方案中写成"发版号变更"并获批。
- **B**：保持 `_parse_tigervnc_clipboard_mode` 的语义不变，另起一个三态解析函数（例如 `_parse_tigervnc_clipboard_mode3`）供 `_find_tigervnc_viewers` 使用，现有真值表测试原样保留。如果坚持直接改原函数，就必须在方案里写明"把 `test_vnc_single_window.py:65` 的预期从 `unknown` 改为 `host_to_guest`"并获批。

另外，方案 §4 的涉及文件列表还缺少：`tests/test_vnc_single_window.py`、`tests/test_host_tools.py`、`tests/test_windows_merge_security.py`（`:112` 调用了版本不变量检查）、`API_CONTRACT.md`（`:83-84` 的剪贴板契约）、`windows/GoldVMManager/GoldVMManager.csproj`、`.github/workflows/build-windows.yml`。

### B3｜新增的母镜像代际清理是破坏性操作，方案完全没有说明

**依据：**

- 现状：`import_golden_template`（`debian_artifacts.py:2196-2298`）**从不删除**旧代际，只在发布失败且 `current.json` 没指向新代际时删自己的新目录（`2288-2297`）。所以方案 §2.2.1 的"最多仅保留 current 及 previous"是**新增**的 `rmtree` 能力。
- Windows QEMU 的 VM 是 qcow2 overlay，它的 base 记录在 `entry['backing_generation']`（`debian_registry.py:313, 371`）。启动前 `_verify_vm_qcow2_backing_chain` 要求 `golden/releases/<gen>/disk.qcow2` 必须存在（`debian_launcher.py:1036-1047`），base 一旦被删，VM 就**永久无法启动**，用户数据只剩一个无法独立打开的 overlay。
- `create_debian_vm` 第 1 阶段在 `state_lock` 内取得 `golden_disk`（`debian_registry.py:285-313`），第 2 阶段在**锁外**做 `qcow2_create_overlay` / `apfs_clone_file`（`319-327`），第 3 阶段**不会**再确认 base 代际是否还在（`337-381`）。

**后果**：如果清理和创建交错执行（比如连续两次导入，或者回退后紧接着导入），清理可能删掉正在被创建中的 VM 引用的代际，或者刚发布的 overlay 引用的代际。方案只有一句"以及任何仍被 `debian_registry` 中 overlay 依赖的 base generation"，没有给出实现路径、锁和失败策略。

**修订要求（写成单独一节 `prune_golden_generations`）：**

1. 只在**发布成功之后**、同时持有 `build.lock` 和 `registry.state_lock` 时执行。清理失败不影响发布（记录事件即可）。
2. 保留集合 = {新的 current, previous_generation} ∪ {注册表所有条目的 `backing_generation`} ∪ {逐个读 `vms/*/config.json` 得到的 `backing_generation`}。
3. **出现以下任意情况就整体跳过清理（fail-safe）**：注册表或任一 `config.json` 读不了；存在 `disk_format=='qcow2'` 但缺 `backing_generation` 的 VM；`vms/` 下有 `.creating-*` 暂存目录（创建正在进行）。
4. 只删除匹配 `GEN_ID_RE`（`debian_artifacts.py:190`）、且是真实目录（非 symlink/reparse）的 `releases/<gen>`；永不碰旧版布局 `golden/disk.raw`、`golden/efi-vars.bin`。
5. Windows 上 qcow2 被 `os.chmod(0o400)` 设成了只读（`debian_artifacts.py:2249`），`rmtree` 需要先清只读属性的 onerror 处理，否则会删到一半。
6. `create_debian_vm` 第 3 阶段补一次复核：qcow2 时 `releases/<backing_gen>/disk.qcow2` 仍然存在，否则回滚暂存目录并返回 409。
7. 测试：被 overlay 引用的代际不删；有 `.creating-*` 时跳过；注册表损坏时跳过；只读文件在 Windows 分支能删除。

---

## 3. High（高危）

### H1｜`resolve_clipboard_mode` 的优先级会在降级、回退后把用户已关闭的剪贴板悄悄重新打开

**依据**：旧版本的 `_validate_registry`（`debian_registry.py:71-87`）不校验也不剔除未知键；`set_debian_clipboard`（`432-446`）把整个 `entry` 写回，会**原样保留**新版写入的 `clipboard_mode`。

**场景**：新版设为 `bidirectional` → 用户回退到旧版 App（G04 本身就在鼓励回退）→ 在旧版里关闭剪贴板（`clipboard_enabled=False`，但残留的 `clipboard_mode='bidirectional'` 还在）→ 再升级到新版。按方案规则 1，"`clipboard_mode` 合法就以它为准"，结果是 **`bidirectional`，剪贴板被悄悄重新打开**，属于安全回退。

**修订**：

- 两个字段不一致时取**更严格**的一方：`clipboard_enabled is False` 时一律视为 `off`；`clipboard_mode=='off'` 时也视为 `off`；只有二者一致时才采用 `clipboard_mode`。
- `_validate_registry` 增加校验：`'clipboard_mode' in entry and entry['clipboard_mode'] not in CLIPBOARD_MODES` 时报 500 `invalid_debian_entry`，和 `clipboard_enabled` 的类型校验风格一致（`:85`）。
- 写入时保证两个字段原子一致（同一次 `write_private`）。
- 测试覆盖"残留 mode + enabled=False → off"。

### H2｜旧语义 `enabled=True` 会把 `host_to_guest` 悄悄放宽成双向

**依据**：方案 §1.1 规定"只传 `enabled=True` 时设为 `'bidirectional'`"。现有前端切换逻辑（`static/debian.js:2060-2063`）只发 `{enabled: nextEnabled}`，`set_clipboard` 的入参校验是 `set(payload) != {'enabled'}` 就拒绝（`debian_engine.py:1448`）。

**后果**：处于 `host_to_guest` 的 VM，只要被任何"旧式布尔开关"操作一次（旧前端、脚本自动化，或者用户点"关闭→开启"），都会变成双向，没有任何提示。

**修订**：

- 当前模式不是 `off` 时，`enabled=True` 是**空操作**（保持现模式）；从 `off` 打开时，恢复 `clipboard_last_on_mode`（默认 `bidirectional`，保持旧语义）。
- API 入参允许三种形式：`{enabled}`、`{mode}`、或二者一致的 `{enabled, mode}`。冲突时返回 400 `invalid_clipboard_setting`，并给出精确的入参白名单。
- 前端改成三态选择（关闭 / 仅宿主→客机 / 双向），`cardModel`（`static/debian.js:2130-2135`）要加入 `vm.clipboard_mode`，否则切换后卡片不会重绘。

### H3｜"客机绝不能覆盖宿主机剪贴板"说过头了：Windows 没有 Viewer 冲突检测，客机侧锁定也可以被绕过

**依据：**

- Windows 的 `open-vnc`（`debian_engine.py:1817-1821`）**每次都直接新开 Viewer**，不枚举、不终止已有 Viewer。冲突检测只在 macOS 分支（`1822-1882`）。之前以双向参数打开的 Viewer，在 VM 用新模式重启后，如果用户点了 TigerVNC 断线对话框里的"重连"，仍会用旧 argv（`-AcceptClipboard=1`）连上来。
- `copy-vnc-password`（`1883-1893`）就是为了让用户把密码粘贴进**任意 VNC 客户端**（比如 macOS"屏幕共享"），这些客户端默认双向。
- 客机侧 `Xtigervnc` 由 `su - golduser -c '...'` 启动（`debian_launcher.py:701-876`），进程属于 golduser。客机里任何 golduser 进程都能 `pkill Xtigervnc` 后不带参数重新启动（默认 `SendCutText=1`）。`-AllowOverride=desktop` 只能挡住 `vncconfig -set`，挡不住重启 Xvnc。
- `clipboard_guest_enforced` 的来源是 golduser 可写的 `state.json`，经 root 转发到串口（`debian_launcher.py:757-765, 878-897`），客机可以伪造成"已强制"。

**修订：**

- 方案要明确：**唯一可信的边界是"本 App 启动的 TigerVNC Viewer 的参数"**。客机侧参数只是纵深防御，`clipboard_guest_enforced` 只能作提示，不能作安全保证。这和 `API_CONTRACT.md:84` 对 disabled 模式的表述（"host TigerVNC viewer … is the guest-unbypassable enforcement boundary"）一致。
- Windows：用 `_record_viewer_proc` 已记录的进程（`debian_engine.py:694-702`），按 VM 维度跟踪；模式变更、VM 停止或重新 `open-vnc` 时，终止这个 VM 的旧 Viewer。或者补齐 Windows 版 Viewer 枚举。实现之前，前端在 Windows + `host_to_guest` 下要显示"请关闭旧桌面窗口"的提示。
- `copy-vnc-password` / `reveal-vnc-password` 在 `off` / `host_to_guest` 模式下附带警告："第三方 VNC 客户端不受单向保护"。
- 方案 §1.2 的"客机绝不能覆盖宿主机剪贴板"改成准确表述："经本 App 打开的桌面窗口中，客机不能覆盖宿主机剪贴板"。

### H4｜客机侧状态与串口标记链路没有扩展到 `host_to_guest`，且初始状态会被误标为"已强制"

**依据：**

- 启动时 `status['clipboard_guest_enforced'] = None if (headless or not eff) else True`（`debian_launcher.py:1315, 1772`）。`host_to_guest` 的 `eff=True`，没有任何证据就被初始化成 **`True`（已强制）**。
- root 侧的串口转发器只在 `not clipboard_enabled` 时生成（`debian_launcher.py:878-897`），只匹配 `"mode":"disabled_unenforced"` / `"mode":"disabled"`。
- 宿主机侧扫描只在 `not effective_clipboard` 时运行（`debian_launcher.py:1527-1536`、`2142-2155`）。
- 参数被拒绝后的兜底重启（`debian_launcher.py:804-813`）会**完全不带剪贴板参数**重启 Xvnc，回到 TigerVNC 默认的 `SendCutText=1`。

**修订：**

- `host_to_guest` 的初始值设为 `None`（未知）。
- 为它生成转发器，使用不会和现有标记互为子串的新标记，例如 `GOLD_CLIPBOARD_H2G_OK` / `GOLD_CLIPBOARD_H2G_UNENFORCED`；`grep` 模式要带结尾引号（`"mode":"host_to_guest"`），避免和 `host_to_guest_unenforced` 前缀混淆。
- 兜底重启分支写入 `host_to_guest_unenforced`。
- 测试用 stub Xvnc 覆盖：现代 help 文本、缺 `SendCutText`、参数被拒绝重启这三条分支（可参照 `tests/test_clipboard_defaults.py:177-231` 的桩方式）。

### H5｜`export-user-data` 的价值和攻击面不成比例，安全红线也不完整

**依据与问题：**

1. **价值**：VM 的共享目录本来就在宿主机上（`runtime_shares.validate_shares` 校验的是宿主机真实目录，`runtime_shares.py:205-237, 255-283`）。把它们复制一份到 `state_dir/exports` 救不出任何东西；真正有救援价值的客机磁盘数据，方案又明确禁止导出。
2. **信任域混用**：`state_dir` 存放 `vnc-secret.json`、VPN bundle 等私密数据（`debian_registry.py:359-363`），而且 `STATE_DIR` 本身就在共享目录的保护树里（`runtime_shares.py:165, 175`）。往里写最多 512 MiB 由客机可写共享（rw share）控制的内容，是信任域混用；在升级故障这种磁盘可能本来就紧张的时候，还会挤占空间。
3. **TOCTOU / 特殊文件**：`O_NOFOLLOW` 只保护最后一段路径，中间目录被换成 symlink 仍会穿越，需要用目录 fd 逐级 `openat`（`os.open(..., O_DIRECTORY|O_NOFOLLOW, dir_fd=...)`）。rw 共享可以被客机放进 FIFO，必须用 `O_NONBLOCK` 打开再 `fstat` 判断 `S_ISREG`，否则先 lstat 后 open 会被换成 FIFO 而**永久阻塞**。方案也没提硬链接：`diagnostics._open_verified_regular_fd`（`diagnostics.py:535-557`）已经拒绝 `st_nlink != 1`，应当复用。Windows 还要处理 reparse point 和 ADS。
4. **黑名单不完整**：只列了 `.ssh/.gnupg/.aws`，漏掉 `.env`、`.netrc`、`.git-credentials`、`.git/config`（可能带 token）、`.kube`、`.docker/config.json`、`id_*`、`*.pem`/`*.key`、`*.p12` 等。黑名单天然会漏。
5. **状态互斥**：只说"必须处于 stopped/failed"。但 `_live_state` 里**没有 `failed` 状态**（`debian_engine.py:838-840` 把 failed 映射成 `stopped`），而且 `orphaned` / `unknown` 也必须拒绝。更关键的是，只检查一次不够，导出全程要持有 `dreg.try_vm_run_lock(vdir)`（`debian_registry.py:105-128`），并预占 `self.operations[name]`，否则导出过程中用户可以启动 VM。
6. `last_build_number` 目前不在 VM 条目里，需要定义写入时机（创建或启动时写 `created_build_number` / `last_started_build_number`）。

**修订建议**：本方案把导出**缩小为"仅清单导出"**：脱敏元数据 + 共享目录清单（名称、读写属性、是否存在、文件数和字节数统计，不复制内容）+ 用 `diagnostics._read_safe_tail` / `redact_text`（`diagnostics.py:595-615`）生成的串口日志 64 KiB 脱敏尾部。导出位置沿用诊断导出的"用户选择目录 / reveal"模式，不放进 `state_dir`。复制文件内容的能力单独立项，届时按上面第 3–5 条给出完整设计。如果坚持本期就复制内容，以上 1–6 条都必须写进方案并配测试。

### H6｜`rollback_golden_template` 的锁序、占位、完整性校验和代际语义不完整

**依据：**

- 方案写的是"`Controller.lock` 检查 → 释放 → 非阻塞 `_acquire_build_lock`"。代码里有两把不同的锁：`manager.Controller.lock` 和 `DebianController.lock`（`debian_engine.py` 中的 `self.lock`），方案没说是哪一把。现有母镜像操作的惯例是：在 `DebianController.lock` 内检查 `__golden__`，**同时写入 `self.operations['__golden__']` 占位**，释放后再拿 `build.lock`，最后在 `finally` 里清掉占位（`debian_engine.py:1014-1020, 1182-1210, 1301-1321`）。方案漏了占位这一步，在"释放锁"和"拿 build.lock"之间存在 TOCTOU。
- `current.json` 的读改写（读出 previous → 写回）必须在 `build.lock` 内**并且**在 `registry.state_lock` 内完成，和 `import_golden_template` 对齐（`debian_artifacts.py:2281-2286`），否则会和并发的 `create_debian_vm` 第 1 阶段（`debian_registry.py:285-289`）交错。
- 要求"无活跃 VM"并不是安全必需：回退只改指针，raw VM 是独立 clone，overlay VM 固定在自己的 `backing_generation`。反过来，这个要求还会让用户在故障时被迫关掉所有 VM。建议改成"提示但不阻断"，或者至少说明理由。
- 回退之后 `previous_generation` 是什么值没有定义。如果写成被回退掉的故障代际，第二次"回退"就会**前滚**回故障版本。
- 完整性校验不够：raw 磁盘没有 sha（方案用了"或"字含糊带过）。

**修订：**

- 明确锁是 `DebianController.lock` 加 `__golden__` 占位，锁序固定为 `DebianController.lock`（短持有，不嵌套）→ `build.lock` → `registry.state_lock`，并且**禁止**持有 `self.lock` 时去拿 `build.lock`。
- 回退后 `previous_generation` 取目标代际自己 `template.json` 里的 `previous_generation`（没有就是 `null`），故障代际写入 `rolled_back_from`，并在新的 `quarantined_generations` 里登记，禁止再次被设为 current。
- 校验清单：目录名匹配 `GEN_ID_RE`，且等于 `template.json.generation`；`disk_format == active_disk_format()`；`os == active_guest_os()`（防止跨架构回退）；`efi-vars.bin` 的 sha256 等于 `template.json.efi_sha256`（`debian_artifacts.py:2267` 已经记录）；qcow2 调 `verify_qcow2_standalone`；raw 校验 `st_size` 等于导入时记录的 `disk_size`，并且不小于 512 MiB 下限（`:2216`）；全部用 `is_reparse_or_symlink` 拒绝链接。
- 失败处理：任何一项校验失败都返回 409 `rollback_target_invalid`，且不写 `current.json`；写入失败沿用 `write_private` 的原子替换；记录 `golden_rollback` 事件，内容只用固定代码，不拼接异常文本。

---

## 4. Medium（中危）

### M1｜`BUILD_NUMBER` 的跨平台一致性和"AST 校验"描述与现有机制不符

- 现有的版本一致性检查用的是**正则**，不是 AST（`windows/build_windows_bundle.py:200-226`），只比较 6 处版本字符串。`--verify-only` 只跑闭包检查（`:287-290`），**不会**调用版本不变量检查；这个检查只在 CI（`.github/workflows/build-windows.yml:46`）和 `tests/test_windows_merge_security.py:112` 里跑。
- `GoldVMManager.csproj:11` 只有 `<Version>`；CI 只传 `/DMyAppVersion`（`build-windows.yml:105`）；`installer.iss` 没有 `VersionInfoVersion`。
- **修订**：一致性检查增加 `bootstrap.BUILD_NUMBER`、`install_app` 的 `CFBundleVersion`、`installer.iss` 的 `#define MyAppBuildNumber`（`#ifndef` 兜底），以及 csproj 的 `<FileVersion>1.7.17.N</FileVersion>`，要求四者相等；CI 增加 `/DMyAppBuildNumber=$build`；Inno 增加 `VersionInfoVersion={#MyAppVersion}.{#MyAppBuildNumber}`（每段 ≤ 65535）；`bundle-manifest.json` 加 `build_number`。规定 `BUILD_NUMBER` 是正整数、每次发版严格递增、并且大于当前的 32。`BUILD_CHANNEL` 没有任何用途定义（L6）。

### M2｜同版本热修还是会复用旧控制器进程，§2.1 的目标没有达成

- `bootstrap.running_info` 只比较 `data.get('version') != required_version`（`bootstrap.py:75`），`/api/health` 只返回 `version`（`manager.py:2088-2118`）。同版本、不同构建号的热修包会继续复用内存里的旧控制器。
- **修订**：`/api/health` 增加 `build_number`（它本来就是公开的版本信息，不算敏感）；`running_info` 增加 `required_build` 比较。如果旧控制器不返回 `build_number`，或者构建号不一致，现有逻辑会走到 `port_conflict_gvm`（`bootstrap.py:87-98`），要求用户手动退出。方案要明确是接受这个行为，还是设计一个经过身份校验（`instance` + `token`）的优雅交接。

### M3｜`clipboard_guard.py` 跨平台探针的实现细节与"零泄露"边界

1. macOS：`osascript -l JavaScript` 冷启动经常超过 500 ms，会导致探针频繁变成 `unavailable`，建议 1.5–2 s。**不要**在控制器进程内用 `ctypes` 驱动 AppKit：在非主线程初始化 AppKit，一旦 `objc_msgSend` 签名写错，会让整个控制器崩溃。必须放在子进程里，带 `timeout` 和 `pcompat.clean_subprocess_env()`。
2. 只允许调用 `types` / `changeCount`，**禁止**任何 `stringForType` / `dataForType` / `readObjectsForClasses`。较新的 macOS 版本对程序化读取剪贴板加了隐私提示，方案要在真机上确认"只读类型列表"不会触发提示。探针只在用户显式操作时触发（设置模式、`open-vnc`、自检），不轮询；结果缓存约 1 s，参照 `diagnostics_summary` 的做法（`manager.py:275-280`）。
3. Windows：复用 `platform_compat` 里已经设置好 `argtypes` 的 `_user32`；`OpenClipboard` 的重试上限沿用 `copy_to_clipboard` 的 5 次 × 50 ms（`platform_compat.py:1043-1049`）；**禁止**调用 `GetClipboardData`。`GetClipboardFormatNameW` 对预定义的 CF_* 会失败，需要一张标准 ID 映射表（1/2/8/13/14/15/17…），并说明合成格式（CF_TEXT 与 CF_UNICODETEXT、CF_DIB 与 CF_BITMAP）怎么处理；`CloseClipboard` 放在 `finally`。
4. 分类准确性：Figma 网页版和桌面版复制的对象，通常只体现为 `public.html` / `HTML Format`（元数据在 HTML 内容里），**不读内容就无法区分 Figma 和普通 HTML**。`org.chromium.web-custom-data` / `public.svg-image` 对所有 Chromium 系复制都会误报。`et.*`、`wpp.*`、`WPS*` 的匹配语义（前缀？大小写？）没有定义。建议把 `figma_design` 降级为"设计/网页富格式"类提示，匹配规则写成大小写折叠后的"精确 + 前缀"闭集表，枚举格式数量设上限（例如 256 个）、名称长度设上限。
5. 零泄露：原始格式名不能出现在 API 响应、事件、诊断包、日志、异常消息里，只输出分类枚举。

### M4｜G02 自检的"只读、零副作用"和锁边界需要细化

- 端口检查如果用 `bind` 探测（像 `debian_registry._port_available`，`:146-158`），会和同时进行的 `start` 抢同一个端口，导致启动误失败。VM 正在执行操作（`self.operations[name]` 存在）时必须跳过，并标记 `skipped:busy`。
- 不要像 `state()` 那样在持有 `self.lock` 的时候做慢 I/O（`debian_engine.py:842-925`）。应该在锁内只做快照，锁外做 SHA-256 / `codesign` / `qemu-img`。对运行中的 overlay 执行 `qemu-img info` 必须加 `-U`，否则会报镜像锁冲突，造成误判。
- 消息只用固定代码映射表，**禁止拼接 `str(exc)`**（`state()` 在 `:866` 就是反例，会把异常文本带到 UI）。返回内容不能超出现有 UI 契约：不返回 VPN 节点地址或名称，共享目录只返回 `name` 加状态码。
- 新的 GET 路由是带参数的路径，必须和 POST 一样用 `unquote(..., errors='strict')` 加正则加 `validate_name`（参照 `manager.py:2237, 2253`）；现有 `do_GET` 只有精确匹配的路由（`:2088-2150`）。Windows 上的 `/api/vms/<name>/preflight` 要和其他 Tart 路由一样返回 501（`:2256-2257`）。
- "闭源零隔离边界"：自检接口要保持通用，代码、注释、UI 文案里不要出现闭源产品名或外部 issue 编号（见 L2）。

### M5｜`upgrade/preflight` 和代际保留缺少量化阈值与兼容门槛

- 方案里的"磁盘剩余空间与预留空间满足安全阈值"没有给出数字，应该复用 `check_disk_space` / `estimate_golden_build_required_bytes`（`debian_artifacts.py:542, 756`），并把多保留的一代计入。
- 回退到由**旧版 builder** 构建的母镜像，可能缺少当前 launcher 依赖的客机能力（例如 TigerVNC 版本、输入法、headless 就绪标记）。建议在 `template.json` 里加 `template_schema` 和 `min_launcher_compat`，preflight 和 rollback 据此判断 `can_rollback`。

### M6｜`clipboard_mode` 相关的状态字段与契约文档

- `state()` 的 VM 行需要新增 `clipboard_mode`（配置）和 `clipboard_mode_effective`（运行态），而不只是改写 `clipboard_enabled`（`debian_engine.py:904-909`）。
- `API_CONTRACT.md:83-84` 必须同步更新，并写清楚旧客户端兼容语义（见 H2）。

### M7｜`open-vnc` 附带的富格式警告是"即时快照"，而且不能拖慢或阻塞 `open-vnc`

- 用户可能在 Viewer 打开之后才去复制 Excel 内容，所以这条警告只是提示，真正的保护是模式本身，方案要写清楚这一点。
- 探针要在 `self.lock` 之外、带超时运行，失败时**绝不能**让 `open-vnc` 失败；`open-vnc` 已经有 `operations` 占位（`debian_engine.py:1745`），探针耗时会延长占位时间。

### M8｜旧版 TigerVNC 上的 `host_to_guest` 功能退化

旧版 Xvnc 没有内建的 `SendPrimary`/`SetPrimary` 时，会改用 `vncconfig` 做选区桥接（`debian_launcher.py:788-793`）。方案又禁止在 `host_to_guest` 下启动 `vncconfig`，结果在旧版 Xvnc 上"宿主→客机"粘贴也不能用。应当把状态标为 `host_to_guest_degraded`，或者允许在 `-AllowOverride=desktop` 被接受（`SendCutText` 被锁定为 0）的前提下启动 `vncconfig`。Debian 13 自带的 TigerVNC 版本较新，通常走 server 内建路径，所以定为中危。

---

## 5. Low（低危）

- **L1**：方案 §1.1 写的是"`/api/debian/vms` 状态字典"，实际接口是 `GET /api/debian/state`（`manager.py:2136`；`API_CONTRACT.md:76`）。
- **L2**：验收第 6 项的 `check_opensource_redline.sh` 不在本仓库里（`scripts/` 不存在），按历史记录在 `commercial/` 私有仓。方案要说明由谁、在哪里执行。另外，方案正文出现的外部 issue 编号和闭源产品名，不要带进代码、注释和 UI 文案。
- **L3**：方案说的"stopped/failed"在 `_live_state` 里对应 `stopped`（`debian_engine.py:838-840`），请统一用词，并明确 `orphaned`/`unknown` 也要拒绝（H5 第 5 条已涉及）。
- **L4**：`exports/` 目录的生命周期（数量上限、轮换，卸载或删除 VM 时如何处理，诊断包里要排除它）没有定义。
- **L5**：`installer.iss` 的 `OutputBaseFilename` 和 CI 的 `$exePath`（`build-windows.yml:106`）都依赖三段式的 `MyAppVersion`。构建号要放进独立的 define，**不要**把 `+100` 拼进 `MyAppVersion` / `AppVersion`，否则 CI 找不到安装包。
- **L6**：`BUILD_CHANNEL='stable'` 没有消费方，也没有取值集合，建议删掉或定义成闭集并写明用途。
- **L7**：§1.2 表格里 `bidirectional` 的 `vncconfig -nowin -SetPrimary=1 -SendPrimary=0` 与现状一致（`debian_launcher.py:835`），没问题。建议在表格里注明"仅旧版 Xvnc 缺少 server 内建 SendPrimary 时启用"，避免实现者误以为双向模式必须启动 `vncconfig`。

---

## 6. 逐项核查对照表（负责人指定重点）

| 重点 | 结论 | 对应问题 |
|---|---|---|
| G05 `CLIPBOARD_MODES` 状态机 / `clipboard_enabled` 兼容 / `test_clipboard_defaults.py` 断言 | 注册表层的定义可行，但优先级有安全回退；旧语义会悄悄放宽；运行链路没有定义 | B1、H1、H2、M6 |
| G05 `host_to_guest` 的 Xvnc / Viewer 参数、`-AllowOverride`、禁 `vncconfig`、`_parse_tigervnc_clipboard_mode` | 参数组合本身正确；但运行态传播缺失、Windows 无冲突检测、客机侧可绕过、标记链路没扩展、解析器预期与现有测试冲突 | B1、B2、H3、H4、M8 |
| G05 `clipboard_guard.py` 跨平台识别、超时降级、零泄露 | 降级方向正确（失败时 `protected_rich=False`、不阻塞）；超时、进程隔离、隐私提示、Figma 可识别性、输出边界需要细化 | M3、M7 |
| G04 `BUILD_NUMBER` macOS/Windows 一致性与 AST 闭包 | 与现有测试冲突；现有检查是正则不是 AST；csproj、CI、Inno 都缺构建号；bootstrap 不比较构建号 | B2、M1、M2、L5、L6 |
| G04 `import_golden_template` 双代际保留与清理边界 | 新增删除没有设计，overlay、创建中、旧布局、Windows 只读属性都没覆盖 | B3、M5 |
| G04 `rollback_golden_template` 锁序、完整性、失败处理 | 锁对象含糊，缺 `__golden__` 占位，缺 `state_lock` 读改写，回退后代际语义未定义，校验不全 | H6 |
| G04 `export-user-data` 安全红线 | 价值低、攻击面大；TOCTOU、FIFO、硬链接、黑名单、run.lock 互斥都有缺口 | H5、L3、L4 |
| G02 只读 preflight 契约、锁互斥、敏感信息、闭源隔离 | 方向可行；端口探测竞争、锁内慢 I/O、异常文本回显、GET 参数路由、Windows 501、闭源命名需要明确 | M4、L2 |
| `packet_policy.py` 零修改 | 当前 SHA-256 与基线一致，方案承诺零修改，同意 | — |

---

## 7. 进入 Step 3 的前置条件

1. 出 PLAN_011 v2，逐条回应 B1–B3、H1–H6（可以在每条后标注"已采纳 / 不采纳 + 理由"）。
2. 在方案里列明所有**有意的测试预期变更**（B2 表格三处），并取得负责人书面批准。
3. 在方案的涉及文件列表里补上 `API_CONTRACT.md`、`windows/GoldVMManager/GoldVMManager.csproj`、`.github/workflows/build-windows.yml`、`tests/test_vnc_single_window.py`、`tests/test_host_tools.py`、`tests/test_windows_merge_security.py`。
4. 决定 `export-user-data` 是缩小为"仅清单导出"，还是另行立项。
5. Medium、Low 项可以在 v2 里一并处理，也可以列入编码阶段的待办，但 M1、M3、M4 必须在 v2 里给出确定的设计。
