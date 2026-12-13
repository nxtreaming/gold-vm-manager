# REVIEW_PLAN_011 v2：剪贴板保护（G05）/ 升级失败保护（G04）/ 底座只读自检（G02）方案复审

> 审查对象：`docs/plans/PLAN_011_p0_clipboard_upgrade_preflight.md`（v2，160 行）
> 对照基准：`docs/reviews/REVIEW_PLAN_011_p0_clipboard_upgrade_preflight.md`（首轮，B1–B3 / H1–H6 / M1–M8 / L1–L7）
> 审查日期：2026-12-13（案子 O20261213-13 第 1 轮）
> 方式：逐条对照首轮修订要求，并抽查当前源码核实 v2 依赖的前提（行号以当前工作区为准）。
> 本轮只新建本报告，未改任何源码、测试或其他文档。

---

## 0. 结论（先看这里）

**结论：APPROVED。阻断项（B1–B3）和高危项（H1–H6）已全部闭环，可以进入 Step 3 编码。**

附带一项需要负责人确认的事项（不影响子任务 A、C 开工）：

- **B2 的发版号测试同步需负责人签字。** v2 §0 第 1 条把 `tests/test_clipboard_defaults.py:492` 和 `tests/test_host_tools.py:423` 里的 `'32'` 改成 `'33'`，属于有意的测试预期变更。方案已经写明并请求批准，这符合首轮的要求；但批准本身要由负责人给出，审查不能代批。负责人确认之前，子任务 B 不得改这两处断言。这是常规的发版号递增，历史提交 `0c7fcec chore(release)` 有先例，本审查建议批准。

v2 没有闭环的问题都是 Medium/Low 级（见 §3 的 N1–N12），都可以在编码阶段处理，不构成阻断。其中 **N1（macOS 回退到旧版导入的代际会被误判失败）** 和 **N2（`_spawn_launcher` 传参规则前后矛盾）** 请在对应子任务里优先处理。

| 首轮编号 | v2 处置 | 复审判定 |
|---|---|---|
| B1 | §1.1–1.2 | ✅ 闭环（实现细节见 N2、N3、N4） |
| B2 | §0、§2.1、文件清单、§5 | ✅ 闭环（发版号断言变更需负责人确认） |
| B3 | §2.2 第 2 条 | ✅ 闭环（测试用例清单见 N3，长期跳过见 N7） |
| H1 | §1.1 | ✅ 闭环 |
| H2 | §1.1、§1.2 第 3 条 | ✅ 闭环 |
| H3 | §1.2 第 3 条 | ✅ 闭环（实现建议见 N5） |
| H4 | §1.2 第 2 条 | ✅ 闭环 |
| H5 | §2.3 | ✅ 闭环（采纳"仅清单导出"；输出位置见 N8） |
| H6 | §2.2 第 4 条 | ✅ 闭环（旧代际兼容见 N1，占位清理见 N6） |
| M1–M8 | 各节 | ✅ 基本闭环；M3 第 2 点"真机确认隐私提示"未写（N9） |
| L1–L7 | 各节 | ✅ 基本闭环；L2、L4 部分闭环（N8、N10） |

---

## 1. 核验方法与源码前提抽查

| 抽查项 | 结果 | 与 v2 的关系 |
|---|---|---|
| `debian_launcher.py:34-36` 是否能调用 `debian_registry` | 已经有 `import debian_registry as dreg` | v2 §1.2 规定启动器调用 `dreg.resolve_clipboard_mode(config)`，可行，不用新增依赖 |
| `debian_launcher.py:11` 的 `LAUNCHER_CAPABILITIES` | 当前是 `('headless', 'no-clipboard')` | v2 加入 `'clipboard-mode'`，与引擎现有的源码嗅探机制一致 |
| `create_debian_vm` 的 `.creating-*` 暂存目录创建时机 | 在第 1 阶段的 `state_lock` 内创建（`debian_registry.py:311`） | prune 持有 `state_lock` 时一定能看见正在创建的 VM，B3 的 fail-safe 条件 ③ 成立 |
| `backing_generation` 来源 | 取自 `golden_meta['generation']`，仅 qcow2 写入（`debian_registry.py:312, 371`） | B3 的保留集合来源正确 |
| 所有母镜像发布入口 | Engine `debian_engine.py:1194`，Builder `debian_builder.py:1739, 2209`，全部经过 `import_golden_template` | v2 只在 `import_golden_template` 里加元数据和 prune，能覆盖所有发布路径 |
| 现有 `template.json` 字段（`debian_artifacts.py:2259-2277`） | 有 `generation/os/disk_format/efi_sha256/logical_gib`，**没有** `disk_size/template_schema/min_launcher_compat/previous_generation` | 由此发现 N1 |
| 现有 `current.json`（`debian_artifacts.py:2282-2286`） | 只有 `version/generation/published_at` | 旧版 App 写的指针没有 `previous_generation`（见 N11） |
| 串口标记子串冲突 | 现有扫描用的是 `'GOLD_CLIPBOARD_UNENFORCED' in text` / `'GOLD_CLIPBOARD_ENFORCED' in text`（`debian_launcher.py:332, 352`）；新标记 `GOLD_CLIPBOARD_H2G_OK` / `GOLD_CLIPBOARD_H2G_UNENFORCED` 不包含这两个子串，反过来也不包含 | H4 的"互不为子串"成立 |
| `_find_tigervnc_viewers` 的现有测试（`tests/test_vnc_single_window.py:107-110`） | 断言 `1/1 → 'enabled'`、`0/0 → 'disabled'` | 新三态解析器 `_parse_tigervnc_clipboard_mode3` 对这两组输入的结果必须保持不变（见 N4） |
| `_open_tigervnc` 签名（`debian_engine.py:605-612`） | `clipboard_enabled: bool = True` 是关键字参数 | v2 保留它，另加 `clipboard_mode`，与 `tests/test_clipboard_defaults.py:247-257` 兼容 |
| `check_opensource_redline.sh` | 仓库里仍然没有（`scripts` 在本沙箱里只是一个占位设备文件，不是真实目录） | L2 仍需写明谁来跑、在哪里跑（N10） |
| `packet_policy.py` | v2 承诺 0 修改 | 同意 |

本轮是方案文档复审，没有运行测试。首轮的测试基线见首轮报告 §1。

---

## 2. 阻断与高危逐条核对

### B1｜`clipboard_mode` 运行链路传播 —— ✅ 闭环

首轮的 6 条修订要求：

1. **唯一真源**：§1.1 定义了 `debian_registry.resolve_clipboard_mode(entry)`，并写明"Engine 与 Launcher 一律调用，严禁再直接读 `clipboard_enabled`"。✅
2. **`--clipboard-mode` 和能力探测**：§1.2 第 1 条加入 `--clipboard-mode {off,host_to_guest,bidirectional}` 和 `'clipboard-mode'` 能力；`host_to_guest` 遇到旧启动器时 fail-closed，返回 409 `launcher_outdated`；启动器没收到参数时回退调用 `resolve_clipboard_mode(config)`，不再是 `config.get('clipboard_enabled', True)`。✅ 传参规则的措辞有矛盾，见 **N2**。
3. **`status.json` 和 `_effective_clipboard_mode`**：§1.2 第 2、3 条写入 `status['clipboard_mode']`，新增 `_effective_clipboard_mode(...)`；旧启动器的 status 里没有 `clipboard_mode` 时，按 `clipboard_effective` 和配置取更严格的值。✅
4. **Viewer 取更严格的模式**：§1.2 第 3 条规定 `min_strictness(runtime_mode, config_mode)`。✅
5. **`_open_tigervnc`**：保留 `clipboard_enabled`，新增 `clipboard_mode`，两者冲突时抛 `ValueError`；三种模式的 argv 映射写明了。`host_to_guest → -AcceptClipboard=0 -SendClipboard=1` 正确。✅
6. **端到端测试**：只在 §4 追踪表里写了"端到端链路测试"，正文没有列出三处具体断言（launcher argv、guest 启动脚本、Popen argv）。按首轮第 6 条原文落实即可，见 **N3**。

关键风险已经消除：`host_to_guest` 在任何一层都不会退化成双向。启动器回退走 `resolve_clipboard_mode`，旧启动器会被拒绝启动，Viewer 取更严格的模式。

### B2｜与现有测试契约冲突 —— ✅ 闭环（需负责人确认发版号）

- `_parse_tigervnc_clipboard_mode` 和 `tests/test_vnc_single_window.py:65,74` 原样不动，另起 `_parse_tigervnc_clipboard_mode3` 给 `_find_tigervnc_viewers` 用（方案 B）。✅
- 构建号用方案 A：`BUILD_NUMBER = 33`，`install_app.py` 保留字面量 `'CFBundleVersion':'33'`，因此 `tests/test_clipboard_defaults.py:490` 的正则仍能匹配；两处 `'32' → '33'` 已作为有意变更**显式列出并请求批准**。✅（签字见 §0）
- 首轮指出的缺失文件（`tests/test_vnc_single_window.py`、`tests/test_host_tools.py`、`tests/test_windows_merge_security.py`、`API_CONTRACT.md`、`GoldVMManager.csproj`、`.github/workflows/build-windows.yml`）都已补进涉及文件清单和 §5 的子任务切分。✅
- 措辞：§0 写"1 处有意的发版契约更新"，下面却列了两条（第 2 条其实是"零改动"）。不影响实质，见 N12。

### B3｜母镜像代际清理 —— ✅ 闭环

对照首轮 7 条：

1. 只在发布成功后执行，同时持有 `build.lock` 和 `state_lock`，失败不影响发布。✅
2. 保留集合 = current ∪ previous ∪ 注册表里的 `backing_generation` ∪ 各 `vms/*/config.json` 里的 `backing_generation`。✅
3. 三种情况整体跳过：读取失败、qcow2 缺 `backing_generation`、存在 `.creating-*`。✅（源码核实：暂存目录在 `state_lock` 内创建，判断有效）
4. 只删匹配 `GEN_ID_RE` 且不是链接的 `releases/<gen>`；不碰旧版布局。✅
5. Windows 上 `rmtree` 带 onerror，先去掉只读属性再删。✅
6. `create_debian_vm` 第 3 阶段复核 `releases/<backing_gen>/disk.qcow2` 是否还在，不在就回滚并返回 409。✅
7. 测试用例：正文没有逐条列出，见 **N3**。

### H1｜降级回退后剪贴板被悄悄重开 —— ✅ 闭环

`clipboard_enabled is False` 或 `mode=='off'` 时一律返回 `off`；`_validate_registry` 增加枚举校验；`set_debian_clipboard` 一次写入两个字段。残留 `bidirectional` 加 `enabled=False` 的场景，按规则 1 得到 `off`。测试"残留 mode + enabled=False → off"没有在正文点名，见 N3。

### H2｜旧语义 `enabled=True` 悄悄放宽 —— ✅ 闭环

`enabled=True` 在非 `off` 状态下是空操作；从 `off` 打开时恢复 `clipboard_last_on_mode`。API 入参白名单是 `{enabled}` / `{mode}` / 二者一致；冲突返回 400 `invalid_clipboard_setting`。`cardModel` 加入 `clipboard_mode` / `clipboard_mode_effective`，前端改为三态。

### H3｜信任边界表述过度、Windows 无 Viewer 冲突检测 —— ✅ 闭环

- 明确"唯一可信边界是本 App 启动的宿主机 Viewer 参数"，客机侧只是纵深防御。✅
- Windows 按 VM 跟踪 Viewer；调严模式、VM 停止、重新 `open-vnc` 时终止旧 Viewer。✅ 建议复用现有的 `self._viewer_procs`，见 N5。
- `copy-/reveal-vnc-password` 在 `off` / `host_to_guest` 下附带第三方客户端警告。✅
- `clipboard_guest_enforced` 只作提示：§1.2 第 2 条"初值 None、等回执"，加上第 3 条的信任边界声明，语义已经降为提示。✅

### H4｜客机状态和串口标记链路 —— ✅ 闭环

`off` 和 `host_to_guest` 的初值都是 `None`；`host_to_guest` 也生成转发器，用独立标记和带结尾引号的精确匹配；宿主机扫描支持 `host_to_guest`；兜底无参重启时写 `host_to_guest_unenforced`。stub 三分支测试在追踪表里有承诺。

### H5｜`export-user-data` —— ✅ 闭环（采纳"仅清单导出"）

不复制内容，不写入 `state_dir`。状态限定为 `stopped`，拒绝 `orphaned`/`unknown`，同时占位 `operations[name]` 并在全程持有 `try_vm_run_lock`。统计时 `scandir(follow_symlinks=False)`，不读文件内容；串口尾部复用 `_read_safe_tail` + `redact_text`；定义了 `created_build_number` / `last_started_build_number` 的写入时机。首轮第 3–5 条的 TOCTOU/FIFO/黑名单问题，因为不再读内容，已经不存在。输出位置有歧义，见 N8。

### H6｜`rollback_golden_template` —— ✅ 闭环

- 锁序：`DebianController.lock`（短持有，加 `__golden__` 占位）→ 释放 → 非阻塞 `build.lock` → `state_lock`，并明确"禁止持有 `self.lock` 时拿 `build.lock`"。✅ 占位要在 `finally` 里清除，正文没写，见 N6。
- 校验：`GEN_ID_RE`、`generation == 目录名`、`os`、`disk_format`、`template_schema`、`efi_sha256`、qcow2 standalone、raw 的 `disk_size` 和 512 MiB 下限、拒绝链接；任何一项失败都返回 409 `rollback_target_invalid`，且不写 `current.json`。✅ **但这套校验会把旧版 App 导入的代际全部判失败，见 N1。**
- 防止前滚：`previous_generation` 取目标代际自己的 `previous_generation`；登记 `rolled_back_from` 和 `quarantined_generations`。✅
- 有 VM 在运行时只提示、不阻断，并给出了理由。✅

---

## 3. 编码阶段须处理的新发现 / 残留项（不阻断）

### N1（Medium）｜回退校验没有兼容 v2 之前导入的代际，macOS 首次升级后无法回退

- 旧版 `import_golden_template` 写的 `template.json`（`debian_artifacts.py:2259-2277`）没有 `disk_size`、`template_schema`、`min_launcher_compat`。
- G04 最主要的场景是：升级到 v2 版 App → 导入新母镜像 → 出问题 → 回退到上一代。上一代正是旧版 App 导入的。macOS 用 raw 格式，v2 §2.2 第 4 条要求 `st_size == template.json['disk_size']`，读不到这个字段就一定返回 409。`template_schema <= CURRENT_TEMPLATE_SCHEMA` 遇到缺失值时怎么处理也没有定义。
- 结果是 fail-closed，不会损坏数据，但 G04 在第一次升级时就用不了。
- **要求**：定义旧代际规则。缺 `template_schema` 时视为 `0`。缺 `disk_size` 时，raw 改为校验"常规文件 + 不是链接 + 不小于 512 MiB + `round(st_size/GiB,1) == logical_gib`"，并在响应里标记 `legacy_target: true`。`efi_sha256` 旧版已经记录，照常校验。`upgrade/preflight` 的 `can_rollback` 要用同一套规则。测试补一条"旧版 template.json 的 raw 代际可以回退"。

### N2（Medium）｜`_spawn_launcher` 传参规则前后矛盾

§1.2 第 1 条先说"`desired_mode != 'bidirectional'` 时传 `--clipboard-mode`"，括号里又说"始终传"。另外没写 `off` 遇到旧启动器时怎么办。
**要求按下表实现：**

| 启动器支持 `clipboard-mode` | 模式 | 传参 |
|---|---|---|
| 支持 | 任意 | 始终传 `--clipboard-mode <mode>` |
| 不支持 | `off` | `--no-clipboard`（保持现状） |
| 不支持 | `bidirectional` | 不传（保持现状） |
| 不支持 | `host_to_guest` | 409 `launcher_outdated` |

无头模式下剪贴板不适用，传参沿用现有逻辑。

### N3（Low）｜B1-6、B3-7、H1 的测试用例只在追踪表里提到

请在 `tests/test_clipboard_protection.py` / `tests/test_upgrade_protection.py` 里按首轮原文逐条落实：

- B1 端到端：launcher argv、guest 启动脚本里的 `-AcceptCutText=1 -SendCutText=0`、`open-vnc` 的 Popen argv `-AcceptClipboard=0 -SendClipboard=1`。
- B3 prune 4 例：overlay 引用的代际不删；有 `.creating-*` 时跳过；注册表损坏时跳过；Windows 分支能删掉只读文件。
- H1：残留 mode 加 `enabled=False` 得到 `off`。

### N4（Low）｜macOS 冲突比较要改成三态

`debian_engine.py:1823` 的 `expected_clip_mode = 'enabled' if eff_clip else 'disabled'` 要改成由目标 Viewer 模式映射到三态值。`_parse_tigervnc_clipboard_mode3` 对 `1/1`、`0/0` 的返回值必须仍是 `enabled`/`disabled`，保证 `tests/test_vnc_single_window.py:107-110` 不用改。它还要能识别 `-MaxCutText` 这个 token（不含 `clipboard` 子串，不应判为 unknown）。

### N5（Low）｜Windows Viewer 跟踪应复用现有结构

引擎已经有 `self._viewer_procs` / `_viewer_procs_lock` / `_record_viewer_proc`（`debian_engine.py:694-702, 1850`）。建议扩展它记录 VM 名和模式，不要再新建一个平行的 `_tracked_viewers`，以免两套记录不一致。

### N6（Low）｜rollback 的占位清理和原子写

请写明 `__golden__` 占位在 `finally` 里清除；`current.json` 用 `write_private` 原子替换；事件只用固定代码。

### N7（Low）｜残留的 `.creating-*` 会让 prune 一直跳过

创建过程中崩溃留下的 `.creating-*` 目录会让 prune 永远走 fail-safe 跳过，旧代际一直累积，用户不会察觉。建议 `upgrade/preflight` 把这种情况报成固定代码（例如 `prune_skipped_stale_staging`）。不要自动删除这些目录。

### N8（Low）｜导出位置有歧义，L4 只部分闭环

§2.3 写"如 `~/Downloads/GoldVM-Exports/` 或复用诊断包的保存/reveal"，二选一没定。又写"在 diagnostics 打包中排除 `exports/`"，可既然已经不放进 `state_dir`，这句就自相矛盾。建议统一为复用诊断导出的保存/reveal 流程，并写明数量上限或轮换策略。

### N9（Low）｜M3 第 2 点：macOS 隐私提示没有真机验证计划

需要在真机上确认，只读 `types`/`changeCount` 不会触发系统的剪贴板访问提示。如果会触发，探针就改成只在用户显式操作时运行，并在 UI 上说明。

### N10（Low）｜L2：开源红线

1. v2 第 3 行的链接是本机绝对路径（`file:///Users/<本机用户名>/…`），把开发机用户名和目录结构写进了开源仓库文档。请在下次修订时改成相对路径 `../reviews/REVIEW_PLAN_011_p0_clipboard_upgrade_preflight.md`。
2. `check_opensource_redline.sh` 不在本仓库里。"在宿主 CI 运行"的说法太含糊，请写明由谁、在哪个流水线执行；§5 的整仓验证门槛里要注明这一项在本仓库外执行。

### N11（Low）｜降级兼容的已知限制要写进文档

- 回退到旧版 App 后，旧版只认 `clipboard_enabled`，`host_to_guest` 会被当成双向。这是降级的固有限制，请在 `API_CONTRACT.md` 或发版说明里写明。
- 旧版 App 再导入母镜像时，会把 `current.json` 覆盖成没有 `previous_generation` / `quarantined_generations` 的格式。新版读到这种指针时，preflight 应报 `can_rollback=false`，不能出错。

### N12（Low）｜措辞

§0 写"1 处有意的发版契约更新"，实际列了两条（第 2 条是零改动承诺）。建议改成"1 处有意变更 + 1 处保真承诺"。

---

## 4. 放行结论

- **B1–B3：全部闭环。H1–H6：全部闭环。** 阻断项已清零。
- **结论：APPROVED，可以进入 Step 3 编码。**
- 放行附带条件：
  1. 两处 `'32' → '33'` 断言变更须由负责人书面确认后再由子任务 B 修改。确认前，子任务 A、C 可以先开工。
  2. N1、N2 在对应子任务（B、A）编码时优先落实，并带上测试。
  3. N3–N12 在编码阶段或代码审查（REVIEW_CODE_011）中跟踪关闭。
