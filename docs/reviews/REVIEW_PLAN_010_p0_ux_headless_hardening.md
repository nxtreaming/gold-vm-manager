# REVIEW_PLAN_010：底座 P0 体验止血与无头轻量模式（G01 / G06 / G12 / G07）— 独立方案与安全边界审查

- **被审方案**：`docs/plans/PLAN_010_p0_ux_headless_hardening.md`（v1.0，2026-12-13，分支 `feat/p0-ux-headless`）
- **审查案子**：O20261212-08 第 1 轮
- **审查方式**：只读审查。逐条对照仓库现行源码与测试。除本报告外，没有修改、新增或删除仓库里的任何文件。
- **基线核对**：`manager.py:52` 为 `VERSION = '1.7.17'`；`.gvm/history.txt` 最新提交是 `c45bee6`（仅新增本方案文件），其父提交是 `1aa6488`。两者都与方案声明的基线一致。审查环境没有 `git`，无法直接核对提交内容。

## 结论：**需修订**（含 1 条阻断）

方案方向正确。四项需求本身合理；红线清单（§1.2）与安全边界说明（§4）的意图也与现有代码的安全不变量一致。但对照源码后，有以下几类问题必须在动工前修订：

1. **G07 有一个设计层面的阻断（B1）**：无头 VM 没有定义任何访问或任务入口。现有二层围栏只放行 VNC 一个入站管理端口，而方案又承诺不改 `debian_policy.py`。照方案实现，得到的是一台启动后谁也进不去的 VM。
2. **秘密生命周期描述与源码不符（H5）**：方案说要把 `vmshare`（源码里实际叫 `virtiofs`）和 `qemu-iso-davfs` 两路的串口消费回执「对齐」。实际情况正相反：Windows 一路**早已**实现；macOS 一路完全没有 nonce、没有回执，而且 `secret_cleanup` 是空串。方案还提议了「120s 超时后擦除」作为兜底，这会与客机读取配置发生竞态。
3. **双端不对称（H6）**：Windows QEMU 分支的无头化完全没有覆盖：VNC 转发、`vnc-pass` 秘密、探测线程、自检条件、剪贴板转发器都没提到。
4. **G01 本身破坏了它要守的红线（H1）**：inspect 返回节点 `type` 原值，例如方案示例里的 `[vmess]`，这就是在回显用户输入。另外，「静态错误一次展示」需要把 `_node` 中位于 DNS 之后的十余项静态检查整体前移，方案对此严重低估（H2）。`selected_indices` 的语义也没有定义清楚：与票据重放、规范化告警（知情同意）、重名节点的关系都未说明（H3）。
5. **G06 的清理入口会误删正在进行的下载（H4）**：它不加锁，而且 `*.part` 通配会匹配到 Mihomo 下载中的临时文件。另外，「严禁跨源拼接」与候选源的顺序叠加后，恰好在慢网场景（G06 的动机）下让断点续传永远用不上（M5）。

| 级别 | 数量 | 编号 |
|---|---|---|
| 阻断 Blocking | 1 | B1 |
| 高危 High | 6 | H1–H6 |
| 中危 Medium | 9 | M1–M9 |
| 低危 Low | 7 | L1–L7 |

阻断项与高危项修订后，需要再做一轮**针对修订点**的复审，重点是 G07 的访问通道设计与秘密时序。中危项可以在实施阶段由代码审查跟进。

### 审查的局限（如实说明）

1. 本机 `/usr/bin/python3` 是未安装开发者工具时的 xcode-select 占位程序，无法运行。也没有 `node`。**Python 与 JS 测试一条都没跑**，测试契约结论全部来自读代码。
2. 本机有 `/usr/bin/ruby`（2.6.10，Psych 3.1.0），与 macOS 线上实际使用的解析器相同。M1 里关于 Psych 行号的结论都**实测过**（见 §5）。
3. 关于 urllib 重定向时会带上哪些请求头（M6），依据的是审查者对 CPython `HTTPRedirectHandler.redirect_request` 源码的记忆。本机无法读取标准库源码，**未实测**。
4. 关于 macOS `statvfs`/`shutil.disk_usage` 不计入「可清除空间」（purgeable）（M7），来自平台常识，**未实测**。

---

## 1. 方案引用与源码逐项核对

| 方案引用 | 源码现状 | 核对结论 |
|---|---|---|
| `manager.py:604-608` 吞掉全部细节 | `manager.py:604-608` 捕获 `VPNConfigurationError`/`VPNStoreError`，统一抛 `AppError(..., 'vpn_validation_failed')` | 一致。注意 `AppError` **已有** `details` 字段（`manager.py:94-98`），而且只有 POST 错误响应会序列化它（`manager.py:1857-1859`），见 M3。 |
| `static/preinstall.js:501-505` 吞错 | `preinstall.js:501-505`：`catch (_)` 后显示固定文案，完全不读服务端错误 | 一致。`static/app.js:136-139` 的 `api()` 会把 `details` 挂到异常对象上；**`static/debian.js:206-219` 的 `req()` 不会**（M4）。 |
| `_anytls_static` 早于端口检查 | `_plan_chain`（`vpn_config.py:461-462`）调用 `_anytls_static`；端口检查在 `_endpoint`（`:297-299`），由第二阶段 `_node`（`:534`）调用 | 一致。但第二阶段里还有大量**静态**检查排在 DNS 之后（H2）。 |
| `>16` 节点整份拒收 | `vpn_config.py:723-724` | 一致。 |
| `_RUBY_YAML` 只 `exit 2` | `vpn_config.py:76-77` 是 `rescue Exception; exit 2`；Python 端 `stderr=subprocess.DEVNULL`（`:166`） | 一致。新增 stderr 通道属于新的跨进程边界（M1）。 |
| `SafeYAMLError`「由现有词法/缩进扫描器直接记录行号」 | `safe_yaml.py:615-646` 只把 `(indent, content)` 放进逻辑行，**不保留物理行号**。空行和注释行被丢弃；`_collect_flow`（`:455-465`）把多行拼成一行；`_parse_sequence`（`:574`）还会插入合成行 | **不成立**，需要先重构，见 M1。 |
| `debian_launcher.py:1886` 仅在 `vnc_ready` 时擦除 | `debian_launcher.py:1881-1886`（macOS `run_vm`），以及 `finally` 兜底 `:2020` | 一致，但**只描述了 macOS**。Windows 在 `:1399-1403` 已经按 `GVM_SECRETS_CONSUMED` 回执弹出并擦除 `secrets.iso`（H5、H6）。 |
| 「`vmshare` 与 `qemu-iso-davfs` 两路」 | 代码中的传输名是 `virtiofs`（`debian_launcher.py:372, 387`）与 `qemu-iso-davfs`（`:431`）。全仓 `vmshare` 只出现在本方案里 | 术语错误（L5）。 |
| 「状态转 `running` 不等 `vnc_ready`」作为新验收点 | macOS 在 `vm.ready` 文件出现时就转 `running`（`:1854-1860`）；Windows 在 `qmp.cont()` 之后立即转 `running`（`:1306`） | 现状**已经如此**，验收点的前提描述不准确（L5）。 |
| `ensure_debian_base_tar` 是独立入口（「Windows tar.xz 或 macOS」） | `debian_builder.py:844-863` 只是对 `ensure_debian_base_image(arch='arm64')` 的封装（macOS）。Windows 是 amd64 **qcow2**（`:680`），由 `_build_golden_windows_qemu` 在 `:1493` 直接调用 `ensure_debian_base_image` | 预检只需放在 `ensure_debian_base_image` 一处。负责人提到的「Windows tar.xz」与源码不符（L5）。 |
| `pinned_urlopen` 不支持自定义请求头 | `debian_artifacts.py:402-445`；请求头固定为 `User-Agent`（`:419`） | 一致。 |
| 每次 `mkstemp` 从零下载 | `debian_builder.py:692-694`；`finally` 无条件删除临时文件（`:835-840`） | 一致。 |
| 注册表 `headless` 字段向后兼容 | `_validate_registry`（`debian_registry.py:71-87`）对条目不做键集合的严格比较，多出的键旧版也能读 | 回滚声明成立。`headless` 新键的类型校验应仿照 `:85` 的 `clipboard_enabled` 写法。 |
| `build_fault_summary` 唯一输入为同源 `summary_obj` | `summary_obj` 现在内联在 `export_diagnostics_bundle`（`diagnostics.py:1253-1272`）里，而且排在读取日志之后。其中 `dns_fake_ip_suspected` 会**真实发起 DNS 查询**（`:681-698`、`:1265`） | 「零新采集源」只有在重构之后才成立，见 M8。 |

---

## 2. 阻断项（Blocking）

### B1【G07】无头 VM 没有任何定义的访问或任务入口；与「不改 `debian_policy.py`」的红线直接冲突

**证据**
- 二层围栏的入站管理流量只放行网关到客机 VNC 端口：`debian_policy.py:173`（`management = p.protocol == 6 and peer == self.gateway_ip and local_port == self._vnc_port`）。此外只放行共享目录回连（`:175-178`）。
- 客机里没有 SSH 服务，也没有开启串口登录：`debian_builder.py:1265` 删除了 `ssh_host_*`；`debian_launcher.py` 全文没有 `ssh`/`getty`/`autologin`。
- QEMU 已经是 `-display none`（`debian_launcher.py:998`），串口只写日志文件（`:1012`）。macOS 的 VZ 串口同样只写 `serial.log`（`:1793`）。
- 方案 §1.2 第 4 条（`PLAN_010:23`）承诺「绝不改动 `packet_policy.py`、`debian_policy.py`」；§2.4 跳过了 Xtigervnc、openbox 和 claude-desktop，但没有说明用户怎样在无头 VM 里执行「纯 CLI / 后台自动化任务」（§1.1 第 4 点）。

**后果**：照方案实现，无头 VM 启动后既不能交互，也不能投递任务；唯一能见的输出是宿主机侧的 `serial.log`。功能本身不成立。如果实施时临时补一条通道（SSH 端口转发、可交互串口、共享目录自动执行脚本等），每一种都是新的攻击面，也会改变围栏或客机信任模型，必须单独设计和审查。

**修订要求**
1. 在方案中**明确无头模式的访问与任务模型**，并在三类候选里择一给出完整安全设计：
   - (a) 共享目录投递任务、客机受控 runner 执行（需定义 runner 的权限、输入白名单和输出回传路径）；
   - (b) 宿主机本地 SSH：gvproxy 回环转发 + 每 VM 一次性公钥 + 禁止口令登录。需要明确修改 `debian_policy` 的入站白名单，并说明这与 §1.2 红线的关系；
   - (c) 串口 TTY 交互：需说明 macOS VZ 与 Windows QEMU 两端的实现差异，以及串口洪泛与 marker 伪造如何防护。
2. 如果本期只做到「无界面、仅靠预置共享目录脚本」，必须如实把功能改名，并在 UI 文案里写明无法交互。
3. 在 §5 增加对应的端到端验收用例：从宿主机投递一个 CLI 任务，并取回结果。

---

## 3. 高危项（High）

### H1【G01 红线】inspect 的 `nodes[].type` 回显用户原值；方案示例 `节点 #4 [vmess]` 本身就是回显

**证据**：方案 §2.1-B（`PLAN_010:56`）定义 `type: str | None`，§2.1-B-3（`:66`）的示例渲染了 `[vmess]`。`type` 是 YAML 里的任意字符串。现有校验（`vpn_config.py:449-450`）只判断它是否属于 `SUPPORTED_TYPES`，并不限制取值本身。现有测试 `tests/test_vpn_config.py:146-149` 也覆盖了 `'TUIC'`、`''`、`None`、`[]`、`1` 这些非法类型。用户如果误把口令或令牌写进 `type:`，或者 `type` 是一段很长的自由文本，就会原样进入 HTTP 响应和 DOM。

**修订要求**
1. `type` 只能取封闭枚举：`SUPPORTED_TYPES`，再加上一个已知但不支持的固定列表（如 `vmess`、`wireguard`、`ssr`、`snell`、`hysteria`、`tuic-v4` 等，须精确匹配、区分大小写）。其余一律返回 `null`，并配上 `code='unsupported_proxy_type'`。
2. 后端在序列化出口处做第二道白名单过滤（`manager` 层再校验一次），前端也只按本地字典渲染。
3. 在 §5 增加反向用例：`type: "sk-PRIVATE..."`、`type: "<img onerror>"`、4096 字节的 `type`，三者都不能出现在响应或 DOM 中。

### H2【G01】「全部静态错误一次展示、DNS 前置零调用」需要把 `_node` 中排在 DNS 之后的静态检查整体前移；方案只提了 `_anytls_static`

**证据**：`_node` 先调用 `_endpoint`（`vpn_config.py:534`，域名会触发 resolver），之后才执行下面这些纯静态检查：
- ss cipher（`:554-556`）；
- `_tls` 中 sni/servername、alpn、fingerprint、`disable-sni`（`:338-355`）；
- UUID（`:562`）；
- tuic/trojan/hysteria2 的口令（`:564`）；
- tuic 的枚举值与整数范围（`:567-579`）；
- vless/trojan 的 network、tls、flow、packet-encoding（`:580-595`）；
- Reality（`:596-611`）；
- hysteria2 的 up/down 与 obfs（`:612-620`）。

方案验收里的 Sample 08 要求「端口 + 空密码 + 引用缺失」三条同时报出（`PLAN_010:169`）。trojan/tuic 的空密码目前在 DNS 之后才检查，不重构就做不到。

`_check_policy` 会对私有配置**无 DNS 重放，并逐字节比较**（`vpn_store.py:472-479`）。PLAN_009 的 `_INSECURE_TLS_WARNING` 也依赖 `_tls` 的调用位置（`vpn_config.py:349-351`、`:546-550`）。拆分阶段时，任何字段写入顺序或默认值的偏差，都会让既有票据和新票据在重放时不一致，结果是全部报 `_INVALID_RECORD`。

**修订要求**
1. 在方案中列出**完整的静态检查清单**，以及它们迁入第一阶段后的执行顺序。明确 `_node` 第二阶段只保留 `_endpoint` 解析、`default_name` 回填（`_tls` 在缺省 sni 时依赖域名）和组装。
2. 增加**等价性回归测试**：对 `tests/test_vpn_config.py` 和 `tests/test_vpn_store.py` 里所有合法样例，重构前后的 `private_json`、`endpoints`、`summary` 必须逐字节相等；并补一个由 `store_saved` 和 `load_configuration` 组成的重放用例。
3. 多错误收集只用于报告错误。任何一个节点出错，都必须在进入 DNS 之前整体拒绝，保持 `tests/test_vpn_config.py:975-989` 和 `:1047-1063` 的「第一阶段失败时 resolver 必须零调用」契约。

### H3【G01】`selected_indices` 的语义没有定义清楚，影响票据重放、知情同意告警、重名节点歧义和顺序

**证据与问题**
1. **编号与重放**：节点名会被改写成 `proxy-<位置>`，`dialer-proxy` 也改写成 `proxy-<上游位置>`（`vpn_config.py:535, 625-626`）。`_check_policy` 用 `fields` 模式重放时，会**按位置**重新生成名字（`vpn_store.py:476`）。如果子集节点沿用原文件里的序号（例如 `proxy-17`），重放结果必然不一致，所有子集导入都会被拒绝。方案没有规定子集必须按子集内位置 1..k 重新编号。
2. **知情同意告警丢失**：YAML 模式下，顶层 `rules`、`dns`、`tun`、`proxy-groups` 会产生规范化告警（`vpn_config.py:705-719`），这些告警进入 `summary.warnings` 和 `normalization_required`（`:747-750`），是 `acknowledge_normalization` 的依据。如果实现图省事，把子集当作 `{'input_mode':'fields','nodes':subset}` 交给 `parse_submission`，顶层告警就全部消失，用户在不知情的情况下被替换了路由和 DNS 设置。
3. **重名节点歧义**：全文件中两个节点都叫 `HK`，第 5 个节点的 `dialer-proxy: HK`。全量解析会报 `dialer_proxy_duplicate_target`（`vpn_config.py:490-491`）。如果用户只勾选了其中一个 `HK`，子集里就不再重名，会静默绑定到用户未必想要的那个上游。
4. **顺序**：方案只写了「有序子集」，没说是升序还是用户勾选的顺序。`PROXY` 选择器的出口顺序取决于节点顺序（`vpn_config.py:631-634, 662-663`），这会影响实际出站。
5. **入口白名单**：`parse_submission` 要求 YAML 载荷的键集合恰好是 `{'input_mode','yaml_text'}`（`vpn_config.py:697`）；`store_submission` 要求 `yaml_path` 载荷恰好是 `{'input_mode','path'}`（`vpn_store.py:591`）。两处都要同步修改。`input_mode == 'vm'` 时必须继续走 `_reuse_vpn` 的严格键集合（`manager.py:617`），附带 `selected_indices` 时只能得到原来那一种答复。

**修订要求**
1. 规定解析流程：先对**全文件**做顶层校验、指令拒绝和规范化告警收集；再做全文件的 `name` 计数与 `dialer-proxy` 解析，重名时即使只选中其中一个也照样报 `dialer_proxy_duplicate_target`；然后按**升序**抽取子集，子集内按位置 1..k 重新编号；最后对子集执行第一阶段和第二阶段。
2. `selected_indices` 必须是严格升序、无重复的 `int` 列表，长度 1..16，取值在 1..`len(raw_nodes)` 之间，且 `len(raw_nodes)` 不超过 128。不符合时报固定 code，**不回显索引值**。
3. 增加测试：子集票据经 `load_configuration` 重放通过；子集保留顶层告警；重名上游被拒；`input_mode=vm` 加 `selected_indices` 仍是唯一答复（扩展 `tests/test_manager.py:902-932`，不修改原有断言）。

### H4【G06】`clear_download_cache` 没有任何互斥，`*.part` 通配会误删正在进行的 Mihomo/gvproxy 下载

**证据**
- 母镜像构建在独立进程里运行，持有 `debian/build.lock`（`debian_builder.py:400-417, 1884`）。
- 「准备引擎与 Mihomo」（`ensure-tools`）**不持有 build.lock**，只靠进程内的 `operations['__golden__']` 和 `golden_build_status().active` 两个检查（`debian_engine.py:1202-1241`）。
- Mihomo 下载的临时文件正好落在 `cache_dir`，命名是 `.mihomo-XXXX.gz.part`（`debian_artifacts.py:1150`），另有 `.mihomo-bin-*`（`:1209`）；旧版 Debian 镜像的残留是 `.debian13-*.tar.xz.part`/`.qcow2.part`（`debian_builder.py:692`）。方案 §2.2-B-3（`PLAN_010:90`）说要「扫描并删除 `cache_dir` 下的 `*.part`」，这会匹配到所有这些文件。
- POSIX 上删除正在写入的文件后，写入方继续写进一个已经没有目录项的 inode，最后在 `os.replace` 时报 `FileNotFoundError`（被包装成 `debian_disk_write_failed`），而空间直到写完才释放。Windows 上，`open_nofollow` 以 `FILE_SHARE_DELETE` 打开文件（`platform_compat.py:619`），删除会进入「挂起删除」状态，行为同样难以预期。

**修订要求**
1. 清理之前，必须**非阻塞地获取 `build.lock`**（复用 `_acquire_build_lock`，拿不到就返回 `409 build_in_progress`）；同时检查 `operations['__golden__']`、任一 VM 的 `start` 操作，以及 `golden_build_status().active`。`ensure-tools` 和 `prepare-import` 也应改为持有同一把锁，否则仍有竞态。
2. 删除对象只能是**精确的命名模式**：新的 `.{key}.part` 与 `.{key}.part.json`，加上旧版 `.debian13-*.part`；`.mihomo-*` 只在确认没有任何准备任务时才删。每个文件先用 `lstat` 确认是普通文件、`nlink == 1`、属主是当前用户（Windows 上调用 `verify_windows_owner`）、不是重解析点，再删除。
3. 明确规定**永不删除**已通过摘要校验的正式镜像（`cache_dir/<artifact.filename>`）、`golden/`、`vms/`、`bin/` 和 `tmp/run-*`。如果要提供「释放已校验镜像缓存」，必须是独立选项，并有单独的确认文案。
4. `dry_run=true` 只返回字节数和文件个数，**不返回文件名或路径**。

### H5【G07 秘密生命周期】macOS 一路根本没有消费回执；方案给出的插入点、「对齐」方向和 120s 兜底都不正确

**证据**
- macOS `run_vm` 调用 `_build_guest_boot_script` 时**没有传** `share_transport` 和 `secrets_nonce`（`debian_launcher.py:1708-1714`），因此使用默认的 `virtiofs` 和空 nonce。
- `virtiofs` 分支里 `secret_cleanup = ''`（`:430`），所以「在 `secret_cleanup` 后输出回执」在 macOS 上什么也不会输出。
- macOS 的 VPN 配置在 `vpn_source_block` 里消费：挂载、`install`、`umount`（`:399-418`）。这一块位于 `vpn_block` 内，**只在 protected 模式下存在**（`:496-551`）。回执应该紧跟在配置消费之后，而且成功、失败两个分支都要输出（`:415-418` 的失败分支同样已经 umount）。
- Windows 一路**已经完整实现**：脚本输出 nonce 回执（`:484-492`），launcher 扫描串口（`:1325`、`:1399-1403`）后弹出光驱并擦除 `secrets.iso`。Windows 上没有 `vpn_config_file`，秘密都打包在 `secrets.iso` 里（`:1199-1213`）。方案 §2.4-2（`PLAN_010:131-132`）写的「把两路对齐」「调用 `_cleanup_stage_secrets((vpn_config_file,))`」只适用于 macOS。
- **120s 超时兜底有竞态**：`_secure_unlink` 是先覆写再删除（`debian_launcher.py:123-166`）。在 VirtioFS 共享下，客机执行 `install -m 0600 /run/gold-vpn/config.yaml ...` 时可能正好读到被覆写的内容。慢启动的机器，首次 cloud-init 或机器负载高时，120s 之内未必能完成挂载和读取。超时擦除的后果是客机内的 Mihomo 拿到损坏的配置或没有配置：围栏仍然失败即关闭（fail-closed），所以不会泄露，但会让 VM 莫名其妙没有网络，属于可用性缺陷。
- 现有桌面模式在 `vnc_ready` 之前，`vpn-stage/config.yaml` 和 `vnc-pass` 一直留在宿主机上（`:1881-1886`）。回执机制同样可以缩短桌面模式下秘密的驻留时间，方案却只把它用于 `headless=True`。

**修订要求**
1. macOS 生成 `secrets_nonce = secrets.token_hex(16)`，并把它传给 `_build_guest_boot_script`。在 `virtiofs` 的 `vpn_source_block` 里，成功和失败两个分支 `umount /run/gold-vpn` 之后都向 `/dev/hvc0` 输出 `GVM_SECRETS_CONSUMED=<nonce>`；桌面模式下，还要在 `vnc_secret_block` 的 umount 之后输出（或者合并成一次，放在两段消费都结束之后）。
2. launcher 的主循环复用 `_scan_serial_for_marker`（`:857-875`）。看到回执后调用 `_cleanup_stage_secrets((vnc_pass_file, vpn_config_file))`。**桌面和无头两种模式都启用**，`vnc_ready` 只作为第二触发条件保留。
3. **删除「vm_ready 后 120s 擦除」的兜底**。如果确实需要超时，只能在超时后写 `status['secrets_wipe_warning'] = 'consumption_receipt_missing'` 并在 UI 上提示，不能在客机可能正在读取时覆写文件。秘密最终依赖 `finally` 擦除（`:2020`）。
4. 明确说明回执的威胁模型：伪造回执只会导致**提前擦除**（方向是失败即关闭，后果是可用性受损），不会导致泄露。这样「golduser 能否写 `/dev/hvc0`」不构成泄露风险，但仍应在客机侧把 `/dev/hvc0` 限制为仅 root 可写（与 Windows 侧 `ttyS0` 的处理对称，`:432`）。
5. 现有测试 `tests/test_debian_builder_and_launcher.py:1057-1217`（「secret cleanup only after vnc_ready」）断言 `vm.ready` 时秘密仍然存在。引入回执后，这条契约应该**扩展**为「收到回执或 `vnc_ready` 之前秘密都存在」，而不是删掉或弱化原有断言。见 L6。

### H6【G07 双端对称】Windows QEMU 分支的无头化完全没有覆盖

**证据**
- `_run_vm_windows_qemu` 的签名里没有 `headless`（`debian_launcher.py:1055-1063`）；`run_vm` 分派给它时也没有透传（`:1512-1520`）。
- 秘密 ISO 无条件包含 `vnc-pass`（`:1199-1201`）；方案只提到 macOS 的 `vnc_pass_file = None`。
- 两端的 gvproxy 配置都无条件转发 `127.0.0.1:<vnc_port> → guest:5901`（Windows 在 `:1253-1254`，macOS 在 `:1741-1742`）；`DebianPacketPolicy` 也无条件放行 VNC 入站（`:1166`、`:1644`，策略实现见 `debian_policy.py:173`）。无头模式下这个转发没有用处，反而留下一个由客机控制的宿主机回环监听：客机里任何进程只要监听 5901 端口，就会通过这个转发暴露出来。
- VNC 探测线程会一直运行到拿到 RFB 横幅为止（Windows 在 `:1311-1319`，macOS 在 `:1810-1818`），无头模式下会每 0.8 秒探测一次，永不结束。
- 自检把 VNC 横幅作为成功条件（Windows 在 `:1418`，macOS 在 `:1943`），无头自检必然超时失败。
- Windows 关闭剪贴板时会追加一个由 root 运行的剪贴板状态转发器（`:778-795`），它等待一个只有 Xtigervnc 会话才会写的文件。

**修订要求**
1. 在方案中把 Windows 分支的改动与 macOS 并列成表：`headless` 参数透传、不打包 `vnc-pass`、不生成 VNC 转发、`DebianPacketPolicy` 的 VNC 入站在无头时关闭（需要给策略加一个 `vnc_port=None` 选项；这属于对 `debian_policy.py` 的修改，必须与 B1 一起说明，并单独审查）、不启动探测线程、自检改用新的就绪条件（例如回执或客机的固定就绪 marker）、不追加剪贴板转发器。
2. §5 的 G07 验收矩阵改为 macOS 与 Windows 各一套，或者以 `share_transport` 参数化后两端都跑。

---

## 4. 中危项（Medium）

### M1【G01】`<code>:<line>` 行号不可靠，且两端不一致；stderr 通道需要收紧

**实测证据（Ruby 2.6.10 / Psych 3.1.0，即 macOS 的 `/usr/bin/ruby`）**
- `Psych::Nodes::Node#start_line` 存在，但**从 0 开始计数**。例如别名位于第 4 行时，`start_line` 返回 3。
- `_RUBY_YAML` 用 `todo.pop` 做**后进先出的深度优先遍历**（`vpn_config.py:39-55`）。文档里有多个锚点时，**最先命中的是最后一个**：实测第 1 行和第 4 行都有锚点时，报出的是第 4 行。
- 重复键在**整个映射**层面检测（`:52`），只能拿到映射起始行，拿不到重复键所在的行。实测映射起于第 3 行，重复键在第 4 行。
- `safe_load` 之后的类型检查（`:59-72`）面对的是 Ruby 对象，**没有行信息**。日期值触发的是 `Psych::DisallowedClass`，也没有行号。
- `Psych::SyntaxError#line` 从 1 开始计数。字符串未闭合时，报出的行可能指向流的末尾，即超过实际行数。
- Windows `safe_yaml.py` 不保留物理行号（见 §1）。两端拒绝的内容集合也不同：`safe_yaml` 拒绝 `yes`/`on`、`0x1F`、`1_000`、`1:30`、块标量 `|`/`>`（`safe_yaml.py:181-196, 475-476`），Psych 会接受其中大部分。方案的 code 表里没有 `yaml_ambiguous_scalar`、`yaml_block_scalar_unsupported` 等项，Windows 上的这类错误只能退化成 `yaml_syntax_error`。

**修订要求**
1. Ruby 端改用**文档顺序**遍历（栈内逆序入栈，或改用队列），报告第一个违规节点的 `start_line + 1`；重复键改为报告键节点的行号；`size`/`key`/`type` 以及 `DisallowedClass` 统一报 `0`（表示无行号）；`SyntaxError` 的行号截断到 `min(line, 实际行数)`。
2. **通道**：建议保持 `stderr=DEVNULL`，改为「退出码 3 加 stdout 输出一行 `E:<token>:<line>`」。如果坚持用 stderr，Python 侧必须限制读取长度（例如 64 字节），对**整个**输出做 `fullmatch(r'(size|documents|limit|alias|anchor|tag|duplicate|key|type|syntax):(0|[1-9]\d{0,5})\n?')`，否则一律退化为 `yaml_syntax_error`。Ruby 自身的 warning 或崩溃信息出现在 stderr 时，同样走退化路径。
3. `safe_yaml` 的逻辑行改为 `(lineno, indent, content)`，合成行沿用来源行号，`_FlowParser` 报错时报流集合的起始行。
4. 写出两端 `code` 的**映射对照表**，并补充 `yaml_ambiguous_scalar` 等 code。增加两端一致性测试：同一组夹具在 macOS 上跑 Ruby、再强制走 `safe_yaml` 各跑一遍，比较 `code` 是否一致；行号允许两端不同时，必须在方案里写明。

### M2【G01】`VPNValidationIssue` 白名单靠正则约束不了内容；字段定义自相矛盾

**证据**：`key_path` 的正则 `^[A-Za-z0-9_.\[\]-]{1,96}$`（`PLAN_010:38`）可以匹配 `proxies[2].sk-ABCdef0123`：如果实现时把未知键拼进路径，正则拦不住，而这正是方案自己声明要防的「把意外写入密钥位置的键名泄露出去」。同一句话又写「永不包含……用户输入字段名以外的自由文本」，语义含混。`node_count_exceeded` 要附带 `found_count`（`:46`），但白名单只有 `code`、`node_index`、`key_path`、`line` 四个键。「普通不可变 `dict`」这个说法本身不成立。

**修订要求**
1. `key_path` 只能由固定模板生成：`root`、`yaml`、`proxies[<n>]`，或 `proxies[<n>].<k>`，其中 `<k>` 属于 `_OPTIONS` 全部键的并集再加 `reality-opts.public-key`、`reality-opts.short-id`。出口处用这个**封闭集合**校验，不在集合里的一律替换成 `proxies[<n>]`。
2. 把 `found_count`（必要时加上 `max_nodes`）正式列入白名单；或者放到 `details.over_limit` 和 `details.node_count` 里，不要塞进 issue 对象。
3. `VPNValidationIssue` 改用 `frozen dataclass` 或 `MappingProxyType`，序列化时显式写出每个字段。

### M3【G01】manager 与 API 接线缺少细节：`details` 通道、wire 上限、inspect 载荷、重放错误、`VPNStoreError` 的 code

**证据与要求**
1. 应复用现有的 `AppError(details=...)`（`manager.py:94-98, 1857-1859`），形如 `details={'issues': [...], 'over_limit': bool}`，不要再新增顶层字段。manager 层对 `issues` 做二次白名单过滤（code 正则、`node_index` 在 1..128、`key_path` 属于封闭集合、`line` 在 0..65535），最多保留 32 条。
2. `POST /api/preinstall/vpn/inspect` 必须加进 `is_vpn_wire_route`（`manager.py:1767`）；否则会套用默认的 64 KiB 上限（`:1768`），而 256 KiB 的 `yaml_text` 经 JSON 转义后会被拒绝。
3. 定义 inspect 的请求体：只允许 `{'submission': {...}}`，**不接受 `allow_resolve`**，`input_mode` 只能是 `yaml`、`yaml_path` 或 `fields`。`vm` 模式应返回与 `_reuse_vpn` 相同的那一句答复，或者直接拒绝。
4. `store_submission` 里 `_check_policy` 的重放失败会以带 `issues` 的 `VPNConfigurationError` 透传出去（`vpn_store.py:595-599`，`_private_io` 原样重抛，见 `:91-92`）。这类内部重放错误的 `issues` 描述的是**规范化之后的私有配置**，必须清空，统一成 `store_replay_failed`。
5. `VPNStoreError` 目前没有 code（`vpn_store.py:52-64`）。如果只为 `VPNConfigurationError` 补 issues，YAML 路径、权限、文件身份类错误在前端就只剩一个笼统标题。应补充固定 code：`yaml_path_invalid`、`yaml_file_unsafe`、`dns_failed`、`store_io_failed`，**不带路径**。
6. `_reuse_vpn` 的捕获列表（`manager.py:626`）保持不变，**不得**附带 `details`，以保证 `tests/test_manager.py:902-932` 的「唯一答复」契约。

### M4【G01】前端契约：`debian.js` 拿不到 `details`；preinstall 必须继续忽略 `e.message`；`selected_indices` 不能污染既有请求体

**证据**
- `static/debian.js:206-219` 的 `req()` 构造异常时只带 `message`、`code`、`status`，**丢掉了 `data.details`**。
- `tests/test_preinstall_ui.js:307-317` 用一个 message 里包含 `<img onerror>` 和 `PRIVATE-password` 的 `Error` 来断言错误区域不回显；`:906-916` 断言 vm 模式只显示固定文案，不能出现 `PRIVATE`。新代码一旦把 `e.message` 拼进页面，这两条测试就会失败。
- 多处测试用 `deepEqual` 断言校验请求体：`tests/test_preinstall_ui.js:259, 408, 858, 875, 923`。如果新代码默认携带 `selected_indices: []` 或 `null`，这些测试都会失败。

**修订要求**
1. `debian.js` 的 `req()` 增加 `if (data.details && typeof data.details === 'object') err.details = data.details;`；渲染 issues 时只读 `err.details`，按本地字典翻译，并用 `textContent` 输出。
2. `preinstall.js` 在非 vm 模式下只读 `e.details.issues` 和 `e.details.over_limit`，**继续完全忽略 `e.message`**；vm 模式不渲染 issues。
3. 只有在用户完成勾选时才附带 `selected_indices`，其余情况请求体与现在逐字节一致。
4. 本地字典遇到未知 `code` 或 `key_path` 时，显示通用文案，不显示原值。
5. 在 `test_preinstall_ui.js` 和 `test_debian_ui_regressions.js` 中**新增**用例：`details.issues` 里放入恶意 `code`、`key_path` 和 `<script>`，DOM 中不能出现这些内容；`source` 中不能出现 `innerHTML`（现有正则在 `:316`）。

### M5【G06】「严禁跨源拼接」叠加候选源顺序，导致慢网场景下断点续传永远用不上

**证据**：候选源的顺序固定为「镜像源在前，官方源在后」（`debian_artifacts.py:290`）。镜像源 60 秒内速度过低就切到官方源（`debian_builder.py:751-758`）。按方案，切源时要清空 `.part`。

设想一个慢网用户：第 1 次运行，镜像源太慢，切到官方源下了一部分后中断。第 2 次运行仍然先试镜像源，发现元数据里记的来源是 `official`，按规则清空进度；镜像源依旧太慢，又切到官方源从 0 开始。如此往复，`.part` 每次都在切源时被清掉。

另外，所有镜像源提供的是同一个**固定路径、固定大小、固定 sha512** 的文件（`_CLOUD_IMAGE_MIRROR_PREFIX`，`debian_artifacts.py:172, 285-289`），而且最终还会做全量哈希校验（`PLAN_010:87`）。跨源拼接最坏的结果只是哈希不匹配、需要重新下载，不会让一个被篡改的镜像通过校验。

**修订要求**（二选一，写入方案）
- (a) **按来源续传**：本地存在合法的 `.part` 时，如果它记录的 `source_key` 仍在候选列表中，就先用这个来源续传；续传失败时再按原顺序回退。
- (b) 允许跨源续传，前提是 `expected_size` 和 `expected_digest` 都与固定值一致，并依赖最终全量哈希把关；哈希不匹配时删除 `.part`，只重试一次。

不论选哪种，都要补充测试：「镜像源过慢、官方源中断、第二次运行」时必须真正接着续传。

### M6【G06】`Range`/206/416/重定向与现有下载循环的衔接没有说明

**证据**
- 现有循环只要状态码不是 200 就拒绝（`debian_builder.py:711-712`）；`Content-Length` 必须等于完整文件大小（`:725-726`）。206 响应的 `Content-Length` 是剩余字节数，会被误判为 `debian_bad_response`。
- urllib 遇到 416 会抛 `HTTPError`，而 `HTTPError` 是 `OSError` 的子类。异常会先被 `pinned_urlopen` 记一条 `stage='error'` 的诊断事件（`debian_artifacts.py:427-445`），再落进 `except (OSError, http.client.HTTPException)` 分支，被当成**源故障**处理（`debian_builder.py:816-834`），触发切源，按方案还会连带清空 `.part`。
- `finally` 无条件删除临时文件（`:835-840`）。哪些错误保留 `.part`、哪些删除，方案没有列表。
- 重定向：现有的 `_PinnedHTTPSRedirectHandler`（`debian_artifacts.py:307-322`）继承 CPython 的 `redirect_request`。据审查者记忆（**未实测**），它会复制 `req.headers`，但**不复制** `unredirected_hdrs`。如果实现时用 `add_unredirected_header('Range', ...)`，重定向之后 Range 会丢失，服务器返回 200 全量。SJTU 镜像会重定向到 `s3.jcloud.sjtu.edu.cn`（`:218`），重定向目标的 ETag 与源站不同，而且可能每次不同。`_WindowsAutoRootHTTPSHandler` 重试时复用同一个 `req`（`:397-398`），请求头会随之保留，这一点没有问题。

**修订要求**
1. `pinned_urlopen(..., extra_headers=...)` 只接受 `Range` 和 `If-Range` 两个键，值必须分别匹配 `^bytes=\d{1,12}-$` 和 ETag/HTTP-date 的格式，并通过构造 `Request(headers=...)` 加入，不用 unredirected 方式。
2. 优先使用标准的 **`If-Range`**（带上强 ETag 或 Last-Modified），由服务器决定返回 206 还是 200，而不是自己在客户端比对。ETag/Last-Modified 必须取自**最终响应**，也就是重定向之后的那个。弱 ETag（`W/`）一律不用于续传。
3. 206 的校验：`Content-Range` 必须精确等于 `bytes <existing>-<size-1>/<size>`，`size` 等于固定大小，`Content-Length` 等于 `size - existing`；拒绝 `multipart/byteranges`。
4. 416 和 200 在调用方**先于**通用 `OSError` 分支单独处理，不记为源故障，也不触发切源。
5. 写出**保留与删除表**：超时、连接中断、取消、过慢切源（如果采用 M5 的方案 a）保留 `.part`；超长、摘要不匹配、`Content-Range` 不合法、元数据不合法则删除。

### M7【G06】磁盘预检阈值与测量方式不合理

**证据与问题**
1. macOS 上 `shutil.disk_usage` 底层是 `statvfs`，**不计入 APFS 可清除空间**（purgeable）。Finder 显示「可用 30 GB」时，`statvfs` 可能只报出几 GB，硬阻断会误伤（**未实测**，见局限 4）。
2. 「完整构建 6 GiB」是一个固定值，没有给出依据。实际峰值包括：缓存镜像，加上 `work/disk.raw` 中实际写入的部分（apt 安装 Chromium、Claude Desktop、输入法之后通常是数 GiB），再加上导入母镜像时的拷贝。导入时先尝试 `apfs_clone_file`（`debian_artifacts.py:1479`），失败就退回 `_sparse_copy_file`（`:1287-1340`）。Windows NTFS 和非 APFS 卷**没有克隆**，实际占用约翻倍。`disk_gib` 最大可到 64（`debian_engine.py:973`），虽然是稀疏文件，但仍需余量。
3. 方案要求在 `ensure_debian_base_tar` 和 `ensure_debian_base_image` 两处都做预检，前者只是后者的封装（`debian_builder.py:844-863`），会重复计算，或者两处阈值不一致。

**修订要求**
1. 预检只在 `ensure_debian_base_image`（下载）和 `build_golden_template` 入口（构建）各做一次，检查对象是 `debian_root` 所在卷。
2. 构建阈值改为公式：`剩余下载量 + 基础镜像解压后的实测上限 + 安装增长的实测上限 × (克隆可用 ? 1 : 2) + 1 GiB 余量`，并在方案附上 macOS 和 Windows 两端的实测数据。
3. macOS 上用 Swift helper 读取 `volumeAvailableCapacityForImportantUsage`，或者把预检改成「低于阈值时警告、明显不足时阻断」两档，避免误伤。
4. `insufficient_disk_space` 的数值只保留 GiB、一位小数，不带路径。这一点方案已经写明，予以确认。

### M8【G12】「单源、零采集、零 DNS、零 TCC」需要先重构，并给 GET 路由补上节流

**证据**
- `summary_obj` 构造在 `export_diagnostics_bundle` 内部（`diagnostics.py:1238-1272`）。它依赖第 1 到第 5 步读取日志的过程来得到 `entries_truncated` 和 `budget_exhausted`（`:1193-1236`），无法单独调用。
- `dns_fake_ip_suspected` 默认会调用 `_check_dns_fake_ip_suspected()`，对 `deb.debian.org` 做真实的 `getaddrinfo`（`:681-698`、`:1265`）。如果 `GET /api/diagnostics/summary` 照搬这段逻辑，每次打开弹窗都会发一次 DNS 查询，这正是负责人担心的「无谓 DNS 请求」。
- 桌面目录检查和写入在 `_resolve_desktop_dir`（`:1036-1067`）和 `_write_exclusive_zip` 里；摘要路径**不能**调用这两个函数，也不能调用 `_ensure_private_diagnostics_dir`（`:1070`）。
- 导出接口有 `diagnostics_lock` 和 2 秒节流（`manager.py:248-254`）；方案的 GET 路由没有任何节流，而每次调用都会读取约 1 MiB 的下载日志并解析 JSON（`diagnostics.py:772-813`）。

**修订要求**
1. 抽出纯函数 `_build_summary_obj(state_dir, *, app_version, debian_readiness, home_dir, dns_probe)`，只读取 `golden-build.json` 和下载诊断日志这两个来源；`export_diagnostics_bundle` 和 `collect_redacted_summary_only` 共用它，保证同源。
2. 摘要路径固定传 `dns_probe=False`，`dns_fake_ip_suspected` 填 `None`，**不调用**桌面和私有目录相关的任何函数。测试用 `patch` 断言 `socket.getaddrinfo`、`_resolve_desktop_dir`、`_write_exclusive_zip` 和 `Path.home()/'Desktop'` 都没有被访问。
3. `GET /api/diagnostics/summary` 复用 `diagnostics_lock`（非阻塞，拿不到就返回 409）并加 1 秒节流。

### M9【G07】`status.json`、`state()`、`open-vnc`、剪贴板与 UI 的状态机覆盖不完整

**证据与要求**
1. **`headless_effective` 的来源**：launcher 启动时会用一个全新的字典**覆盖** `status.json`（macOS `debian_launcher.py:1556-1573`，Windows `:1081-1096`）。engine 在预约阶段写入的字段（`debian_engine.py:1820-1835`）很快就会被冲掉。因此 `headless` 必须由 **launcher** 写进自己的 `status` 字典；engine 预约阶段同步写入，只是为了覆盖启动窗口期。
2. **旧版 launcher 的探测**：方案沿用了 `--no-clipboard` 的探测方式，即读取 launcher 源码文本（`debian_engine.py:1814-1819`）。如果用户请求无头模式而 launcher 不支持，**必须失败即关闭，拒绝启动**（返回 409 `launcher_outdated`），不能静默以桌面模式启动，否则用户以为攻击面已经缩小。
3. **`action()` 白名单**：`set(payload) - {'action','confirm_name','network_mode'}`（`debian_engine.py:1578`）要加入 `headless`，类型必须是 `bool`，且只允许在 `start` 时出现。manager 的路由正则（`manager.py:1823`）要加入 `headless`。
4. **`open-vnc` 的检查顺序**：无头检查必须放在设置 `operations` 预约（`debian_engine.py:1661`）**之前**，也在 `_verify_gvproxy_listening`（`:1700`）之前；只依据运行态的 `status['headless']` 判断，旧状态文件没有这个键时视为 `False`。`copy-vnc-password` 和 `reveal-vnc-password`（`:1662-1673`）在无头运行时也应该给出明确提示（或者保持可用，但文案要说明不会打开桌面），需要在方案中二选一。
5. **剪贴板**：无头模式下客机不会输出 `GOLD_CLIPBOARD_*`，`clipboard_guest_enforced` 永远停在 `None`。UI 会一直显示「客机侧强制状态未知」（`static/debian.js:1797-1800`）。无头运行时应当跳过剪贴板串口扫描（macOS `debian_launcher.py:1923-1941`，Windows `:1388-1398`），`state()` 返回 `clipboard_effective=None`，并加一个 `clipboard_applicable=false` 字段。
6. **UI**：运行中状态牌在没有 `vnc_ready` 时显示「运行中 · 桌面还在启动」（`static/debian.js:1606`），无头模式下会一直这样显示。重渲染签名（`:1767`、`:2095`）里没有 `headless_*` 字段，模式切换后页面不会刷新。这两处都需要改。

---

## 5. 低危项（Low）

- **L1【G06】`.part` 文件的卫生细节**：
  - 命名不一致（`.{key}.part` 和 `{key}.part.json`，前者带点后者不带）。
  - 元数据必须用「临时文件 + `os.replace`」原子写入，并按严格键集合校验。
  - 只在 `fsync` 之后才推进 `bytes_downloaded` 检查点，续传前先把 `.part` 截断到检查点（防止断电后文件尾部是零块）。
  - Windows 上通过同一个 `open_nofollow` 句柄做 `fstat`，并在打开前后比较 `windows_file_identity`（参照 `vpn_store.py:342-356` 的写法）。
  - 发现元数据与当前固定版本不一致的 `.part`（例如升级后更换了固定镜像）时自动删除。
- **L2【G06】效率**：可以在续传开始时把已有前缀读一遍喂给哈希器，与新数据一起完成单遍哈希，避免下载完成后再全量读一遍。纯属优化。
- **L3【G01】inspect 与 validate 之间的文件替换**：`yaml_path` 在 inspect 和 validate 之间可能被替换，导致勾选的序号对应到不同节点。因为 validate 会做完整重校验，安全上没有问题，但用户可能绑定到不是自己看到的节点。建议 inspect 返回一个基于进程内随机密钥的 HMAC 令牌，validate 时要求令牌一致；**不要**直接返回 YAML 内容的哈希。
- **L4【G12】摘要文案来源**：`status_kind`、`headline`、`next_action` 必须由固定字典生成，键是 `_clean_code` 之后的 `error_code` 和阶段（`diagnostics.py:190-195, 861-864`），未知 code 用通用文案。`disk_low` 的阈值应与 M7 的阈值取同一个常量。`copy_text` 建议不包含 `proxy_port`，也不包含完整的 `os_version` 构建号。
- **L5【文档准确性】**：
  - `vmshare` 应为 `virtiofs`。
  - Windows 镜像是 qcow2，不是 tar.xz。
  - 「状态转 running 不等 vnc_ready」现在已经如此。
  - `ensure_debian_base_tar` 只是封装。
  - 「不可变 dict」的说法不成立。
  - `found_count` 不在白名单里。
  - §2.1-B-2「对子集完整执行 `parse_submission`」与 H3 要求的「全文件顶层与重名检查」需要统一表述。
- **L6【测试契约】**：
  - 引入回执后，`tests/test_debian_builder_and_launcher.py:1057-1217` 的语义需要**扩展**（见 H5 第 5 点）。
  - `tests/test_vpn_config.py:140-144`（17 个节点必须报错）和 `tests/test_vpn_store.py:391-395`（17 个节点在入库前被拒）**必须保持不变**：未带 `selected_indices` 时，超过 16 个节点仍然报错，只是附带 `node_count_exceeded`。
  - 严禁为了让新实现通过而修改这些断言。
- **L7【G07】`set_headless` 与 `create_vm`**：
  - 新增 `set_debian_headless` 应当照搬 `set_debian_clipboard`（`debian_registry.py:432-446`）：在 `state_lock` 下同时写 `config.json` 和注册表。
  - `create_vm` 的参数白名单需要同步加入 `headless`。
  - `POST /api/debian/vms/<name>/headless` 要与 `/clipboard` 一样做占用检查（参照 `debian_engine.py:1382-1384`）。

---

## 6. 按负责人列出的核查点逐条回答

### 6.1 G01 安全不变量与既有测试契约

| 核查点 | 结论 | 依据 |
|---|---|---|
| `VPNValidationIssue` 是否有回显旁路 | **有隐患**：`key_path` 只靠正则约束（M2）；`found_count` 不在白名单内（M2） | `PLAN_010:38, 46` |
| inspect 是否回显 | **有**：`type` 回显用户原值（H1） | `PLAN_010:56, 66` |
| `selected_indices` 是否回显 | 方案没有规定错误信息里不得回显索引值，要求补上（H3 第 2 点）。索引是整数，泄露风险低 | — |
| `_RUBY_YAML` 的 `<code>:<line>` 是否可靠 | **不可靠**：从 0 开始计数、后进先出导致报出最后一个违规、重复键只有映射起始行、`safe_load` 之后没有行号（M1，已实测） | `vpn_config.py:39-72` |
| 两端是否一致 | **不一致**：`safe_yaml` 没有行号，拒绝的内容集合也不同（M1） | `safe_yaml.py:615-646, 181-196` |
| 会不会破坏 `test_reissue_gives_one_answer_*` | 只要 `_reuse_vpn` 的分支和捕获列表保持不变（M3 第 6 点），而且 `vm` 加 `selected_indices` 被同一句答复拒绝（H3 第 5 点），就**不会破坏** | `manager.py:600-603, 611-629`；`tests/test_manager.py:902-932` |
| 会不会破坏 `test_preinstall_ui.js` 的 XSS 与 `PRIVATE-password` 断言 | 只要继续完全忽略 `e.message`、只按本地字典渲染 `e.details`，就**不会破坏**；`selected_indices` 不能默认出现在请求体中（M4） | `tests/test_preinstall_ui.js:307-317, 906-916, 259, 408, 858, 875, 923` |
| 链式代理的序号重映射与命名 | 必须按子集内位置重新编号，否则票据重放失败；重名节点按全文件判定（H3） | `vpn_config.py:535, 625-626`；`vpn_store.py:472-479` |
| `store_submission`、`oneclick`、`debian` 下游链路 | 下游只拿到不透明的票据 ID，所以只要子集票据能通过 `_check_policy` 和 `_check_summary`，并保留顶层告警，`oneclick` 与 `debian_registry` 的同意门禁就**不受影响**（H3 第 1 点） | `vpn_store.py:583-600`；`debian.js:1386-1392` |

### 6.2 G06 断点续传与磁盘清理

| 核查点 | 结论 |
|---|---|
| 固定路径 `.part` 的竞态、符号链接、硬链接 | 只要所有写入方都持有 `build.lock`，固定路径就不会产生进程间竞态；但 `ensure-tools` 不持锁（H4）。符号链接、硬链接和重解析点由 `open_nofollow` + `fstat` 的 `nlink`/属主检查覆盖，必须**通过同一个文件描述符**校验（L1）。 |
| 跨源混拼 | 有固定摘要兜底，不会产生安全问题；但方案的规则会让续传失效（M5）。 |
| 磁盘预检阈值 | 固定 6 GiB 缺乏依据，而且没有考虑非克隆卷上的倍增；macOS 的可清除空间会导致误伤（M7）。 |
| `clear_download_cache` 误删 | **会误删**正在进行的 Mihomo 下载，也有和构建进程竞态的可能（H4）。 |
| `Range` + 重定向 + Windows AutoRoot 重试 | AutoRoot 重试时请求头会保留。重定向时 Range 是否保留取决于加入方式（M6，未实测）。206、416、`Content-Length` 都与现有代码冲突，需要单独处理（M6）。 |

### 6.3 G12 单源摘要

| 核查点 | 结论 |
|---|---|
| 零新采集源 | 需要先把 `summary_obj` 的构造抽成独立函数（M8）。 |
| 零主机名、用户名、路径 | 现有 `summary_obj` 的字段都已经过白名单清洗（`diagnostics.py:790-812, 851-879, 1253-1272`），不含主机名或路径；成立的前提是 `headline` 不拼接任何原始字段（L4）。 |
| macOS 桌面 TCC 弹窗 | 只要摘要路径不调用 `_resolve_desktop_dir` 和 `_write_exclusive_zip`，就不会触发（M8 第 2 点）。 |
| 无谓 DNS 请求 | 照搬现有逻辑**会**发起 DNS 查询（`:1265`），必须固定 `dns_probe=False`（M8）。 |

### 6.4 G07 无头模式（双端）

| 核查点 | macOS VZ（`virtiofs`） | Windows QEMU（`qemu-iso-davfs`） |
|---|---|---|
| `GVM_SECRETS_CONSUMED` 回执 | **没有实现**，`secret_cleanup` 为空，也没有传 nonce（H5） | **已经实现**（`:484-492, 1399-1403`） |
| 秘密擦除对象 | `vpn-stage/config.yaml`、`vnc-stage/vnc-pass` | `secrets.iso`（没有 `vpn_config_file`） |
| 超时竞态 | 120s 兜底有「覆写时客机正在读」的竞态，应删除（H5） | 目前没有超时兜底，靠 `finally` 擦除 |
| `vnc-pass` 是否仍然下发 | 方案写了 `None` | **方案没有覆盖**（H6） |
| VNC 转发与策略入站 | 方案没有覆盖（H6） | 方案没有覆盖（H6） |
| 探测线程与自检 | 方案没有覆盖（H6） | 方案没有覆盖（H6） |
| `status.json` 中的 `headless` | 会被 launcher 覆盖（M9） | 同左 |
| `_live_state` 与 `state()` | 需要从 launcher 的状态读取 `headless_effective`（M9） | 同左 |
| `open-vnc` 返回 409 | 检查顺序必须在预约之前（M9） | 同左 |
| 剪贴板状态机 | 永远停在 `None`，需要标注为不适用（M9） | 还会多一个剪贴板转发器（H6） |
| Windows QEMU 是否仍然拉起 VNC/桌面 | — | **是**：引导脚本是共用的，`_run_vm_windows_qemu` 没有 `headless` 参数，照方案改完只会影响 macOS（H6） |
| 访问与任务入口 | **没有**（B1） | **没有**（B1） |

---

## 7. 实测记录（Ruby/Psych，macOS `/usr/bin/ruby` 2.6.10，Psych 3.1.0）

| 输入 | 观察结果 |
|---|---|
| `a: &x 1\nb: 2\nc: *x\nd: &y 3\n`，按 `_RUBY_YAML` 的后进先出遍历 | 首个命中的是第 4 行（`start_line=3`）的标量，而不是第 1 行 |
| `x: 1\ny:\n  k: 1\n  k: 2\n` | 映射的 `start_line=2`（即第 3 行），重复键的 `start_line=3`（即第 4 行） |
| `a: 2026-01-01` | 抛出 `Psych::DisallowedClass`（Date），没有 `line` |
| `proxies:\n  - name: mysecret\n    password: "abc\n` | 抛出 `Psych::SyntaxError`，`line=3`（指向口令所在行，从 1 开始计数）；message 里只有固定的 libyaml 文案，不含行内容 |
| `a: 1\nb: [1,\n` | 抛出 `Psych::SyntaxError`，`line=3`，超过了实际行数 |
| `a: 1\na: 2\n`（只调用 `YAML.safe_load`） | 能成功解析，所以重复键只能依赖 `_RUBY_YAML` 的树遍历来拦截 |

---

## 8. 修订后复审需要提交的材料

1. B1 的访问与任务模型设计。如果涉及 `debian_policy.py`，附上入站白名单的差异，以及两端的威胁分析。
2. H5/H6 修订后，按传输方式和模式（`virtiofs`/`qemu-iso-davfs` × 桌面/无头）列出秘密驻留时序表：何时写入、何时被客机消费、何时擦除、兜底方式。
3. H2 的静态检查迁移清单，以及等价性测试的设计。
4. H3 的 `selected_indices` 解析伪代码。
5. H4、M5、M6 的保留与删除表，以及锁的获取顺序。
