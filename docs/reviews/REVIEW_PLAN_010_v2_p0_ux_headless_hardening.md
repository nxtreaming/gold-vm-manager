# REVIEW_PLAN_010 v2：底座 P0 体验止血与无头轻量模式 — 针对性二审

- **被审方案**：`docs/plans/PLAN_010_p0_ux_headless_hardening.md`（v2.0 修订版，提交 `05fc087`）
- **对照基准**：`docs/reviews/REVIEW_PLAN_010_p0_ux_headless_hardening.md`（首轮：B1、H1–H6、M1–M9、L1–L7）
- **审查案子**：O20261213-05 第 1 轮
- **审查方式**：只读审查。逐条对照首轮意见与现行源码（`vpn_config.py`、`safe_yaml.py`、`vpn_store.py`、`manager.py`、`debian_artifacts.py`、`debian_builder.py`、`debian_policy.py`、`debian_launcher.py`、`debian_engine.py`、`diagnostics.py`、`static/debian.js`、`static/preinstall.js`）。除新增本报告外，没有改动仓库里的其他文件。
- **审查局限**：审查环境没有 `git`、`node`、`ruby`，测试套件一条都没跑。只用 `python3 -B` 导入了 `vpn_config`，实测核对 `SUPPORTED_TYPES`、`_OPTIONS`、`SUPPORTED_SS_CIPHERS` 三组常量（见 §2 的 R-H1、R-H2）。其余结论都来自读代码。

---

## 结论：**需修订**（剩余 1 条阻断、2 条高危）

v2 在结构上回应了首轮全部编号，多数中、低危项都已有可执行的落地细节。下面这些做得对：

- Phase 1 在 DNS 之前、出错即整体拒绝；
- `selected_indices` 三段式流水线；
- `Controller.lock → build.lock` 锁序；
- macOS 补上 nonce 回执，并删除了 120s 定时擦除；
- `DebianPacketPolicy(vnc_port=None)`；
- 启动器过旧时 `launcher_outdated` 失败即关闭；
- 摘要固定 `dns_probe=False`。

但对照源码，仍有以下问题必须在动工前修订：

1. **B1 仍未闭环（阻断）**。v2 选了「共享目录协同」，同时明确「绝不自动执行共享目录文件」，要求用户「在桌面模式下提前配置好客机自启服务/脚本」。可源码里 `golduser` 没有 sudo、没有口令（`debian_builder.py:1236`；`debian_launcher.py:377`）。无头模式又跳过整个 `su - golduser -c '...'` 会话块（`debian_launcher.py:598-776`）。结果是**产品里没有任何受支持的机制，能让用户代码在无头 VM 里运行**。§5.2 的端到端用例用「模拟客机预置脚本」替代了真实路径，验证不了产品行为。「纯 CLI」这个命名也会误导用户。
2. **H1 的闭集枚举与源码相悖（新高危）**：`KNOWN_SUPPORTED_TYPES` 多了 `shadowsocks`，漏了 `http`、`socks5`，还把这两者列进「不支持」，并且按小写匹配。
3. **H2 的静态检查清单与源码不符（高危未闭环）**：清单里有大量源码并不支持的协议特性（ws/grpc、2022-blake3、plugin、ports 等），却漏掉了真实存在的检查。另外新增了「全集内重名一律报错」，直接违反 v2 自己写的「v1.7.17 合法输入逐字节等价」不变式。

| 级别 | 剩余数量 | 编号 |
|---|---|---|
| 阻断 Blocking | 1 | R-B1 |
| 高危 High | 2 | R-H1、R-H2 |
| 中危 Medium | 8 | R-M1 – R-M8 |
| 低危 Low | 10 | R-L1 – R-L10 |

阻断项和两条高危修订后，建议再做一轮**只针对 G07 访问模型和 G01 静态清单**的小范围复核。中、低危项可以在实施阶段由代码审查跟进，但必须在方案中写明。

---

## 1. 首轮问题逐项闭环核对

状态说明：**闭环**（无剩余问题）/ **基本闭环**（只剩低危细节）/ **部分闭环**（剩余中危及以上）/ **未闭环**。

| 编号 | 首轮要求要点 | v2 落点 | 状态 | 剩余问题 |
|---|---|---|---|---|
| **B1** | 明确访问与任务模型并给出完整安全设计；如只能做「预置脚本」，就如实改名并在文案里写明；补一个端到端「投递任务 → 取回结果」用例 | §4.1、§5.2-G07-3 | **未闭环** | R-B1 |
| **H1** | `type` 只能取封闭枚举（精确匹配、区分大小写）；manager 层二次白名单；反向用例（`sk-PRIVATE`、`<img onerror>`、4096 字节） | §1.2 | **部分闭环**：不回显这一点做到了，但枚举内容错误，而且改成了小写匹配；没有 manager 层二次过滤；反向用例只写了「未知 type 返回 None」 | R-H1、R-M4 |
| **H2** | 完整静态清单和执行顺序；第二阶段只保留解析、回填和组装；等价性回归；出错时 DNS 零调用 | §1.4 | **部分闭环**：架构正确，「0 error 才进 DNS」和等价性测试都写了；但清单与源码不符，还新增了重名拒绝 | R-H2 |
| **H3** | 全文件顶层校验和重名判定、升序、子集重编号 1..k、保留顶层告警、不回显索引、两处严格键集合同步修改、`vm` 唯一答复、对应测试 | §1.5 | **基本闭环** | R-L4（没写明「不回显索引」；`vpn_config.py:697`、`vpn_store.py:591`、`manager.py:597` 三处键集合放在哪一层没定义；缺少「只选中一个重名上游也要拒绝」的测试） |
| **H4** | 非阻塞拿 `build.lock`；`ensure-tools` 和 `import` 也持锁；精确命名白名单（**含旧版 `.debian13-*.part`**）；`lstat` 四项检查；永不删除名单；`dry_run` 不带路径 | §2.3 | **部分闭环**：锁序、持锁、`dry_run` 都对；但白名单正则漏掉 Windows qcow2 的 `.part` 和旧版 mkstemp 残留，目录名也写错了 | R-M5 |
| **H5** | macOS 生成 nonce 并输出回执；桌面、无头两种模式都启用；删除 120s 擦除；写明威胁模型并**把 `/dev/hvc0` 限制为仅 root 可写**；扩展测试 | §4.2-2 | **部分闭环**：回执位置、去掉 120s、两种模式都启用，均已做到；但「hvc0 仅 root 可写、golduser 无法伪造」这一说法与源码矛盾，也没有落地措施 | R-M2、R-L8 |
| **H6** | Windows 与 macOS 并列：透传 `headless`、不打包 `vnc-pass`、不转发 VNC、策略 `vnc_port=None`、不起探测线程、自检换就绪条件、不加剪贴板转发器；验收矩阵按两端分开 | §4.2 | **部分闭环**：多数项已覆盖；但 `vnc_port=None` 只写进了 `_offline_policy`，**protected 模式**的两处策略构造没有覆盖 | R-M1、R-L9 |
| **M1** | Ruby 按文档顺序遍历、行号 +1、重复键报键所在行、`DisallowedClass` 报 0、退出码 3 + stdout 令牌；`safe_yaml` 记录物理行号；code 对照表；两端一致性测试 | §1.3 | **部分闭环**：通道和行号方案都正确；但对照表让 Ruby 端也拒绝歧义标量，这会改变 macOS 现在接受的输入 | R-M3、R-L5 |
| **M2** | `key_path` 用封闭模板（`_OPTIONS` 全部键的并集）；`found_count` 不放进 issue；不可变对象 | §1.2 | **基本闭环** | R-L3（白名单手写，和 `_OPTIONS` 有出入） |
| **M3** | 复用 `AppError.details`；manager 二次过滤并限 32 条；`is_vpn_wire_route` 纳入 inspect；inspect 请求体严格；重放错误统一成 `store_replay_failed`；`VPNStoreError` 用固定 code；`_reuse_vpn` 不变 | §1.6 | **部分闭环** | R-M4 |
| **M4** | `debian.js` 透传 `details`；继续忽略 `e.message`；`selected_indices` 不污染请求体；未知 code 用通用文案；恶意 `details` 测试 | §1.6 | **基本闭环** | R-L6 |
| **M5** | 二选一：按来源续传，或带校验的跨源续传；补「慢镜像 → 官方源中断 → 第二次运行」测试 | §2.2-2（选 a，每个来源独立 `.part`） | **闭环**（选型成立） | R-L7（测试场景要写成首轮那个具体序列） |
| **M6** | `extra_headers` 键值白名单；`If-Range` 取自最终响应、排除弱 ETag；206 严格校验；416、200 先于 `OSError` 处理；保留与删除表 | §2.2-1、§2.2-3、§2.2-4 | **基本闭环** | R-L7 |
| **M7** | 只在下载和构建入口各预检一次；用公式计算并附实测数据；macOS 分两档；只报数值不带路径 | §2.1 | **部分闭环**：公式和分档都写了；但预检放在 macOS 专用封装 `ensure_debian_base_tar` 里，**Windows 下载路径没有覆盖**；没有实测数据；helper 新增参数的范围没声明 | R-M6 |
| **M8** | 抽出纯函数；摘要固定 `dns_probe=False`，不碰桌面和私有目录；节流 | §3.1、§3.2 | **基本闭环** | R-L10（函数签名和现有输入对不上） |
| **M9** | launcher 写 `headless`，**engine 预约阶段同步写入**；旧 launcher 失败即关闭；`action()` 白名单；`open-vnc` 先于预约检查；剪贴板标为不适用；UI 签名 | §4.3 | **部分闭环**：其余都对；但过渡态用的是 `operations[name]`，而它在 `_spawn_launcher` 返回后就会被弹出，预约写入的 `status.json` 里没有 `headless` | R-M7 |
| **L1** | `.part` 原子元数据、`fsync` 检查点、同一 fd 做 `fstat`、版本变化时清理 | §2.2-3 | **基本闭环** | R-L7（崩溃后 `st_size` 大于检查点时，应截断而不是删除） |
| **L2** | （首轮原意）续传时做单遍哈希优化，属于可选项 | §6 把 L2 错写成「stale_dirs 防递归」 | **未处理**（可选项，可以接受；但响应表的映射错了） | R-L1 |
| **L3** | 用 HMAC 令牌防 inspect 到 validate 之间的文件替换 | §1.5-3 | **基本闭环** | R-L4（令牌可选；`stat` 必须作用在实际读取用的同一 fd 上） |
| **L4** | 摘要文案用固定字典；`copy_text` 去掉 `proxy_port` 和小版本号 | §3.2 | **闭环** | — |
| **L5** | 文档准确性（`vmshare`、Windows 用 qcow2、`ensure_debian_base_tar` 只是封装、running/vnc_ready、不可变 dict、`found_count`、§2.1-B-2 表述） | §6 把 L5 错写成「过渡态保留 headless」 | **部分闭环**：`vmshare`、不可变 dict、`found_count` 已修正；qcow2 和 `ensure_debian_base_tar` 仍然写错，还新出现了 `downloads/`、`qemu-img convert`、`expected_sha256` 等新错误 | R-L1、R-M5、R-M6 |
| **L6** | 测试契约：`test_debian_builder_and_launcher.py:1057-1217` 只能扩展不能削弱；17 节点相关断言不变；不许为了通过而改断言 | §6 把 L6 错写成「gv.yaml 省略 forwards」 | **未闭环**（方案全文没有承诺） | R-L2 |
| **L7** | `set_debian_headless`、`create_vm` 白名单、`/headless` 路由的占用检查 | §6 把 L7 错写成「阻塞 reveal-vnc-password」 | **未明确**：v2 实际上把 headless 改成了每次启动时传入的参数，不再持久化，L7 可能因此不再适用，但方案没有写明这一点 | R-L1 |

---

## 2. 剩余问题（分级）

### 阻断（Blocking）

#### R-B1【G07】「共享目录协同」模式下，没有任何受支持的机制能让用户代码在无头 VM 里运行；端到端用例是模拟出来的

**证据**
- 客机账户 `golduser` 由 `useradd -m -s /bin/bash golduser` 创建（`debian_builder.py:1236`），全仓没有 sudo 或 NOPASSWD 配置。launcher 的说明也写明「golduser's login password is NEVER set」（`debian_launcher.py:377`）。所以用户在桌面模式下**不能安装系统级服务**。
- 用户级的自启动入口，包括 `~/.profile`（`su -` 是登录 shell）、XDG autostart 和 systemd 用户会话，都依赖引导脚本里的 `su - golduser -c '...'` 桌面会话块（`debian_launcher.py:598-776`）。v2 §4.2-2 明确说无头模式会「跳过所有 Xtigervnc/openbox/fcitx5/chromium/claude-desktop … 启动步骤」，只执行挂载和 Mihomo。也就是说，无头模式下没有任何以 golduser 身份运行的进程。
- 镜像里也没有启用 linger 或 cron（`debian_builder.py` 中没有相关配置）。
- 因此 §4.1 文案里的「请在桌面模式下提前配置好客机自启服务/脚本，启动后通过 `/mnt/shared/<共享名>` 交换任务」**在产品里无法实现**。无头 VM 实际只会运行 Mihomo，并挂载一个没有任何进程读写的共享目录。
- §5.2-G07-3 的端到端用例是「模拟客机预置脚本读取并写回结果文件」。被模拟的这段脚本在产品中并不存在，所以用例验证不了首轮 B1 第 3 点要求的「从宿主机投递任务并取回结果」。
- 命名「纯 CLI 无桌面运行」会让用户以为有命令行可用，可方案又写明无法登录交互，两者矛盾。

**修订要求**（建议采用最小新增攻击面的写法）
1. 定义**一个固定的客机本地钩子**。例如无头模式下，root 在引导脚本末尾执行：`runuser -u golduser -- /home/golduser/.config/gold-headless/autostart`。执行条件：文件存在；`lstat` 确认是普通文件、不是符号链接；属主是 golduser；不允许组或其他人写；按需带上 protected 模式的代理环境变量。输出写到 `~/.local/state/gold-headless/*.log`（**不写串口**，避免洪泛或伪造 marker）。
   - 钩子**位于客机自己的磁盘**，只能由 golduser 在桌面模式下创建，以 golduser 权限运行。golduser 在桌面模式下本来就能运行任意程序，所以权限没有提升。
   - **不从 `/mnt/shared` 读取或执行任何文件**。如果用户自己的脚本去读共享目录，那是用户自己的选择，文案要说明这一点。
   - 要写明：启动超时以后不重启、不重试；串口只输出一个固定的 `GVM_HEADLESS_HOOK=<started|absent|rejected>`，不带任何路径或内容。
2. 把功能改成如实的名称，例如「无桌面后台运行（不可交互）」，去掉「纯 CLI」字样。启动确认文案要写明「只会运行你在桌面模式下放到 `~/.config/gold-headless/autostart` 的脚本」。
3. 端到端用例改成验证**真实路径**，至少包括：
   - (a) 对引导脚本字符串断言：无头模式下包含钩子调用，含 `lstat`/属主/权限检查，以 golduser 运行，不引用 `/mnt/shared`；
   - (b) 在可用的 CI 或手工验收中，用真实母镜像：在桌面模式下写好钩子 → 以无头模式启动 → 宿主机向共享目录投递文件 → 钩子把结果写回共享目录 → 宿主机读到结果 → 正常关机。
4. 如果决定本期**不提供**任何钩子，就要把 G07 降级成「无桌面低功耗待机（仅网络与共享目录挂载，不运行用户任务）」，并删掉 §0 和 §4.1 里所有「后台自动化任务」的表述。

### 高危（High）

#### R-H1【G01 / H1】`type` 闭集与源码 `SUPPORTED_TYPES` 相悖，还改成了小写匹配

**证据（已实测）**：`vpn_config.SUPPORTED_TYPES == ('anytls','http','hysteria2','socks5','ss','trojan','tuic','vless')`（`vpn_config.py:22-25`）。v2 §1.2 有三处与之不符：
- `KNOWN_SUPPORTED_TYPES` **多了** `shadowsocks`。源码不支持它，`_OPTIONS` 里也没有这个键，按 v2 实现会触发 `KeyError`，或者扩大可接受的输入范围；
- **漏了** `http`、`socks5`。这两者在源码中可以作为链式出口，现在却被列进了 `KNOWN_UNSUPPORTED_TYPES`；
- 「**小写后**属于……」与首轮要求的「精确匹配、区分大小写」相反。现有测试 `tests/test_vpn_config.py:146-149` 断言 `'TUIC'` 非法；按 v2，inspect 会把 `TUIC` 显示成 `tuic` 并判为支持，validate 却会拒绝，两者结论不一致。

如果 Phase 1 第 1 步「`type` 为受支持闭集枚举」直接用 `KNOWN_SUPPORTED_TYPES` 实现，就会**破坏现有的 socks5/http 链式出口功能**，等价性不变式随之失效。

**修订要求**
1. 规定 `KNOWN_SUPPORTED_TYPES = frozenset(SUPPORTED_TYPES)`，由代码派生，禁止手写。`KNOWN_UNSUPPORTED_TYPES` 不能和它有交集，并加一条断言测试。
2. 输出值只能是集合中的常量，并且**精确匹配**。`TUIC`、`VMess` 一律返回 `null` 并附 `unsupported_proxy_type`。
3. 规定 `supported` 的语义：`supported = type in SUPPORTED_TYPES`。另外为 `http`、`socks5` 补一个「只能作为链式出口」的说明码，避免用户把它们单独勾选后才在 validate 阶段失败。
4. 补齐首轮 H1 第 3 点的反向用例：`type` 分别为 `"sk-PRIVATE..."`、`"<img onerror>"`、4096 字节字符串时，响应和 DOM 中都不能出现原值。

#### R-H2【G01 / H2】Phase 1 静态清单与源码不符，并且新增了「重名一律报错」，违反逐字节等价不变式

**证据（已实测 `_OPTIONS` 和 `SUPPORTED_SS_CIPHERS`）**
- **列出了源码不支持的特性**，§1.4 第 4 步写到：
  - ss 的「AEAD / 2022-blake3 系列、2022 base64 长度检查、`udp-over-tcp`/`plugin`」：源码只允许 3 种 AEAD（`vpn_config.py:26`），`ss` 的选项只有 `cipher`、`password`（`:376`）；
  - vless/trojan 的「`tcp`/`ws`/`grpc` 及 `ws-opts`/`grpc-opts`」：源码只允许 tcp（`:580-582`）；
  - hysteria2 的 `ports`/`mport`、tuic 的 `version`、`fingerprint`、anytls 的 `tls`：`_OPTIONS` 里都没有。
  
  照这份清单「前移」，等于在没有安全评审的情况下扩大了协议面，或者让实施者误以为需要新增这些特性。
- **漏列了真实存在的静态检查**：
  - `port == 53` 拒绝（`:298-299`）；
  - `disable-sni` 拒绝（`:342-343`）；
  - `servername` 默认取 `default_name` 后做主机名或公网 IP 校验（`:344-346`）；
  - tuic 的 `request-timeout`、`heartbeat-interval`、`max-udp-relay-packet-size` 整数范围（`:574-579`）；
  - Reality 公钥 base64 解码与 32 字节校验（`:599-608`）；
  - hysteria2 的 `salamander`（`:616-619`）；
  - `_chain_only_static`（`:384` 起）。
- **必须留在第二阶段的检查没有点名**：`root_addrs & chained_addrs` 端点冲突检查（`:741-742`）依赖解析后的地址，不能前移。v2 只写了第二阶段负责「`_endpoint` + `default_name` 组装」。
- **新增的拒绝规则**：§1.4 第 5 步写「全集内重复 `name` 报错」。源码现在只在 `dialer-proxy` **指向**重名目标时才拒绝（`:476-491`，`name_counts` 只用于判断 dp 目标），没有被引用的重名节点照样通过。按 v2 实现，所有包含重名节点的 v1.7.17 合法订阅都会被拒绝，与 §1.4 末尾的「逐字节完全一致」不变式直接冲突。机场订阅里重名并不少见。

**修订要求**
1. 按 `_plan_chain`、`_node`、`_tls`、`_chain_only_static`、`_anytls_static` 的**现行代码**逐行列出静态检查和迁移顺序（可以附函数和行号）。删除所有源码不支持的特性。明确写出「**本期不新增任何协议、传输或选项**」。
2. 重名规则恢复为首轮 H3 的语义：只有当 `dialer-proxy` 指向全文件中的重名目标时，才报 `dialer_proxy_duplicate_target`，即使只选中了其中一个也照样报。没有被引用的重名节点继续放行。
3. 等价性回归中加一个夹具：包含未被引用的重名节点的合法 YAML，重构前后的输出必须逐字节一致。

### 中危（Medium）

#### R-M1【G07 / H6】`vnc_port=None` 只写进了 `_offline_policy`，protected 模式的两处策略构造没有覆盖
- §4.2-2 只写了「透传至 `_offline_policy(mac, vnc_port=None if headless else GUEST_VNC_PORT)`」。但 protected 模式下，Windows（`debian_launcher.py:1163-1173`）和 macOS（`:1641` 起）都是**直接**构造 `DebianPacketPolicy(..., vnc_port=GUEST_VNC_PORT, ...)`。照方案实现，最常用的 protected 无头模式仍会放行网关到 5901 的入站管理流。虽然已经去掉了 `forwards:`，网关实际不会发起连接，但 §4.1 承诺的「对所有入站 TCP 零放行」只在 offline 模式下成立。
- **要求**：两端共三处构造点统一走一个工厂函数，例如 `_vm_policy(mac, endpoints, *, offline, host_share_port, headless)`；再补一个测试，在 protected + headless 下断言网关发往 5901 的 SYN 被丢弃。

#### R-M2【G07 / H5】「`/dev/hvc0` 严格 root 只写、golduser 无法伪造」与源码矛盾；nonce 对 golduser 可读
- macOS 桌面会话在 `su - golduser -c '...'` **内部**直接 `echo "GOLD_CLIPBOARD_*" > {serial_dev}`，其中 `serial_dev` 就是 `/dev/hvc0`（`debian_launcher.py:386, 699, 755-759`）。macOS 也没有 Windows 那样的 root 侧转发器（`:778-795` 只在 `qemu-iso-davfs` 下才追加）。所以要么 hvc0 本来就对 golduser 可写，此时 v2 的说法不成立；要么 macOS 的剪贴板 marker 一直写不进去。v2 只写了「不加 chmod 0666」，没有任何把 hvc0 收紧为 root 专用的步骤。
- 引导脚本（内含 `secrets_nonce`）以 `permissions: '0755'` 写到 `/usr/local/bin/gold-start-gui.sh`（`build_seed_iso`，`:817-826`），任何客机用户都能读到 nonce。
- **后果**：伪造 `GVM_SECRETS_CONSUMED` 只会导致**提前擦除**，属于失败即关闭的可用性问题，不会造成泄露。但伪造 `GVM_HEADLESS_READY` 会让就绪状态和 `--self-test` 给出假阳性。
- **要求**：
  - (a) cloud-init 写文件时权限改为 `0700`；
  - (b) virtiofs 一路在脚本开头 `chown root:root /dev/hvc0; chmod 0600 /dev/hvc0`，并按 Windows 的做法补一个 root 侧剪贴板状态转发器；
  - (c) 如果不打算收紧，就在威胁模型里如实写明「hvc0 上的 marker 可被客机普通用户伪造」，并且**不把 `GVM_HEADLESS_READY` 当作自检的可信判据**；
  - (d) 就绪 marker 使用独立的 `ready_nonce`，不要复用秘密回执的 nonce。

#### R-M3【G01 / M1】让 Ruby 端拒绝歧义标量，会改变 macOS 现在接受的输入
- §1.3 的对照表要求 Ruby 端对未加引号的 `yes/no/on/off/y/n`、`0x1F`、`1_000`、`1:30` 报 `yaml_ambiguous_scalar`。现行 macOS 路径下，Psych 会把 `udp: yes` 和 `tls: on` 解析成布尔值，然后通过 `_boolean` 校验。v2 等于**在 macOS 上收紧了可接受的输入**，与 §1.4 的等价不变式冲突，也不在首轮的要求范围内（首轮只要求「两端 code 对照，并写明差异」）。
- **要求**二选一：
  - (a) 写明这是有意的行为变更，加迁移说明和回归测试，并在等价性测试中排除这类输入；
  - (b) 保留 Ruby 端现在接受的行为，在对照表里把这一行标成「仅 Windows 报错，属于已知差异」。

#### R-M4【G01 / M3、H1】manager 层二次白名单、条数上限、固定错误码、载荷落点都没有定义
- 首轮 M3 第 1 点要求 manager 层对 `issues` 二次过滤（code 正则、`node_index` 在 1..128、`key_path` 属于封闭集合、`line` 在 0..65535），并**最多保留 32 条**；首轮 H1 第 2 点也要求在出口处做第二道白名单。v2 §1.6 只写了「挂载脱敏结构化字段」。在 128 节点、每个节点可能报多条错误的情况下，`details` 的大小没有上限。
- `VPNStoreError` 只加了一个通用默认值 `code='vpn_store_error'`。首轮要求的 `yaml_path_invalid`、`yaml_file_unsafe`、`dns_failed`、`store_io_failed` 这些固定 code（不带路径）都没有。
- `selected_indices` 和 `inspect_token` 放在 `submission` 里还是顶层，没有定义。`manager.py:597` 现在要求 `set(payload) == {'submission','allow_resolve'}`；`vpn_config.py:697` 和 `vpn_store.py:591` 都要求严格键集合。inspect 请求体是否就是 `{'submission': {...}}`，也没有写死。
- **要求**：补上 manager 层出口过滤和 32 条上限（超出时设 `issues_truncated: true`）、四个固定错误码，以及三处键集合的修改位置，并配套测试。

#### R-M5【G06 / H4】清理白名单漏掉 Windows qcow2 的 `.part` 和旧版残留；目录名写错
- 现行代码中临时文件的后缀为 `.qcow2.part`（amd64，Windows）或 `.tar.xz.part`，由 `tempfile.mkstemp(prefix='.debian13-', ...)` 生成，形如 `.debian13-<8 位随机>.tar.xz.part`（`debian_builder.py:691-692`）。v2 的正则 `^\.debian13-(?:arm64|amd64)(?:-[a-z0-9_-]+)?\.tar\.xz\.part(?:\.json)?$` 有三处问题：
  - (1) **完全匹配不到 Windows** 的 `.qcow2.part`；
  - (2) 匹配不到旧版 mkstemp 的随机名，而首轮 H4 第 2 点明确要求包含「旧版 `.debian13-*.part`」；
  - (3) §2.2-2 给 amd64 新定的文件名仍然是 `.tar.xz.part`。
- 「永不触碰」名单只写了 `debian13-*.tar.xz`，漏了 Windows 正式镜像 `*.qcow2`。
- 扫描目录写成了 `downloads/`，实际是 `debian/cache`（`debian_artifacts.py:538-539`）。
- **要求**：正则按架构分别给出 `.tar.xz` 和 `.qcow2` 两种后缀，加上旧版随机名的模式 `^\.debian13-[a-z0-9_]{8}\.(?:tar\.xz|qcow2)\.part$`；永不删除名单按 `artifact.filename` 精确列出；目录名改为 `cache_dir(state_dir)`。

#### R-M6【G06 / M7、L5】预检和续传的入口放在 macOS 专用封装上，Windows 没有覆盖
- §2.1-2 和 §2.2-2 都以 `ensure_debian_base_tar` 作为下载入口。这个函数只是 `ensure_debian_base_image(arch='arm64')` 的封装（`debian_builder.py:844-863`）。Windows 构建在 `:1493` 直接调用 `ensure_debian_base_image`。照方案实现，**Windows 用户得不到下载预检和按来源的续传**，而 G06 的动机恰恰就是慢网和满盘。
- 公式里的 `work_disk_peak = 5 GiB` 仍然是拍定的值，没有附首轮 M7 第 2 点要求的两端实测数据。Windows 导入走的是 `apfs_clone_file`，失败时回退到稀疏拷贝（`debian_artifacts.py:1479`），并不是方案写的「`qemu-img convert`」。
- macOS 档位依赖给 `GoldDebianVM` 新增 `--volume-important-bytes` 参数，这需要修改 `GoldDebianVM.swift` 并重新编译签名（`ensure_helper_binary`）。方案范围、回滚策略、测试矩阵都没有列这个文件，也没说明旧 helper 不支持该参数时如何降级（应该退回只用 `statvfs` 判断）。
- **要求**：预检和续传统一放进 `ensure_debian_base_image`（按 `arch` 分支）和 `build_golden_template` 入口；附上实测数据，或者把 5 GiB 声明为「可配置常量，以后用实测值校准」；把 Swift helper 的改动列入范围并说明降级路径。

#### R-M7【G07 / M9】过渡态 `headless` 只记在 `operations[name]` 里，而它很快就会被弹出
- engine 在 `_spawn_launcher` 返回后，会在 `finally` 里弹出 `operations[name]`。实际起作用的预约是 `_spawn_launcher` 写入的 `status_reservation`（`debian_engine.py:1796, 1820-1835, 1850`），而 v2 没有把 `headless` 写进这个预约字典。从 launcher 进程启动到它第一次覆盖 `status.json` 的这段时间里，`state()` 会得出 `headless_effective=False`：UI 显示「桌面还在启动」，`copy-vnc-password` 在 `starting` 状态下也不会被 `headless_mode_no_desktop` 拦截。
- **要求**：`status_reservation` 加上 `'headless': bool(headless)` 和 `'vnc_port': None if headless else vnc_port`；`state()` 的优先级定为 launcher 写入的 status 高于预约 status，`operations` 只作为兜底。

#### R-M8【G01 / H3】§5.2 缺少重名上游的子集测试，与 R-H2 的重名规则修订相互依赖
- 首轮 H3 第 3 点要求测试「全文件两个 `HK`，只选中其中一个，仍然报 `dialer_proxy_duplicate_target`」。v2 §5.2 只写了「引用未选中节点时报 `dialer_proxy_unselected`」。R-H2 第 2 点修订后，必须补上这条测试，同时补「未被引用的重名节点在子集模式下也能通过」的测试。

### 低危（Low）

- **R-L1【文档】§6 响应表把 L 项映射错了**：首轮的 L2 是单遍哈希优化，L5 是文档准确性，L6 是测试契约，L7 是 `set_headless`、`create_vm` 和路由；v2 把它们分别写成了 stale_dirs、过渡态、forwards、reveal 阻断。请按首轮原文逐条重写，并写明：
  - L2 本期不做（可选项）；
  - L7 因为 headless 改为每次启动传参、不持久化，所以不需要 `set_debian_headless`、注册表字段和 `/headless` 路由（需在 §4.3 写明「headless 不持久化」）。
- **R-L2【测试契约 / L6】全文没有承诺保持既有断言不变**。需要补一段明确写出：
  - `tests/test_debian_builder_and_launcher.py:1057-1217`（「`vnc_ready` 之前秘密仍然存在」）只能**扩展**为「收到回执或 `vnc_ready` 之前秘密都存在」，不能删除或弱化；
  - `tests/test_vpn_config.py:140-144`、`:146-149`，以及 `tests/test_vpn_store.py:391-395` 的断言保持不变；
  - 严禁为了让新实现通过而修改这些断言。
- **R-L3【M2】`ALLOWED_ISSUE_KEYPATH_OPTIONS` 是手写的（已实测）**：它比 `_OPTIONS` 的并集多出 `fingerprint`、`grpc-opts`、`mport`、`plugin`、`ports`、`udp-over-tcp`、`version`、`ws-opts`，又少了 `heartbeat-interval`、`idle-session-*`、`max-udp-relay-packet-size`、`request-timeout`、`username`、`reality-opts.public-key`、`reality-opts.short-id`。这不会造成泄露（集合里都是常量），但应改为由 `_OPTIONS` 派生。
- **R-L4【H3 / L3】**：
  - 写明 `selected_indices` 出错时不回显索引值；
  - `inspect_token` 在 `yaml_path + selected_indices` 时应为**必填**；
  - 令牌比对用的 `stat` 必须来自 `_read_yaml_path` 实际读取的同一 fd；
  - 进程重启后令牌失效，返回 `yaml_file_changed`，文案里要说明这一点。
- **R-L5【M1】**：
  - 写明 `Psych::DisallowedClass`（例如日期值）映射为 `yaml_syntax_error` 或独立 code，行号为 `None`；
  - Python 读取 stdout 令牌时限制长度（例如 64 字节）；
  - 行号正则限制在 `(0|[1-9]\d{0,5})`。
- **R-L6【M4】**：
  - 写明本地字典遇到未知 `code` 或 `key_path` 时显示通用文案、不显示原值；
  - 补首轮要求的恶意 `details` 用例：`issues` 里放入 `<script>`、恶意 `code` 和 `key_path` 时，DOM 中不能出现这些内容；
  - 测试文件名改为实际存在的 `tests/test_debian_ui_regressions.js`（v2 写的 `test_debian_ui.js` 并不存在）。`test_safe_yaml.py`、`test_debian_policy.py`、`test_debian_artifacts.py` 都是新文件，需要写明「新增」。
- **R-L7【M5 / M6 / L1】**：
  - `If-Range` 的验证器要取自**重定向之后的最终响应**，排除弱 ETag（`W/`）；
  - `Content-Range` 不接受 `/*`，并校验 `Content-Length == size - offset`，拒绝 `multipart/byteranges`；
  - 416 会先被 `pinned_urlopen` 记一条 `stage='error'` 诊断事件（`debian_artifacts.py:427-445`），要说明是否抑制；
  - 崩溃后 `st_size` 大于检查点时，应 `ftruncate` 到检查点后续传，不要删除；
  - `.part.json` 里的 `expected_sha256` 与 Debian 镜像实际固定的 sha512（`debian_artifacts.py:97`）不一致，应改名为 `expected_digest`；
  - M5 的测试写成首轮那个具体序列：「镜像源过慢 → 官方源中断 → 第二次运行接着官方源的 `.part` 续传」。
- **R-L8【H5】**：桌面模式启用回执后，macOS 的 `vpn_config_file` 和 `vnc_pass_file` 会在 `vnc_ready` 之前被擦除。需要确认 `_cleanup_stage_secrets` 被调用两次时是幂等的，并补一条「先收到回执、后 `vnc_ready`」的测试。
- **R-L9【H6】**：macOS 主循环中「VNC 端口被其他进程占用」的检查（`debian_launcher.py:1890-1907`）在无头模式下也必须跳过，否则宿主机上别的程序占用该端口时，会以 `vnc_port_in_use` 终止一台本不需要 VNC 的 VM。自检超时文案（`:1944`、`:1419`）也要换成无头版本。
- **R-L10【M8】**：`_build_summary_obj` 的签名（`registry_snapshot`、`macos_snapshot`、`proxy_port` 等）与 `diagnostics.py:1253-1272` 实际依赖的输入（`app_version`、`debian_readiness`、`recent_dl_errors`、`entries_truncated`、`budget_exhausted`、`golden_summary`、`include_runtime_logs`）对不上。要写明 summary-only 路径下 `entries_truncated` 和 `budget_exhausted` 如何取值（建议 `None`）。另外 `_check_system_proxy_configured()` 每次调用都会执行，靠 1s TTL 缓存就够了，但要写明。

---

## 3. 对负责人三个重点的直接回答

1. **B1 的选型、安全边界、诚实命名与端到端验收是否闭环**：**没有闭环**。选型（共享目录、零入站端口、零 SSH）和安全边界本身是对的：不执行共享目录文件，策略零放行，去掉 `forwards:`。但这个模式**没有定义用户代码如何运行**，在 golduser 没有 root 的前提下，功能本身不成立。命名「纯 CLI」有误导性，端到端用例是模拟的。修法见 R-B1，新增的攻击面可以控制在「golduser 运行自己放在客机磁盘上的脚本」，不提升权限。
2. **H1–H6 是否无遗漏、是否引入了新的安全回退**：
   - H3、H4、H5 的主体到位；
   - H1、H2 引入了**功能回退**：会破坏 socks5/http 链式出口，并拒绝包含重名节点的合法订阅（R-H1、R-H2）；
   - H6 漏了 protected 模式的策略构造（R-M1）；
   - H5 对串口可伪造性的说法与源码不符（R-M2）。
   
   上面这些都**不构成秘密泄露或围栏放宽**，没有发现安全回退：`vnc_port=None` 只会收紧策略；伪造回执的后果是失败即关闭。
3. **M1–M9 与 L1–L7 是否落地**：M2、M4、M5、M6、M8 基本落地；M1、M3、M7、M9 各剩一个中危缺口（R-M3、R-M4、R-M6、R-M7）。L1、L3、L4 落地；L2、L5、L6、L7 在 v2 响应表里被错误映射，其中 L6 测试契约完全没有承诺（R-L1、R-L2）。

## 4. 下一轮复核需要提交的材料

1. R-B1：无头钩子（或者降级后的定名）的完整设计，以及真实路径的端到端用例。
2. R-H1、R-H2：由源码派生的类型和选项常量；按现行函数和行号列出的 Phase 1/2 迁移清单；重名规则的修订；等价性夹具清单。
3. R-M1、R-M2、R-M7：三处策略构造点的工厂函数；hvc0 收紧方案（或者如实写明的威胁模型）；`status_reservation` 的字段差异。
4. R-M5、R-M6：两端架构的 `.part` 命名表和清理正则；统一后的预检与续传入口。
5. 按首轮原文重写的 §6 响应表（L1–L7），以及测试契约声明（R-L2）。
