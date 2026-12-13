# REVIEW_PLAN_010 v3：底座 P0 体验止血与无头轻量模式 — 针对性终局复核

- **被审方案**：`docs/plans/PLAN_010_p0_ux_headless_hardening.md`（v3.0 修订版）
- **对照基准**：`docs/reviews/REVIEW_PLAN_010_v2_p0_ux_headless_hardening.md`（二审遗留：R-B1、R-H1、R-H2、R-M1–R-M8、R-L1–R-L10）
- **审查案子**：O20261213-06 第 1 轮
- **审查方式**：只读审查。逐条对照现行源码：`vpn_config.py`、`vpn_store.py`、`manager.py`、`debian_artifacts.py`、`debian_builder.py`、`debian_policy.py`、`debian_launcher.py`、`debian_engine.py`、`GoldDebianVM.swift`、`diagnostics.py`。本轮只新增了本报告，没有改动方案文件，也没有改动任何源码或测试。
- **审查局限**：所有结论都来自读代码，没有运行测试套件，也没有在真实客机里执行引导脚本。

---

## 结论：**需修订**（无阻断项；剩余 2 条高危、2 条中危）

v3 在结构上对二审 21 个编号逐一作了回应。其中 R-M1–R-M8、R-L1–R-L10 经源码核对，**已全部闭环或只剩低危细节**。R-B1 的选型、R-H1 的派生枚举也都对了。

终局放行的硬条件是「没有剩余阻断项或高危缺口」，这一条**目前还不满足**：

1. **R-B1 的钩子留下了一个提权缺口（高危，R3-H1）**。方案要求钩子的标准输出写到 `/home/golduser/.local/state/gold-headless/autostart.log`，但没有规定由谁打开这个文件、由谁创建目录。按方案字面最自然的写法是 `runuser -u golduser -- "$HOOK" >>"$LOG" 2>&1 &`，这时重定向由 **root** 打开。`golduser` 在桌面模式下可以先把这个日志路径（或它的任一父目录）换成指向 `/etc/passwd` 等文件的符号链接，root 就会把钩子输出（内容由 golduser 控制）追加进系统文件，形成客机内提权。这与方案「非提权」的承诺相悖，还会让 R-M2 刚建立的「hvc0 仅 root 可写」防伪造边界失效。
2. **R-H2 的 Phase 1 清单还有 3 处与源码不符（高危，R3-H2）**：
   - `udp` 默认值写错了；
   - 链长上限写成了「2 跳」，源码是 4 个节点；
   - `server` 写成接受 IPv6 字面量，源码只接受 IPv4。

   另外还漏列了若干现行检查。按清单实现会改变 v1.7.17 合法输入的输出，或者拒绝合法输入，违反 §1.4 自己写的「完全等价」不变式。这和二审 R-H2 是同一类缺陷。

两处都只需要修改文档措辞和测试条目，不涉及架构调整。修订后可以按 §4 的清单做一次只针对 §1.4 和 §4.1 的快速确认，然后放行。

| 级别 | 本轮数量 | 编号 |
|---|---|---|
| 阻断 Blocking | 0 | — |
| 高危 High | 2 | R3-H1（R-B1 残留）、R3-H2（R-H2 残留） |
| 中危 Medium | 2 | R3-M1（R-B1 路径分量）、R3-M2（R-H1 提示文案） |
| 低危 Low | 7 | R3-L1 – R3-L7 |

---

## 1. 二审遗留逐项闭环核对

状态说明：**闭环** / **基本闭环**（只剩低危细节）/ **部分闭环**（剩余中危及以上）。

| 编号 | 二审要求 | v3 落点 | 源码核对 | 状态 |
|---|---|---|---|---|
| **R-B1** | 客机本地固定钩子、`lstat`/属主/无组他写校验、`runuser`、串口固定标记、诚实命名、真实路径 E2E | §4.1、§5.2-G07-3 | 钩子路径、`! -L/-f/-x`、`(mode & 0o022)==0`、属主 golduser、`runuser -u golduser`（`debian_builder.py:1245` 已证明镜像里有 `runuser`）、只发 `GVM_HEADLESS_HOOK=<started\|absent\|rejected>`、不重试、不执行 `/mnt/shared`、改名「无桌面后台运行（不可交互）」、E2E 分 (a) 脚本断言和 (b) 实机，这些都已到位。但**日志重定向和目录创建由谁执行没有规定**（R3-H1）；**中间路径分量的符号链接**没有覆盖到（R3-M1） | **部分闭环** |
| **R-H1** | 由 `SUPPORTED_TYPES` 派生、不相交断言、精确匹配、`http`/`socks5` 提示码、反向用例 | §1.2、§5.2 | `KNOWN_SUPPORTED_TYPES = frozenset(SUPPORTED_TYPES)` 与 `vpn_config.py:23-25` 一致；`KNOWN_UNSUPPORTED_TYPES` 含 `shadowsocks`，与支持集不相交，合理；精确匹配、不转小写，与 `tests/test_vpn_config.py:146-149` 一致；反向用例齐全。但 `chain_only_proxy_type` 的提示文案把 http/socks5 说成可以当「`dialer-proxy` 上游目标」，与 `_plan_chain:497-500` 相反（R3-M2） | **基本闭环**（剩 1 条中危文案） |
| **R-H2** | 按现行 `_plan_chain`/`_node`/`_tls`/`_chain_only_static`/`_anytls_static` 逐行列清单；不加虚假特性；保留真实检查；重名规则只针对 dp 目标；等价夹具 | §1.4、§1.5、§5.2 | 二审点名的虚假特性（ws/grpc、2022-blake3、plugin、ports、fingerprint 等）**已全部删除**。`port==53`（`:298`）、`disable-sni`（`:343`）、tuic 整数范围（`:575-579`）、Reality 32 字节（`:603-607`）、salamander（`:616-619`）、`root_addrs & chained_addrs` 留在 Phase 2（`:741`）、重名只在 dp 目标计数大于 1 时拒绝（`:490-491`）、未引用重名夹具，**都已到位**。但新出现了 3 处与源码相悖的描述，还漏列了若干现行检查（R3-H2） | **部分闭环** |
| **R-M1** | 三处策略构造统一走工厂；protected+headless 下 5901 SYN 被丢弃的测试 | §4.2-1、§5.2 | 三处构造点 `debian_launcher.py:1019-1031`、`:1163-1173`、`:1641-1649` 都已覆盖。`debian_policy.py:173` 在 `vnc_port is None` 时 `management` 恒为假，`:47` 和 `:54` 的校验也写明要放宽。工厂少传了 `host_ip=HOST_IP`（R3-L4） | **基本闭环** |
| **R-M2** | 种子脚本 `0700`；hvc0 改为 root 0600 并加 root 侧转发；双 nonce | §4.2-2 | `build_seed_iso`（`:822-823`）改为 `0700`；要求移除 `su - golduser` 块内全部 `{serial_dev}` 写入（`:705/757/760/770`）；两个 nonce 互相独立；`_cleanup_stage_secrets` 幂等 | **闭环** |
| **R-M3** | Ruby 不收紧歧义标量，或者明确声明这是行为变更 | §1.3 | 选了方案 (b)：在对照表里标注「仅 Windows 拒绝」 | **闭环** |
| **R-M4** | manager 出口二次过滤、32 条上限、固定 code、三处键集合 | §1.5-1、§1.6-1 | `manager.py:597` 不变；新开 inspect 路由；`vpn_config.py:697` 和 `vpn_store.py:591` 的扩展写法都已写明；`vm` 路径经 `manager.py:600→617` 继续给出单一报错 | **闭环** |
| **R-M5** | 两种架构的 `.part` 正则、旧 mkstemp 残留、正式镜像不删、`cache_dir` | §2.3-3 | 旧格式正则 `[a-z0-9_]{6,16}` 能覆盖 `tempfile.mkstemp(prefix='.debian13-', suffix='.qcow2.part'\|'.tar.xz.part')`（`debian_builder.py:680,692`）生成的 8 位随机名；永不删除名单按 `DEBIAN_13_IMAGE*.filename`（`debian_artifacts.py:84,95`）列出 | **闭环** |
| **R-M6** | 统一入口为 `ensure_debian_base_image` 和 `build_golden_template`；常量可配置；Swift 改动列入范围并说明降级 | §2.1、§5.1 | 入口（`debian_builder.py:636,1808`）正确；5 GiB 已声明为可校准常量。旧 helper 遇到未知参数会走 `default:` 分支并 `exit(2)`（`GoldDebianVM.swift:102-104`），所以「退出非 0 就降级」可行 | **闭环**（实现细节见 R3-L5） |
| **R-M7** | `status_reservation` 写入 `headless`/`vnc_port`；`state()` 优先级 | §4.3-2 | 预约字典位于 `debian_engine.py:1820-1835`，写盘在 `:1850`，与方案一致 | **闭环** |
| **R-M8** | 重名上游子集测试、未引用重名放行测试 | §5.2-G01 | 两条用例都已列出 | **闭环** |
| **R-L1** | §6 响应表按首轮原文重写；L2、L7 的处置 | §6.1、§4.3-1 | 映射正确；L2 暂缓；L7 因 headless 不持久化而不再适用 | **闭环** |
| **R-L2** | 既有测试契约不可削弱 | §5.1 | 三组断言都已写入，并明确禁止弱化 | **闭环** |
| **R-L3** | key_path 白名单由 `_OPTIONS` 派生 | §1.2 | `frozenset().union(*_OPTIONS.values())` 再加上 reality 两个子键 | **闭环** |
| **R-L4** | 不回显索引；token 必填；同一 fd `fstat`；重启后返回 409 | §1.5-2/3 | 四项都已写明 | **闭环** |
| **R-L5** | `DisallowedClass`；stdout 不超过 64 字节；行号正则 | §1.3-1 | 三项都已写明 | **闭环** |
| **R-L6** | 未知 code 显示通用文案；恶意 details 用例；测试文件名；新增标注 | §1.6-2、§5.2 | `tests/test_debian_ui_regressions.js` 存在；`test_safe_yaml.py`、`test_debian_artifacts.py`、`test_debian_policy.py` 确实是新文件 | **闭环**（措辞见 R3-L7） |
| **R-L7** | 最终响应强 ETag；`/*`；Content-Length；multipart；416 抑制诊断；ftruncate；`expected_digest`；M5 序列 | §2.2 | 都已写明；`expected_digest` 与 `hash_algo='sha512'`（`debian_artifacts.py:97`）一致 | **闭环** |
| **R-L8** | 清理幂等；先收回执、后 `vnc_ready` 的测试 | §4.2-2、§5.2 | 两项都已写明 | **闭环** |
| **R-L9** | 跳过 VNC 端口占用检查；无头版自检文案 | §4.2-3 | `debian_launcher.py:1890-1907`、`:1419`、`:1944` 都已点名 | **闭环** |
| **R-L10** | 函数签名与 `diagnostics.py:1253-1272` 对齐；summary-only 取值；TTL | §3 | 签名参数与 `summary_obj` 的输入一一对应；`entries_truncated` 和 `budget_exhausted` 固定为 `None`；1s 缓存覆盖 `_check_system_proxy_configured`（`:664`） | **闭环**（细节见 R3-L6） |

---

## 2. 剩余问题

### 高危（High）

#### R3-H1【G07 / R-B1】钩子日志由 root 写入 golduser 可控的路径，可借符号链接写任意文件，导致客机内提权

**证据**
- §4.1 只写了「通过 `runuser -u golduser -- /home/golduser/.config/gold-headless/autostart` 后台异步启动……标准输出与错误仅写入 `/home/golduser/.local/state/gold-headless/autostart.log`」，**没有规定日志文件由哪个身份打开、`.local/state/gold-headless` 目录由哪个身份创建**。
- 引导脚本整体以 root 运行（cloud-init `runcmd: [bash, /usr/local/bin/gold-start-gui.sh]`，`debian_launcher.py:827`）。按字面实现，`runuser ... >>"$LOG" 2>&1 &` 里的重定向和任何 `mkdir -p` 都由 root 在 golduser 的家目录里执行。现行脚本已经有这种模式：`debian_launcher.py:420-426` 由 root 执行 `mkdir -p /home/golduser/.vnc` 和 `vncpasswd -f > /home/golduser/.vnc/passwd`。
- 整个 `/home/golduser` 都由 golduser 控制。它在桌面模式下可以执行 `ln -s /etc/passwd ~/.local/state/gold-headless/autostart.log`，或者把任一父目录换成符号链接；再让钩子输出一行 `x::0:0::/root:/bin/bash`。下次以无头模式启动时，root 会把这一行追加进 `/etc/passwd`。之后回到桌面模式，用户就能 `su x` 拿到 root。
- 客机 root 本身越不过宿主机的包过滤围栏，但它推翻了方案自己的两项承诺：一是 §4.1 的「非提权身份」，二是 R-M2 的「`/dev/hvc0` 仅 root 可写，golduser 无法伪造 `GVM_HEADLESS_READY`/`GVM_SECRETS_CONSUMED`」。拿到 root 后，这些串口标记都能伪造。

**修订要求**
1. 明确规定：**root 在无头分支里不对 `/home/golduser` 下的任何路径做打开、创建、`chmod`、`chown` 或重定向**，只做只读的 `stat`/`test` 检查。日志目录和日志文件都在**降权之后**创建和打开。参考写法：
   ```sh
   runuser -u golduser -- /usr/bin/setsid -f /bin/sh -c '
     umask 077
     mkdir -p "$HOME/.local/state/gold-headless" || exit 0
     exec >>"$HOME/.local/state/gold-headless/autostart.log" 2>&1 </dev/null
     exec "$HOME/.config/gold-headless/autostart"'
   ```
2. 如果要在 protected 模式下注入代理环境变量，`/run/gold-headless.env` 由 root 用 `install -m 0644 -o root` 写在 root 自己的 `/run` 下，内容只放 `http_proxy` 一类非涉密的值；或者直接用 `runuser ... env http_proxy=...` 传入，不需要这个文件。
3. §5.2-G07-3(a) 补两条断言：
   - 引导脚本里不存在由 root 执行、目标在 `/home/golduser` 下的 `>`/`>>`/`mkdir`/`touch`/`chown`/`chmod`（无头分支）；
   - 日志重定向出现在 `runuser` 的子 shell 内部。
4. §5.2-G07-3(b) 的实机验收补一条反向用例：桌面模式下把 `autostart.log` 换成指向 `/etc/passwd` 的符号链接，以无头模式启动后，`/etc/passwd` 的内容和 mtime 都不变。

#### R3-H2【G01 / R-H2】Phase 1 静态清单仍有 3 处与源码相悖，并漏列若干现行检查

**与源码相悖（按清单实现会改变合法输入的结果）**

| §1.4 原文 | 现行源码 | 后果 |
|---|---|---|
| 第 2 步 `udp = _boolean(raw.get('udp'), 'udp', False)` | `_boolean(raw, key, default)` 的签名本身就不同；**默认值按类型区分**：`CHAIN_ONLY_TYPES` 默认 False，且显式写 True 会被拒绝（`vpn_config.py:454-458`）；加密类型默认 **True**（`:460`） | 所有省略 `udp` 的加密节点都会变成 `udp: False`：`private_json` 改变，ss 少了 udp 传输（`:557-558`），`_guest_policy` 的 `reject_udp` 判断也会改变，UDP 链式上游检查（`:512-522`）会误报。**逐字节等价失效** |
| 第 1 步「禁止自指/成环/**超过 2 跳**」 | `MAX_CHAIN_NODES = 4`，错误文本是 "exceeds maximum length of four nodes"（`:18`、`:509-510`） | 3–4 个节点的合法链会被拒绝 |
| 第 2 步「若为 IPv4/**IPv6** 字面量则同步做公网合法性检查」 | 只接受 IPv4 字面量或主机名。IPv6 会被 `_hostname` 判为非法，报 "public IPv4 address or a valid DNS hostname"（`:300-304`）；围栏也只处理 IPv4 | inspect 会把 IPv6 节点判为合格，而 validate 拒绝，两者结论不一致。这实际上是在暗示新增协议面，违反 §0「本期不新增任何……节点配置项」 |
| 第 3 步 vless「`public-key` **base64url/base64** 解码」 | 只接受 43 个字符的 `[A-Za-z0-9_-]`（标准 base64 的 `+/` 会被拒绝），解码后必须 32 字节、**不能全零**，并且**重新编码后要与原串一致**；`reality-opts` 的键集合必须**恰好是** `{public-key, short-id}`；`short-id` 是 0–8 字节、偶数长度的十六进制（`:600-609`） | 写成「base64」会放宽可接受的输入；漏掉全零和规范编码这两项检查 |

**漏列的现行检查**（应在清单里点名，并写明「原样保留」）：
- `_plan_chain`：
  - `dialer-proxy` 的类型和长度（`:476-477`）；
  - 不能引用保留出站名 `direct/reject/...`（`:478-479`，这是安全相关检查，如果漏掉就可能经由 Mihomo 内置出站绕过节点）；
  - chain-only 节点显式写 `udp: true` 时拒绝（`:456-457`）；
  - VLESS Reality 加 `skip-cert-verify: true` 时拒绝（`:463-466`）；
  - UDP 依赖链的上游不能是 AnyTLS，上游也必须启用 UDP（`:512-522`）。
- `_node`：
  - vless/trojan **必须启用 TLS**（`:583-584`，trojan 默认 True，vless 默认 False，所以 vless 必须显式写 `tls: true`）；
  - hysteria2 `up`/`down` 的范围是 1..100000（`:613-615`）；
  - tuic 两个枚举字段的取值集合（`:567-572`）；
  - vless `flow` 和 `packet-encoding` 的取值（`:588-595`）。
- **低危附带**：§1.4 把「`disable-sni` 拒绝」写在 anytls 下面，但 `disable-sni` 只出现在 tuic 的 `_OPTIONS` 里（`:370`）；对其他类型来说，它会先被当成未知选项拒绝。建议改到 tuic 下面。

**修订要求**
1. 按上表改正 4 处描述。`udp` 一行改为：「`udp = _boolean(raw, 'udp', False)`（chain-only，且不允许为 True）/ `_boolean(raw, 'udp', True)`（加密类型）」。
2. 在清单开头加一句总括：「`_plan_chain` 和 `_node` 中现有的每一条 `_fail` 分支都原样保留，前移时只改变它们的执行时机，不改变判定条件」。再按上面的列表逐条点名。
3. §5.2-G01 的等价夹具补齐：省略 `udp` 的 ss/vless 节点、3 跳和 4 跳链、IPv6 字面量（必须继续被拒绝）、标准 base64 写法的 Reality 公钥（必须继续被拒绝）、`tls` 缺省的 vless（必须继续被拒绝）。

### 中危（Medium）

#### R3-M1【G07 / R-B1】只检查「父目录及目标本身」，没有覆盖到更上层的路径分量，不能保证钩子真的在客机本地盘上
- `/home/golduser/.config` 可以被 golduser 换成指向 `/mnt/shared/<共享名>/...` 的符号链接。这时对 `gold-headless` 和 `autostart` 两级做 `! -L` 都能通过，实际执行的却是共享目录（宿主机可写）里的文件。
- 现行挂载参数（davfs 用 `file_mode=0644`，`debian_launcher.py:457`；virtiofs 下宿主机 uid 一般不等于 golduser 的 uid）大多数时候会让 `-x` 或属主检查失败，但这是**偶然**挡住的，不是设计上的保证。这与 §4.1「必须位于客机本地盘」「严禁执行 `/mnt/shared` 下任何文件」的承诺不符。
- **要求**：
  - 执行前用 `[ "$(realpath -e -- "$HOOK")" = "$HOOK" ]` 确认所有路径分量都不是符号链接；
  - 用 `stat -c %d` 确认钩子文件与 `/home` 在同一个设备上，并且不在 `/mnt` 之下；
  - 检查 `/home/golduser`、`.config`、`gold-headless` 三级目录都属于 golduser 或 root，并且组和其他人都不可写；
  - §5.2(a) 增加对应的字符串断言。
  
  因为执行时已经降权到 golduser，检查与执行之间的 TOCTOU 窗口不构成提权，可以接受，但要在文档里写明。

#### R3-M2【G01 / R-H1】`chain_only_proxy_type` 提示文案与源码语义相反
- §1.2 写的是「仅可作为链式代理出口（**`dialer-proxy` 上游目标**或末跳节点）」。源码的规则正好相反：http/socks5 **必须自己设置** `dialer-proxy`，不能当入口（`vpn_config.py:497-498`），**也不能被别的节点引用为上游**（`:499-500`）。
- 按现在的文案，用户会把 http/socks5 设成其他节点的 `dialer-proxy` 目标，然后在 validate 阶段失败。这正是 R-H1 第 3 点想避免的情况。
- **要求**：文案改为「SOCKS5/HTTP 只能作为链路末跳出口：必须通过 `dialer-proxy` 指定一个加密节点作为上游，不能单独使用，也不能作为其他节点的上游」。判定改用 `raw_type in CHAIN_ONLY_TYPES`，不要手写元组。并补一条用例：http 被其他节点当作 `dialer-proxy` 目标时，inspect 和 validate 都报错。

### 低危（Low）

- **R3-L1【R-B1】钩子进程的存活与时序**：
  - 写明钩子用 `setsid -f` 或 `nohup` 与引导脚本脱离，确保 cloud-init 的 runcmd 结束后钩子不会被回收；
  - protected 模式下，在 Mihomo 存活检查（`debian_launcher.py:410-414`）之后再启动钩子；
  - 写明 `absent`（文件不存在，或父目录不存在）与 `rejected`（存在但校验未通过）的判定边界。
- **R3-L2【R-B1 / 既有问题，不属于本方案引入】**：现行桌面分支的 `debian_launcher.py:420-426` / `:478-482` 由 root 对 `/home/golduser/.vnc` 做 `mkdir`、`chmod 0700` 和 `> passwd` 写入。这些操作都会跟随 golduser 预置的符号链接，可能对任意路径执行 `chmod`，或写入固定内容。无头模式不会走这条分支，所以不阻塞本方案，但建议另开任务，按 R3-H1 的原则修正。
- **R3-L3【R-M2】**：写明引导脚本不得把任何 nonce 输出到 stdout 或 stderr，也不得开启 `set -x`。否则 nonce 会进入可能全局可读的 `/var/log/cloud-init-output.log`，`0700` 的收紧就会被绕过。
- **R3-L4【R-M1】**：§4.2 的 `_vm_policy` 示例少了 `host_ip=HOST_IP`。现在默认值恰好等于 `HOST_IP`（`debian_policy.py:38` 与 `debian_launcher.py:44`），所以行为不变。但 Windows 的两处构造点现在都显式传入了这个参数，工厂也应显式传入，避免两边常量以后对不上。另外，`debian_policy.py:47` 的类型校验要明确写成 `vnc_port is None or (int 且 1..65535 且 != 53)`。
- **R3-L5【R-M6】**：
  - `--volume-important-bytes` 必须在 `parseArgs` 里先单独处理，再进入 `--disk/--efi-vars` 必填校验（`GoldDebianVM.swift:108-111`），并且直接退出、不启动 VM；
  - Python 端按 `^\d{1,20}\n?$` 解析 stdout，并设置超时；
  - 预检只调用已经就位的 helper，不能为了预检而触发 `ensure_helper_binary` 的编译和签名流程。
- **R3-L6【R-L10】**：现行 `_check_dns_fake_ip_suspected` 还受导出函数里的 `deadline` 约束（`diagnostics.py:1265`）。抽出 `_build_summary_obj` 后，要写明 `deadline` 是作为参数传入，还是在 `dns_probe=True` 的分支里由调用方保证。
- **R3-L7【R-L6】**：§5.2-G07 一行把「**新增**」放在了三个文件前面，但 `tests/test_debian_builder_and_launcher.py` 和 `tests/test_debian_engine.py` 都已经存在，只有 `tests/test_debian_policy.py` 是新文件。建议逐个文件标注。

---

## 3. 对负责人三个重点的直接回答

1. **R-B1 是否完备、是否存在提权或共享目录执行漏洞**：
   - 已完备的部分：钩子位置、`! -L/-f/-x`、属主和无组他写校验、`runuser -u golduser`、固定的三态串口标记、不重试、诚实命名「无桌面后台运行（不可交互）」、E2E 分为脚本断言和实机两条路径。
   - **存在一个提权缺口**：日志和目录由 root 写在 golduser 可控的路径上（R3-H1）。
   - **共享目录执行的防护靠的是挂载参数偶然挡住，不是设计上的保证**（R3-M1）。
   
   两处修正后即可闭环。
2. **R-H1 与 R-H2 是否严格对齐现行源码**：
   - R-H1：派生方式、大小写精确匹配、不相交断言、反向用例都已对齐；唯一的问题是提示文案把「出口」写反了（R3-M2）。
   - R-H2：二审点名的虚假协议特性已全部删除；`port==53`、`disable-sni`、tuic 范围、Reality 32B、salamander、未引用重名节点放行、Phase 2 端点冲突检查都已保留。但**新出现了 `udp` 默认值、「2 跳」、IPv6、标准 base64 四处与源码相悖的描述，并漏列了若干现有的 `_fail` 分支**（R3-H2）。
3. **R-M1–R-M8、R-L1–R-L10 是否全部闭环**：**是**。R-M1 和 R-M6 只剩低危实现细节（R3-L4、R3-L5），其余全部闭环；R-L1–R-L10 全部闭环（R3-L6、R3-L7 只是措辞层面的问题）。

**放行结论：需修订。** 不存在阻断项。R3-H1 和 R3-H2 两条高危只需修改文档和测试条目，改完后即可放行。

## 4. 放行前需要补交的材料

1. §4.1：钩子的完整 shell 片段，写明降权后再创建日志和目录、`realpath` 与同设备检查、`setsid`，以及无头分支里 root 不写 `/home/golduser` 的声明（R3-H1、R3-M1、R3-L1）。
2. §5.2-G07-3：(a) 补「root 不写家目录」和「全路径无符号链接」两条断言；(b) 补日志符号链接的反向实机用例。
3. §1.4：改正 `udp`、链长、IPv4、Reality 四处描述；加上「全部现有 `_fail` 分支原样保留」的总括，并逐条点名；§5.2-G01 补等价夹具（R3-H2）。
4. §1.2：修正 `chain_only_proxy_type` 的文案和判定，并补用例（R3-M2）。
