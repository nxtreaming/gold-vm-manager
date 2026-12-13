# REVIEW_PLAN_010 v4：底座 P0 体验止血与无头轻量模式 — 放行确认

> 评审对象：`docs/plans/PLAN_010_p0_ux_headless_hardening.md`（`v3.1`）
> 依据：`REVIEW_PLAN_010_v3_p0_ux_headless_hardening.md` §2 的问题列表与 §4 的放行清单
> 性质：只核对文档，不涉及业务源码（行号引用沿用 v3 评审中已核对过的源码位置）

## 结论：**放行**

R3-H1、R3-H2、R3-M1、R3-M2、R3-L1 – R3-L7 均已在方案中落实，没有剩余的阻断、高危或中危问题。下面另列 2 条**实现提示**，不影响放行，编码时注意即可。

## 1. §4 放行清单逐项确认

| # | 清单项 | 方案位置 | 核对结果 |
|---|---|---|---|
| 1 | §4.1 钩子 shell 片段（R3-H1、R3-M1、R3-L1） | §4.1 第 253–296 行 | **通过**。① 写明无头分支 root 不对 `/home/golduser` 下任何路径做 `>`/`>>`/`mkdir`/`touch`/`chown`/`chmod`，root 只做 `realpath`/`stat`/`test` 这类只读检查；片段里 root 只写 `{serial_dev}`。② `mkdir -p` 和 `exec >>…autostart.log` 都放在 `runuser -u golduser -- /usr/bin/setsid -f /bin/sh -c '…'` 的子 shell 里，并设了 `umask 077`。③ `realpath -e` 的结果必须等于 `$HOOK`（任一路径分量是符号链接都会失败），`stat -Lc '%d'` 要求与 `/home` 同设备，另加 `/mnt/*` 排除。④ `_dir_ok` 检查 `/home/golduser`、`.config`、`gold-headless` 三级目录：不是符号链接，属主是 root 或 golduser，组和其他人不可写。`_file_ok` 检查钩子是普通文件、可执行、属主 golduser、组和其他人不可写。⑤ 用 `setsid -f` 脱离 runcmd；protected 模式下放在 Mihomo 存活检查之后；`absent`/`rejected` 的边界写清楚了。⑥ 写明了 TOCTOU 只发生在降权后的身份里；`/run/gold-headless.env` 由 root 用 `install -m 0644 -o root` 写入，不含密钥 |
| 2 | §5.2-G07-3 正反向断言与日志 symlink 用例 | §5.2 G07 第 3 项 | **通过**。(a) 断言覆盖：root 不写 `/home/golduser`、日志重定向和 `mkdir` 在 `runuser` 子 shell 内、存在 `realpath -e`/`stat -Lc '%d'`/三级目录校验、不自动执行 `/mnt/shared`。(b) 实机用例包含 `autostart.log -> /etc/passwd` 反向场景，要求 `/etc/passwd` 内容和 mtime 都不变 |
| 3 | §1.4 与 §5.2-G01（R3-H2） | §1.4 第 96–124 行；§5.2 G01 第 4、5 项 | **通过**。① 加了总括不变式：`_plan_chain`/`_node` 现有的每条 `_fail` 原样保留，只改变执行时机。② 4 处相悖描述已改正：`udp` 按类型区分默认值（chain-only 默认 False 且不允许 True，加密类型默认 True）；`MAX_CHAIN_NODES = 4`；只接受 IPv4，IPv6 继续拒绝；Reality 公钥为 43 字符 base64url、解码后是非全零 32 字节、重编码后一致，键集合必须恰好是 `{public-key, short-id}`，short-id 规则也已写明。③ 漏列的检查都已点名：`dialer-proxy` 类型与长度、`direct`/`reject` 保留名、chain-only `udp: true`、Reality + `skip-cert-verify`、UDP 链上游不能是 anytls 且上游须启用 UDP、vless/trojan 须启用 TLS、hysteria2 `up`/`down` 范围、tuic 枚举、vless `flow`/`packet-encoding`；`disable-sni` 已移到 tuic 下面。④ 等价夹具已补齐：省略 `udp` 的 ss/vless、3 跳和 4 跳链、IPv6 继续拒绝、`+/` 标准 base64 公钥继续拒绝、缺省 `tls` 的 vless 继续拒绝 |
| 4 | §1.2 `chain_only_proxy_type`（R3-M2） | §1.2 第 63 行；§5.2 G01 第 2 项 | **通过**。判定改用 `raw_type in CHAIN_ONLY_TYPES`；文案改为「只能作为链路末跳出口：必须通过 `dialer-proxy` 指定加密上游，不能单独使用，也不能作为其他节点的上游」，与 `_plan_chain:497-500` 一致。已补用例：`http` 被当作 `dialer-proxy` 目标时，inspect 和 validate 都报错 |

## 2. 低危项确认（R3-L1 – R3-L7）

| 编号 | 落实位置 | 结果 |
|---|---|---|
| R3-L1 | §4.1：`setsid -f`、在 Mihomo 存活检查之后启动、`absent`/`rejected` 边界 | 清零 |
| R3-L2 | §4.1 第 296 行：说明桌面分支 `.vnc` 的旧问题不阻塞本方案（建议另开任务修正） | 清零（作为本方案之外的已知问题登记） |
| R3-L3 | §4.2-2：禁止 `set -x`，nonce 不得输出到 stdout/stderr；§5.2 G07-2 有对应断言 | 清零 |
| R3-L4 | §4.2：工厂显式传入 `host_ip=HOST_IP`，`debian_policy:47` 类型检查已写明 | 清零 |
| R3-L5 | §2.1-3：`GoldDebianVM` 先处理参数、不触发编译、按正则解析 stdout | 清零 |
| R3-L6 | §3：`_build_summary_obj` 接收 `deadline` 参数 | 清零 |
| R3-L7 | §5.2 G07：逐个文件标注新增或既有 | 清零 |

## 3. 实现提示（不阻塞放行）

- **P-1**：`_dir_ok`/`_file_ok` 用到 `$(( 8#$_p ))`，这是 bash 语法，dash（Debian 的 `/bin/sh`）不支持。现在引导脚本通过 `runcmd: [bash, …]` 运行（`debian_launcher.py:827`），所以没有问题。如果以后改成用 `sh` 运行，权限检查会出错，表现是拒跑（返回 `rejected`），不会误放行。建议在 G07-3(a) 顺带断言脚本由 bash 运行。
- **P-2**：子 shell 依赖 `runuser -u` 把 `$HOME` 设为 `/home/golduser`（util-linux 的 runuser 按 su 的语义设置 HOME）。为了不依赖这一点，实现时可以直接写死绝对路径 `/home/golduser/...`。此外，`id -u golduser` 失败时回退到 `1000`，建议改为失败即判 `rejected`。这两点都只影响健壮性，不影响安全边界。

## 4. 放行结论

**放行。** v3 评审的 2 条高危、2 条中危、7 条低危已全部清零，PLAN_010 v3.1 可以进入实现。
