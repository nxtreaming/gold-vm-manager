# REVIEW_PLAN_013_v3 · 针对性复审

**结论：REVISE_REQUIRED，暂不放行编码。**

审查对象为 [PLAN_013 v1.2](docs/plans/PLAN_013_debian_inplace_claude_upgrade.md)，依据 [REVIEW_PLAN_013_v2](docs/reviews/REVIEW_PLAN_013_v2.md) 第 4–6 节，当前 HEAD 为 `966bdd6`。

## 1. 阻断项复审

| 编号 | 结论 | 剩余实质性问题 |
|---|---|---|
| P0-02 | 🔴 未闭环 | §3.3 Windows 替换后回读不能证明断电持久化。§3.5 回滚和删除快照前仍需明确复核原盘及快照身份。 |
| P0-03 | 🔴 未闭环 | §5.3 允许 `all` 目标下 Desktop 更新成功、CLI 被跳过仍判定 `ok`。提交谓词必须排除此组合。 |
| P0-04 | 🔴 未闭环 | §2.2 依赖回退复制既有 Debian 源，未明确拒绝 `Trusted: yes` 等信任覆盖配置。 |
| P1-04 | 🟢 通过 | `\|` 分隔协议消除了 Debian epoch 歧义，终态后截断和重复结果已有否决机制。 |
| P1-10 | 🔴 未闭环 | §4.1 客机预算未充分扣除启动耗时及正常关机预留，慢启动时可能超过宿主截止时间。 |
| P1-11 | 🔴 未闭环 | §5.2 短时探锁未明确覆盖预约写入全过程，仍存在两个控制器同时通过检查后相互覆盖的窗口。 |

### 关键反例

按方案 §4.1 参数使用 Python 实际复算：

- 慢启动时客机执行截止趋近 `120 + (600 - 90) = 630s`。
- 宿主机关机预留后的业务截止为 `600 - 60 = 540s`。

因此当前客机预算并不保守。

Windows 持久化问题另经 `platform_compat.py:860–886` 核对，`sync_directory()` 在 Windows 仍为空操作。参考 [Microsoft 文件缓存说明](https://learn.microsoft.com/en-us/windows/win32/fileio/file-caching) 及 [Debian APT 信任配置说明](https://manpages.debian.org/trixie/apt/sources.list.5.en.html)。

## 2. P2 与验收矩阵

- **P2-01** 随 P0-03 一并修正。
- **P2-02/03** 基本落实，`cleanup_rollback` 应提示已经回滚、仅待清理。
- **P2-04** 缓存挂载点已覆盖，空间增长阈值留待实测。
- **P2-05** 通过。
- **T-16 至 T-25** 均已纳入方案。T-05 与 T-12 的缺失文件处理矛盾已消除。建议补充上述阻断项对应的反例测试。

## 3. 最终裁定

**REVISE_REQUIRED**

建议仅针对剩余阻断点进行增量修订，无需重新设计整体架构。本次为静态设计复审，未执行实机故障注入。

---

**保存状态：** 当前工作区只读，自动审批拒绝了报告写入及补丁操作，返回 `approval request failed`。已确认 `docs/reviews/REVIEW_PLAN_013_v3.md` 仍为空文件，以上为完整复审报告正文。