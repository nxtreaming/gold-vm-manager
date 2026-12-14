# REVIEW_CODE_007_v2_recheck — PLAN_007 代码复审报告

- 审查任务：`PLAN007-CODE-r2`（隔离客机 `gold-fresh`，Claude Code，快照 `a1761a8cd759b4ae5a76168fbda30dbf6e1728f3`）
- 复审结论：**`PASS_WITH_MINOR`**（0 高危 / 0 中危 / 4 低危，全部已在后续提交中关闭）

## 摘要

- `REVIEW_CODE_007` 中的 1 项高危（H-1）、3 项中危（M-1、M-2、M-3）与 13 项低危（L-1..L-13）均已核实关闭。
- 实机 `windows-2022` CI 额外捕获并修复 `check_system_binary_acl` 对 WinSxS 系统二进制硬链接（`nNumberOfLinks >= 2`）的误拒问题（`2aec817`），80 项 Windows 测试全部通过。
- 复审提出的 4 项低危均已于最终收口提交落实：
  1. `static/addon-bridge.js` 处理 `error_code === 'windows_protocol_unsupported'` 升级提示；
  2. `debian_launcher.py` 按剩余截止时间动态计算单次 `timeout` 上限、按 `/proc/$pid/comm = mount.davfs` 校验再 kill、且最后一次重试/超时后不冗余 `sleep 1`；
  3. `tests/test_windows_addon_bridge.py` 负向 ACL 用例明确断言 `False`、超时用例验证孙进程被 Job Object 回收、`.github/workflows/build-windows.yml` 加入 `test_addon_bridge.py` 并在打包 `python.exe -I -X utf8 -B` 烟测中导入 `addon_bridge` 与运行最小 `entry.py`；
  4. `windows/build_windows_bundle.py` 拒绝 `addon_bridge.py` 的相对导入（`level > 0`）并同时校验本地包目录。
