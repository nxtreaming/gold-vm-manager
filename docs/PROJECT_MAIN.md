# 项目总览：Gold VM Manager

## 背景与目标
在 Apple Silicon Mac（及 Windows x64）上为 AI 编程与桌面工具提供开箱即用的轻量级隔离虚拟机（Debian 13 桌面与受保护 macOS 虚拟机），通过每机独立代理节点、断网防泄漏保护与默认只读共享目录，把客机环境与宿主机真实工作区彻底隔离开。

## 已实现
1. [PLAN_009] 显式授权的 `skip-cert-verify: true` 节点支持与兼容性修复（v1.7.17）
2. [PLAN_006] AnyTLS 代理协议支持与样例模板更新（v1.7.16）
3. [PLAN_005] 真实用户端到端测试缺陷修复与跨平台稳定性加固（v1.7.15）
4. [PLAN_004] Debian 国内镜像加速、HTTP Range 安全断点续传与零信任 APT 缓存（v1.7.14）
5. [PLAN_003] 宿主机一键导出脱敏诊断日志包（v1.7.13）
6. [PLAN_002] Clash/Mihomo 链式代理（`dialer-proxy`）、手动粘贴 YAML 与表单节点录入（v1.7.12）
7. [PLAN_001] macOS + Windows 双平台管理器、Debian 13 桌面（Fcitx 5 中文输入与双向剪贴板）、TigerVNC 单窗口管理与只读目录共享

## 当前开发中
1. [PLAN_008] 降低新手代理 YAML 配置门槛（节点选择/转换与客户端内置模板下载体验优化）

## 计划中
1. [PLAN_010] 无头模式与 P0 交互体验持续打磨（状态反馈与日常操作精简）
2. 持续完善 macOS / Windows 跨平台客户端安装升级体验与自动化回归测试
