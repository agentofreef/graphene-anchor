# 方案 A · 双端持续授权 Implementation Plan

历史计划：本文记录首阶段 GA01。当前诊断和工作区均使用 [GA03](../specs/2026-12-29-ga03-p0.md)，磁盘保持 [GA02 格式](../specs/2026-12-28-phone-disk.md)。

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在本机 Android 模拟器上批准、续验、撤销一台 Mac 测试虚拟机的运行权。

**Architecture:** Android 只在前台监听回环，由 ADB 转发到 Mac 回环。Mac 校验固定的手机 TLS 证书和独立的手机签名公钥；手机核对连接、批准指定工作区，并对每轮独立签名。断线或任何验证错误立即撤权，重新连接不得恢复原会话。

**Tech Stack:** Android 36 / Kotlin / AndroidKeyStore，macOS 14+ / Swift / Network.framework / CryptoKit / Virtualization.framework。

**Spec:** [双端工作区 P0](../specs/2026-12-28-workspace-export-design.md)，按用户确认的方案 A 修订旧版模拟时序。

## Global Constraints

- 从第一轮开始每 2 秒挑战，每轮从计划发起时起限 1 秒，首次失败立即作废，不能补发或自动重连。500 ms 是冻结优化目标，超过 10 秒是缺陷，不是授权宽限期。
- 仅测试运行权，不授予读文件或导出权，不改既有磁盘格式，不使用用户工作区做实验。Mac 只固定公有信息，不能签发授权。模拟器不是独立硬件信任根。

## 互操作约定 v1

1. Android 包名 `local.grapheneanchor.phone`，在 `127.0.0.1:39443` 提供 TLS 1.3。`files/phone.pin` 为 97 字节二进制：TLS 叶证书 DER 的 SHA-256（32）与独立 P-256 验签公钥 X9.63 未压缩点（65）。首次显式配对，拒绝静默覆盖。Mac 固定文件位于 `GrapheneAnchorLab/phone.pin`。每次授权新建连接，不使用早期数据。
2. 握手后两端各自取 `EXPORTER-Channel-Binding`（RFC 9266，无上下文，32 字节）。以下全部消息仅在 TLS 内传输。Mac 发固定 133 字节头：ASCII `GA01`、运行权限字节 `01`、验签公钥 SHA-256、工作区标识摘要、随机会话 ID、通道绑定，各摘要及 ID 均为 32 字节。双方显示头的 SHA-256 前 4 字节大写十六进制供核对。手机用户核对后点击允许，回单字节 `01` 表示准备好，不是授权。人工审批限 60 秒。
3. 首轮立即开始。Mac 发 173 字节挑战：完整头、从 1 逐次加一的大端 8 字节序号、32 字节全新随机数。手机校验头、序号、授权和解锁状态，响应为原挑战、允许字节 `01`、单字节 DER 签名长度、签名。`SHA256withECDSA` 签署前 174 字节。Mac 仅接受完整匹配当前未消费挑战、状态、期限和公钥的响应。拒绝、撤销、锁屏、错序、格式异常或超时均关闭连接。与新会话隔离的迟到回调不得修改新状态。

### Task 1: Android 审批端与开发配对

- [x] 在 `android/` 构建调试应用，验证未审批、屏幕关闭、重复序号均不得签名。使用独立模拟器和调试脚本 `android/lab`，部署并只复制公开配对材料。
- [x] 用 `adb` 检查首次启动、审批、撤销；核验第二次配对不会更换信任对象。

### Task 2: Mac 的持续验签与冻结

- [x] 在 `macOS/PhoneAuthorization.swift` 和 `macOS/PhoneProtocol.swift` 实现固定证书、挑战和严格时限；用隔离的 Swift 验证程序覆盖错序、错误签名、过期、跨连接响应及重复应答。
- [x] 接入 `macOS/Desktop.swift`、`macOS/Workspace.swift`、`macOS/Manager.swift`；验证初次启动和恢复均不沿用旧证明；`macOS/Probe.swift` 的模拟故障只供独立测试。

### Task 3: 双端联调与交付

- [x] 执行 `./macOS/lab app`，在隔离目录联调真实 TLS、连续验签、断连和新会话；对照 `macOS/README.md` 记录实测范围和无法证明的边界。
- [x] 独立检查错误路径和阻断时机，修复后复验。
