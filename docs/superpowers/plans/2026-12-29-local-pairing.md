# 局域网首次绑定 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Mac 首屏左侧出码、右侧只读本机信息，手机扫一次或在 Mac 输入一次手机校验码，无须传送连接资料。

**Architecture:** 两种互斥的临时入口只产生候选身份。沿用 GA03 固定证书、手机显式批准、签名挑战和独立在线验证。首次登记成功后自动发起在线验证；不改变已绑定设备的解锁或重置逻辑。

**Tech Stack:** SwiftUI、Network、CryptoKit；Android Views、NSD、TLS、Android Keystore。

**Spec:** [GA03 P0](../specs/2026-12-29-ga03-p0.md)

## Global Constraints

仅在同一可信局域网当面配对，60 秒失效。不得把二维码、校验码、IP、发现结果或已有绑定当成批准；不得记录回执密钥或验证码。只用隔离身份和测试数据。Mac 无相机。手机批准登记不授权数据。

### Task 1: 扫码回执

- [x] 在 `macOS/AuthorizationDiagnostics.swift` 添加过期、重放、错地址和篡改回归，用 `./macOS/lab protocol-check` 核对。
- [x] 在 `macOS/PairingQRCode.swift` 和 Android `PairingCode.kt` 实现邀请和一次性回执；回执只用于发起本轮登记。
- [x] 在 `macOS/PairingNetworkInfo.swift` 读取当前接口；在失效、切网和取消时关闭监听。

### Task 2: 备用校验码

- [x] 在 `macOS/PairingCodeBrowser.swift` 和手机端实现临时服务发现与一次性通道校验，拒绝错码、复用与歧义。
- [x] 仅手动切换后展示一个输入框，不将校验码或长期身份放入服务名。

### Task 3: 登记、验证和发布

- [x] 在 `macOS/PhonePairing.swift`、Android `ApprovalView.kt`、`ApprovalServer.kt` 接通已扫描、核对、拒绝、重新登录和独立在线验证。
- [x] 运行双方构建、自检、隔离交互和独立审查，更新使用说明和未测边界。
- [x] 确认设备空闲、签名一致，再按 Android 测试机、Mac 顺序覆盖部署。不代替用户审批。
