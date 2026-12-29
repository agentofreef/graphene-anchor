# GrapheneOS 技术参考与开发约束

> 本文是 GrapheneAnchor 的技术知识索引，也是 AI Coding Agent 的长期参考上下文。先阅读 [项目 README](../README.md) 的 S0 安全基准。本文整理上游公开资料与由项目安全目标推导出的验收要求，不代表已选定架构、已实现功能或通过安全认证。

**资料核对日期：2026-12-28。** GrapheneOS、Android 和 Pixel 固件持续更新；每次涉及安全敏感功能的设计或审查，应重新核对目标设备、系统版本和相应官方文档。本文为整理和分析，不复制上游文档；原文以官方链接为准。

## 0. 如何使用本文（面向人类和 AI Agent）

- **项目约束**：README 的 S0-01（唯一硬件信任根）和 S0-02（强制在线解密）不可因兼容性、效率、测试方便或上游示例的默认行为而弱化。
- **官方事实**：优先使用 GrapheneOS 官方站点、官方源码、Android Developers、AOSP 和 Pixel 官方资料。搜索摘要、论坛回复或第三方项目 README 不能直接证明生产环境的安全能力。
- **项目推论**：本文每项“对 GrapheneAnchor 的要求”均是为了满足 S0 提出的审查要求，不是 GrapheneOS 已经内置的功能。
- **证据状态**：官方文档支持某能力 ≠ 目标机型已通过测试 ≠ GrapheneAnchor 已实现。本文没有实机验证、没有完成安全审计，也不承诺绝对安全。
- **未知和冲突**：记录具体 API、设备、系统版本、官方依据和不确定性。不能验证安全属性时默认拒绝，不得引入软件根密钥、替代设备或离线解密路径作为兼容方案。

### P0 实验与正式版的边界

| 范围 | 能验证什么 | 不能据此宣称什么 |
| --- | --- | --- |
| P0 工作区实验 | 只用可丢弃的测试数据，分别检查登记、在线验证、操作审批和失联后的处理 | 同机模拟器不是独立硬件信任根，冻结不等于内存加密，系统盘整卷审批也不等于逐文件授权。P0 不满足 S0。 |
| 正式版 | 在指定 Pixel 上核实根密钥的硬件保护和设备身份，验证每次新解密时安全机在线、已解锁且请求获准 | 不能以一次配对、启动时批准或原型测试代替持续验证。任何必要条件无法证实时，拒绝操作，不得回退到实验路径。 |

## 1. 优先阅读的 GrapheneOS 官方资料

| 编号 | 官方文档 | 阅读重点 |
| --- | --- | --- |
| G01 | [FAQ](https://grapheneos.org/faq) | 设备支持及期限、磁盘加密、用户空间、剪贴板、设备标识符、默认系统连接 |
| G02 | [Features overview](https://grapheneos.org/features) | 攻击面缩减、漏洞缓解、权限控制、自动重启、内存清理、用户空间和设备验证 |
| G03 | [Usage guide](https://grapheneos.org/usage) | Storage Scopes、Auditor、系统更新、USB-C 控制、兼容性问题 |
| G04 | [Attestation compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide) | 硬件证明、验证启动签名、应用身份和设备绑定 |
| G05 | [Official installation guide](https://grapheneos.org/install/web) | 官方安装、重新锁定 bootloader、关闭 OEM 解锁及验证安装 |
| G06 | [Releases](https://grapheneos.org/releases) | 设备实际支持状态、发布渠道、补丁与版本差异 |
| G07 | [Auditor / Attestation service](https://attestation.app/about) | 硬件证明如何与设备配对、验证启动、版本及回滚检测结合 |

### 1.1 设备、操作系统与可信启动

**官方依据：** G01、G04、G05、G06；补充 [AOSP Verified Boot](https://source.android.com/docs/security/features/verifiedboot) 和 [Pixel 硬件规格](https://support.google.com/pixelphone/answer/7158570)。

- GrapheneOS 官方支持经过筛选的设备，并维护具体设备的系统和固件更新。Pixel 9、Pixel 10 均有正式支持记录；其他代际设备是否达到 GrapheneAnchor 准入条件需要单独判断。
- Verified Boot 关注启动链及受验证的系统内容；其安全意义不同于用户数据加密。
- GrapheneOS 安装文档包含重新锁定 bootloader 和验证安装的步骤。手机屏幕解锁与 bootloader 解锁不是同一概念。

**对 GrapheneAnchor 的要求：** 目标安全机应是用户指定、身份可验证的受支持设备，其 GrapheneOS 安装和启动锁定状态符合项目要求。机型字符串、系统名称、IP、蓝牙名称或 UI 勾选框都不能单独构成设备证明。无需修改操作系统或关闭其安全机制。其他设备即使型号与系统相同，也不能自动继承原安全机的解密权。

**审查重点：** 被替换的 Pixel、未授权但同型号的 Pixel、不同系统签名、启动加载器未锁定或证明无法验证时，均不得自动取得信任。最低版本及允许的补丁窗口应在正式支持策略中另行制定。

### 1.2 硬件密钥库与 StrongBox

**官方依据：** [Android Keystore system](https://developer.android.com/privacy-and-security/keystore)、[KeyGenParameterSpec.Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder)、[KeyInfo](https://developer.android.com/reference/android/security/keystore/KeyInfo)、[Pixel 安全认证](https://support.google.com/pixelphone/answer/11062200)。

- Android Keystore 提供使用受保护密钥的接口。`KeyInfo.getSecurityLevel()`（API 31 起）区分可信执行环境（TEE）与 StrongBox 等安全级别。两者都可以提供硬件保护，但隔离能力不同；设备支持 StrongBox 不代表某把密钥就由它保护。
- 核对 `setIsStrongBoxBacked`、`StrongBoxUnavailableException`、密钥来源（生成或导入）、用途限制及 `isUserAuthenticationRequirementEnforcedBySecureHardware`。实际支持的操作取决于设备、系统和密钥参数。
- 密钥安全级别、密钥材料是否曾在应用进程出现、后续能否被合法调用，是三个独立属性。硬件不可导出不能证明已入侵的应用无法滥用合法密码操作。

**S0-01 硬性要求：** 长期根密钥只能在指定安全机的硬件保护范围内创建和使用，不能先在软件中生成再导入，不得导出、同步、复制或备份。实际保护级别无法验证、未达到已批准的要求或必要操作不可用时，必须拒绝，不能切换到软件根或另一台设备。

**待确认的正式版选型：** StrongBox 是候选要求，不是 README 已指定的唯一实现。正式准入条件须经安全审查并记录目标机型、所需操作和真机证据。未作决定前，不把任何硬件级别视为已获准。一旦要求 StrongBox，缺失或不可用时必须拒绝，不得重试为 TEE 或软件密钥。

**重要区别：** 安全强度不能只按文件加密算法的位数计算。密钥保护、公钥算法、随机数、实现、授权链和终端明文也影响整体安全性。不得将 AES-256 或芯片名称写成系统已达到某个定量安全等级的证据。

### 1.3 设备锁屏、用户认证和在线授权

**官方依据：** [KeyGenParameterSpec.Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder)、[KeyguardManager](https://developer.android.com/reference/android/app/KeyguardManager)、[Biometric authentication](https://developer.android.com/identity/sign-in/biometric-auth)。

| 需要理解的 API/属性 | 为什么重要 |
| --- | --- |
| setUnlockedDeviceRequired | 密钥可用性与设备/用户解锁状态相关 |
| setUserAuthenticationRequired / setUserAuthenticationParameters | 约束密钥使用所需的认证类型、频率或有效期 |
| isDeviceLocked / isDeviceSecure | 区分用户空间当前是否锁定与设备是否设置安全凭据 |
| BiometricPrompt.CryptoObject | 将身份验证与具体密码操作结合的候选方式 |
| UserNotAuthenticatedException / KeyPermanentlyInvalidatedException | 区分认证不足与密钥永久失效 |

设备解锁、认证仍有效、设备在线、客户端已配对、具体资源获准访问，是彼此独立的条件。前两者的 Android API 也不等价：认证可能有有效期，不能只凭历史认证成功断言当前手机已解锁。公开密钥操作不受部分私钥使用限制约束，不应与解密混为一谈。官方 API 文档记录了 Android 12–14 中与 unlocked-device-required 密钥有关的问题，并说明在 Android 15 修复；必须按实际系统版本验证，不能照搬旧示例。

**对 GrapheneAnchor 的要求：** 安全机同时满足 README 的在线、已解锁及对应请求授权要求，才允许新解密。既有授权不能允许锁屏继续解密；失联、锁屏、撤销和过期处理必须覆盖正在进行的长任务。硬件密钥授权不等于业务授权；不能只靠计时器、单个系统回调或客户端自报状态证明 S0-02。中途锁定时已启动的密码操作能否继续，必须在真实设备验证，不作预设。

### 1.4 硬件证明（Attestation）与设备身份

**官方依据：** G04、G07、[Android key attestation](https://developer.android.com/privacy-and-security/security-key-attestation)、[AOSP Key and ID Attestation](https://source.android.com/docs/security/features/keystore/attestation)、[GrapheneOS/Auditor 源码](https://github.com/GrapheneOS/Auditor)。

- 标准 Android 密钥证明可提供签名的密钥及设备属性；GrapheneOS 兼容指南说明如何利用经过验证的系统签名和应用身份进行兼容的验证，而非依赖 Play Integrity。
- Auditor 的公开说明及源码是设备配对与后续身份验证的参考，不是通用远程解密服务，也不代表 GrapheneAnchor 可以直接调用 Auditor 的内部密钥。
- 证明链、可信签发根、撤销状态、随机挑战、密钥身份、系统签名、启动状态及预期补丁信息需要结合对应文档理解。根证书和签名策略可能变化，不应将本次看到的值永久硬编码。

**对 GrapheneAnchor 的要求：** 设备认证应绑定用户最初指定的唯一安全机，而非仅验证“任意一个可信的 Pixel”。考虑设备替换、重放和证书链错误，拒绝未知状态。旧的证明不能证明当前用户已解锁或已经批准当前文件，也不能取代 S0-02 的实时判断。正式方案须说明独立验证者、信任边界及证据来源。

### 1.5 文件加密、用户空间、BFU 与 AFU

**官方依据：** G01 的磁盘加密部分、G02 的用户空间与重启部分；[AOSP File-based encryption](https://source.android.com/docs/security/features/encryption/file-based)。

- GrapheneOS 使用文件系统层的加密机制，不同用户空间具有各自的加密材料。
- Before First Unlock (BFU) 表示重启后尚未首次解锁；After First Unlock (AFU) 表示已经完成首次解锁。AFU 后重新锁屏不等于 BFU。
- 结束次级用户空间会话与普通屏幕锁定的效果不同；设备重启也是独立状态。

**对 GrapheneAnchor 的要求：** 不可把 Android 默认磁盘加密、普通应用私有目录或设备锁屏当作 S0-01 的替代品。日常机持久存储必须符合密文和解密能力分离的约束。锁屏也不一定自动清除全部应用明文。针对 BFU、AFU 后锁屏、次级用户退出、重启和应用进程重建分别验证。

### 1.6 内存、自动重启与应用隔离

**官方依据：** G02 的漏洞缓解、沙盒、自动重启、内存清理和用户空间部分；G03。

GrapheneOS 的内存清理增强、隔离改进及锁定后自动重启属于安全机的纵深防御，不保证已显示的明文能够被撤回，也不保证普通电脑或日常机拥有同等保护。

**对 GrapheneAnchor 的要求：** 检查临时文件、缩略图、预览、日志、崩溃报告、进程内引用、通知及导出副本。不得将垃圾回收或清零函数视为全部 RAM 副本已经清除的证明。安全机重启或进程终止后必须恢复为无既有授权的状态。不得承诺外部手机可以强制重新加密其他操作系统的运行内存。

## 2. 与双机文件队列直接有关的官方资料

| 编号 | 文档 | 对项目的审查问题 |
| --- | --- | --- |
| A01 | [GrapheneOS Network permission、Storage Scopes、Contact Scopes、USB-C 等功能](https://grapheneos.org/features) | 权限拒绝、撤销、设备锁定及用户空间切换时，连接和数据访问如何处理？ |
| A02 | [GrapheneOS Usage guide](https://grapheneos.org/usage) | 是否使用系统允许的最小权限，而非要求 root 或关闭防护？ |
| A03 | [Android local network permission](https://developer.android.com/privacy-and-security/local-network-permission) | 本地发现和传输在目标 SDK 下是否需要新的权限？Android 17 目标 SDK 的行为不能沿用旧版本假设。 |
| A04 | [Android Storage Access Framework](https://developer.android.com/training/data-storage/shared/documents-files) | 能否只访问用户主动选择的数据，避免意外产生明文副本？ |
| A05 | [Receive data from other apps](https://developer.android.com/develop/ui/compose/sharing/receive) / [Send data](https://developer.android.com/training/sharing/send) | 分享入口是否明确由用户触发；临时 URI 权限、文件类型和长度如何校验？ |
| A06 | [Android data transfer background tasks](https://developer.android.com/develop/background-work/background-tasks/data-transfer-options) | 系统调度限制后台工作时，队列状态及断点恢复是否可靠？ |
| A07 | [Android Auto Backup](https://developer.android.com/identity/data/autobackup) | 云备份和设备迁移规则是否排除根密钥、独立解密秘密及明文缓存？单一 manifest 开关不是充分证明。 |
| A08 | [GrapheneOS FAQ：clipboard access](https://grapheneos.org/faq) | 普通后台程序不能假定可读取剪贴板，应优先由用户主动选择内容或分享。 |

**共同要求：** 用户主动加入队列、同步密文和读取/导出明文分别进行判断。获取网络权限或成为配对设备不代表获得解密权。权限被拒绝或网络不可用时，保留合理的传输状态，不得绕过授权。不要把未经确认的全局剪贴板或通讯录采集作为满足首版目标的条件。

## 3. 安全实现的负面验收矩阵（必须保留）

该表不是当前测试结果，而是后续测试设计与代码审查的最低检查项。使用专门的测试密钥、测试设备及无敏感内容的文件，不在真实唯一根密钥上执行破坏性实验。

| 编号 | 条件 / 试验 | 预期 | 参考 |
| --- | --- | --- | --- |
| T01 | 根密钥为软件级、硬件保护无法确认或未达到准入要求（例如要求 StrongBox 却仅有 TEE） | 拒绝，不得生成或使用降级根密钥 | §1.2 |
| T02 | 复制客户端持久存储、数据库、缓存及备份至另一设备；Pixel 离线 | 无独立解密所需秘密，未取得明文的数据不能读取 | §1.2、§1.5、A07 |
| T03 | 已配对且 Pixel 在线但锁屏；或重启尚未首次解锁 | 拒绝新的解密 | §1.3、§1.5 |
| T04 | Pixel 已解锁但请求未经授权，或属于其他文件及操作 | 拒绝，不扩大既有权限 | README S0-02 |
| T05 | 读取大文件过程中安全机锁屏、断连、授权过期或撤销 | 此后不得产生新的未授权解密；检查缓冲和已经显示的数据边界 | §1.3、§1.6 |
| T06 | 同一已授权请求被重放、来自另一设备或资源 ID 被替换 | 拒绝不属于当前有效请求的访问 | §1.4 |
| T07 | 密文、敏感元数据或传输完整性信息被篡改 | 拒绝，不将错误或不完整数据当成成功 | README §3、§5 |
| T08 | 已获得文件 A 的访问能力，尝试访问未授权文件 B | 不应扩大为 B 或整库的解密权 | README S0-01 |
| T09 | 安全机进程重启、用户锁定、次级用户退出或授权服务崩溃 | 不能凭残留会话恢复为无需授权的状态；状态不明时拒绝 | §1.3、§1.5、§1.6 |
| T10 | 测试根密钥永久失效，尝试从备份恢复身份 | 不得从新设备或备用软件根恢复解密；明确处理不可恢复状态 | §1.2、A07 |
| T11 | 传输中断、重复、恢复、重新启动、磁盘空间不足 | 不丢失已确认的队列状态、不误报成功、不发布未验证的对象、不因恢复而授予权限 | README §5、A03、A06 |
| T12 | App 预览、屏幕输出、显式导出、临时文件、通知、崩溃及退出 | 区分合法明文副本与非预期持久化泄漏，不保证收回已获得的明文 | §1.6、README §3 |
| T13 | 电脑加密卷单次解锁后 Pixel 失联，客户端尝试继续本地解密 | 如果可以独立解密，方案不符合严格 S0-02；不得标记通过 | README 场景 B |

**证据要求：** 测试报告记录设备型号、GrapheneOS 发布版本、Android API/目标 SDK、应用提交、密钥安全级别、测试步骤、实际结果以及未测试的边界。模拟器、Mock 认证和单元测试可以验证应用逻辑，但不能证明生产 Pixel 的 StrongBox 或锁屏行为。

## 4. 官方源码与持续验证入口

| 文档 / 源码 | 用途 |
| --- | --- |
| [GrapheneOS Source](https://grapheneos.org/source) | 官方源码仓库索引；定位实际组件和对应分支 |
| [GrapheneOS Build](https://grapheneos.org/build) | 构建、发布与测试；了解 SDK、模拟器与真机的区别 |
| [GrapheneOS organization](https://github.com/GrapheneOS) | 官方仓库；引用实现时记录具体 commit 或 release tag |
| [GrapheneOS Articles](https://grapheneos.org/articles/) | 官方其他技术专题入口 |
| [GrapheneOS Releases](https://grapheneos.org/releases) | 系统更新后复查相关安全假设 |
| [Pixel security certifications](https://support.google.com/pixelphone/answer/11062200) | 查询具体硬件及认证的范围，不视作本应用通过认证 |

## 5. AI Coding Agent 的交付说明模板

任何涉及密钥、权限、设备配对、解密、缓存或授权生命周期的设计与变更，在报告中回答：

1. 要解决的用户需求、涉及的 S0 条款和信任边界是什么？
2. 使用了哪份官方文档、哪一节、哪个系统版本和（如适用）源码提交？依据属于官方事实还是项目推论？
3. 哪些秘密驻留在安全机和客户端？是否允许导出、备份、跨设备恢复或离线使用？是否符合 README？
4. 锁屏、断连、撤销、崩溃、重启、硬件拒绝和密钥不可用时，如何拒绝访问？
5. 矩阵中哪些测试通过、如何验证；哪些仍需真机测试或安全审计？
6. 是否新增了权限、持久化文件、明文副本、外部依赖或网络通信？是否存在未验证的安全主张？

若存在阻碍核心安全属性的未知项，明确标记 **未验证 / 不满足 S0**，不得为了完成任务而隐式弱化约束。

本索引不指定最终加密算法、协议、框架、技术栈或架构，也不要求当前立即实现这些功能。正式技术决策需独立记录，并保留官方依据和对应验收结果。
