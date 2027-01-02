# 双端方案研究：手机只管密钥，Mac 本地读写磁盘

2026-12-29 · 基线 `13e9857` · Apple Silicon，macOS 27.3.1（26C91），macOS SDK 27.3，arm64。本文是可行性研究，不是架构变更或安全认证。

> **后续决策（2026-12-30）**　下文的现有系统盘指 GA02。[GA04 新盘](ga04-security-architecture.md)改由 Mac XPC 进程按页加解密，不采用 APFS 一次解锁。手机可以停止发钥，但无法让受控宿主留存的页版本密钥失效。下列 APFS 和安全隔区实验未验证 GA04，严格 S0 的结论不变。

## 结论

**不建议把现有系统盘改成“手机批准一次 APFS 解锁，Mac 收不到续期就自行锁卷”。** 在任意时刻都可能由攻击者控制 macOS 内核的前提下，未找到 Apple 公开接口能让硬件在手机拒绝或失联后，独立地阻止已解锁卷的下一次读取。保护密钥不被直接导出，和限制谁可以继续使用它，是两个不同的保证。

约束来自 [README 的 S0-01 和 S0-02](../../README.md)：只有指定手机是长期信任根，Mac 不得持有脱离授权可复用的解密能力。**每次新解密均须确认指定手机在线、已解锁且本次请求获准。** 另要求只有这两台设备，不依赖云，手机不传输文件或磁盘块（包括密文）。攻击者已经看到的明文不能追回。判定的关键是：**撤权后，还能否读取此前未交付的内容？** P0 手动开启的限时后台验证允许手机锁屏后继续读写已批准的整卷。这不是离线许可，但仍不满足严格 S0-02。

## 各层分别能保证什么

| 机制 | 有依据的能力 | 缺少的保证 |
|---|---|---|
| 内置存储的 FileVault | Apple 对直连安全隔区的受支持内置存储描述了硬件密钥保护。卷密钥 VEK 加密内容，KEK 封装 VEK，更改口令不必重写整卷。 | 不能把内部 SSD 的保证直接套到第三方虚拟盘文件。未发现可将指定 Android 的签名或倒计时注册为每次磁盘解密的硬件条件。 |
| 独立 APFS 加密卷 / 加密映像 | 凭据可控制解锁；正常卸载或推出成功后，可要求再次解锁。 | 挂载期间的读写不逐次调用解锁方。口令更新不是撤销已经挂载的卷；锁卷请求也可能失败。 |
| Keychain 与访问控制 | 控制读取某个条目或使用某把私钥，可要求本机认证、应用口令或受支持的伴随认证。 | 控制**下一次取钥**，不保证撤销已经交给应用的结果或文件系统已取得的访问权。未找到通用 Android 续期策略。 |
| Secure Enclave | 可执行签名和密钥协商，私钥无需离开安全隔区。本项目已将其用于 [Mac 身份签名](../../macOS/PhonePairing.swift)。 | 常规协商接口向应用返回可派生对称密钥的结果。未找到可由第三方配置、将解封结果仅交给磁盘引擎并由硬件逐次核验手机授权的接口。 |
| 虚拟机暂停 / 保存 | [现有冻结](../../macOS/Workspace.swift)暂停客机并断开视图和网络。Apple 支持对兼容配置保存状态，保存文件的加密与创建它的宿主绑定。 | 暂停不清除内存；保存成功也不改变暂停的虚拟机状态。宿主绑定不等于手机绑定，不能据此证明被攻破的宿主无法访问明文。 |

## 隔离实测

每项只用临时目录、独立测试身份和合成字节。以下是可复核的操作顺序，不对启动卷或工作区执行。先核对映像文件、挂载设备和唯一 APFS 物理存储的归属；不能确认归属就停止。测试口令随机生成，仅通过标准输入提供，不用真实钥匙串条目。没有攻击、提取密钥或读取用户数据。

| 系统与操作 | 观察结果 |
|---|---|
| `diskutil image create blank` 创建 4 GiB RAW 空白映像，挂接后在其容器内用 `diskutil apfs addVolume` 以口令从创建时加密第二个卷。检查加密与锁定标志，用 `unlockVolume` 解锁。 | 初始加密和锁定均为真。解锁后写入 64 KiB 测试数据；等待超过 3 秒，再由同一用户下未提供卷口令的新进程打开、读取、追加 64 KiB 并同步，成功。 |
| 在另一份独立测试卷上通过 `diskutil apfs changePassphrase` 正常更改口令。 | 卷仍挂载、未锁定。原进程读取了改口令前写入的文件。随后另建一个 64 KiB 文件，3.26 秒后新进程读取、追加 64 KiB 并同步成功。显式锁卷后用新口令重新解锁，核对追加后文件长度为 128 KiB。未检查原始 VEK，也未推断其存储位置。 |
| 持有测试文件的打开句柄，调用普通 `diskutil apfs lockVolume`。 | 两次试验均返回非零，卷的 `Locked` 为假。第二次还确认新进程仍能读到测试数据。关闭句柄后再次锁卷，核对 `Locked` 为真且挂载点已卸载。未尝试强制卸载。 |
| 用 `hdiutil create` 创建 AES-256 加密稀疏映像，内部格式化为 APFS。以 `isencrypted` 验证映像加密并挂载。 | 等待超过 3 秒后，另一个同用户进程不再提供口令也可打开、读写并同步测试文件。该项测试的是映像层，不是内置 FileVault。 |
| 通过 Swift CryptoKit 创建两把新的临时 Secure Enclave P-256 协商私钥。只用公开 API 做一次密钥协商与 16 KiB 合成数据的 AES-GCM 往返。 | 成功。应用能使用 `SharedSecret` 派生的 `SymmetricKey`，无需将安全隔区私钥导出。未访问项目身份，未测试 Android 或实际钥匙串条目的策略。 |

**证据边界**：3 秒是观察间隔，不是给 APFS 配置了 2 秒时限。测试没有接入手机，没有模拟内核入侵，也未区分缓存与磁盘物理读取。它证明丢弃解锁进程或不再提供口令，并不会让已挂载的数据自动变得不可访问。不能由此推断内置 FileVault 泄露密钥，或所有程序占用都会使卸载失败。

## 对 GrapheneAnchor 的影响

- [GA03 在线验证](../../macOS/PhoneAuthorization.swift)目前每 2 秒发起一次挑战，响应窗口 1 秒；静默丢包时，正常调度下可能从上一轮发起约 3 秒才发现。它不是每 2 秒轮换磁盘密钥，也不是被攻破的内核必须服从的硬件计时器。
- [GA02 系统盘](../../macOS/PhoneStorage.swift)由 [手机端](../../android/app/src/main/java/local/grapheneanchor/phone/BlockProtocol.kt)实际处理磁盘块；[独立保护库](../../android/app/src/main/java/local/grapheneanchor/phone/VaultRequest.kt)也处理文件内容。二者均不满足“手机只传密钥材料”，但不能为提速直接把卷密钥交给 Mac。只轮换 KEK 不能让已交付的 DEK 失效；缩小到文件或页只能缩小单次暴露范围。
- [T05、T13](../grapheneos-technical-reference.md) 是替换方案的否决条件：应由不受 macOS 控制的执行方强制停止新的解密，而非依赖 Mac 报告已锁定。单次解锁加宿主定时器方案不能据此通过。T01–T04、T06、T08–T10、T12 及真实断网、换机、重启、旧快照和硬件保护均未在本次整体方案中验收。
- 如果继续研究，优先要求候选方案证明：手机独占根密钥、宿主不能保存或重放本地解密能力、已挂载且文件打开时外部撤权仍有效、锁屏例外不会扩大资源范围、断连和重启不能重建旧授权。做不到就保留现有 P0 限制，不迁移原盘。性能研究可先分别计量控制流量和块读写流量，不采集内容；公开安装素材与私有写入的分离须另行论证，不能假定已安装的系统盘都是公开内容。
- 本次无应用、权限、持久化格式或通信协议变化；不增加服务、备份、恢复通道或第三台设备。试验文件与临时挂载已清理，未运行真实虚拟机的保存与恢复，未测试 Pixel 或 Android 测试机。独立文档复核覆盖存储、访问控制、结论和证据范围。未进行外部安全审计。

## 依据

- Apple Platform Security：[Volume encryption with FileVault in macOS](https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web)，[Data Protection classes](https://support.apple.com/guide/security/data-protection-classes-secb010e978a/web)，[The Secure Enclave — AES Engine](https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web)。
- Apple Disk Utility：[Create a secure disk image](https://support.apple.com/guide/disk-utility/create-a-disk-image-dskutl11888/mac)。系统本机 `diskutil(8)` 的 `apfs addVolume`、`unlockVolume`、`changePassphrase`、`lockVolume` 和 `hdiutil(1)` 的 `attach`、`detach`。Context7 未检索到匹配的系统命令手册，命令语义以本机手册和实际返回状态核对。
- Apple Developer：[SecAccessControlCreateFlags](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags)，[LACompanionType](https://developer.apple.com/documentation/localauthentication/lacompaniontype)，[SecureEnclave](https://developer.apple.com/documentation/cryptokit/secureenclave)，[SharedSecret](https://developer.apple.com/documentation/cryptokit/sharedsecret)。
- Apple Virtualization：[VZVirtualMachine](https://developer.apple.com/documentation/virtualization/vzvirtualmachine)，本机 SDK 27.3 `Virtualization.framework/Headers/VZVirtualMachine.h` 的 `saveMachineStateToURL:completionHandler:`（第 332 行）。第 325 行注明保存成功后状态不变；第 327 行对 `saveFileURL` 注明：“Each file is protected by an encryption key that is tied to the host on which it is created.” 这不是对运行中 RAM 的加密承诺。
