# 工作区 USB 直通与开发签名

仅限 P0 隔离测试。外设默认留在 Mac。只有能确认是非存储设备的当前实例，才可在「文件与 USB → 选择设备」申请接入虚拟机。每台单独在原手机上批准，重新插拔后重新审批。存储、PTP / MTP 和含这些接口的复合设备走文件入口逐批审批。身份、配置或授权不明时拒绝直通。开发签名不授予手机权限，也不改变密钥、明文或 S0 边界。

## 先查正在使用的版本

从仓库根目录检查默认包，或传入要检查的应用路径。

```sh
./macOS/lab usb-status
./macOS/lab usb-status "/path/to/GrapheneAnchor Lab.app"
```

省略路径时检查 `macOS/GrapheneAnchor Lab.app`。普通 `lab app` 使用本机临时签名，预期缺少 Claim USB Accessory 和内嵌描述文件。检查失败返回非零值。此时文件互传仍可独立使用。重新插拔、重新绑定手机或开启沙盒的 USB 开关都不会补齐签名。

| 提示 | 处理 |
| --- | --- |
| 需要 macOS 27 | 在 macOS 27 或更高版本的 Mac 上使用。主程序部署目标仍为 macOS 14。 |
| 缺少 SDK 支持 | 用含 AccessoryAccess 和 VZUSBPassthroughDevice 的 macOS 27 或更新 SDK 构建。 |
| 缺少 Claim USB Accessory | 按下文核对描述文件和开发签名，检查生成的新包。 |
| macOS 未能启动外设监听 | 从程序坞可见的主应用重试，仍失败则核对该包的签名和描述文件。监听失败不证明手机拒绝或设备已连接。 |

## 取得匹配的签名材料

1. 由有权限的团队成员核对现有显式 App ID `local.grapheneanchor.GrapheneAnchorLab`。在 Xcode 的 Signing & Capabilities 中选 **Claim USB Accessory**，或在对应 App ID 配置此能力。项目使用脚本构建，仅修改其他 Xcode target 的设置不会改变本应用。不要为适配现有证书改包名。
2. 需要 **Mac App Development** 描述文件，明确允许布尔值 `com.apple.developer.accessory-access.usb = true`，且列出这台 Mac 的 **Provisioning UDID** 和有效的 **Apple Development** 证书。配对私钥留在本机钥匙串，不放入描述文件。工具要求仅一个匹配的本机身份。变更能力后应重新生成描述文件。Developer ID 分发、商店签名及通配 App ID 均不在此开发路径内。
3. 本机 Xcode 27.3 的能力目录将 `ACCESSORY_ACCESS_USB` 列为公开、默认关闭，列出 Apple Developer Program 和 Apple Developer Enterprise Program 团队。Apple 的权限页说明如何添加能力，未列出单独的特殊审批步骤。具体团队能否启用及签发，以实际 App ID 和 Apple 签发的描述文件为准。

```sh
profile="/path/to/development.provisionprofile"
xcrun swift macOS/Tools/USBSigning.swift check "$profile"
./macOS/lab usb-app "$profile"
# 将下方路径替换为 usb-app 最后一行输出的新包路径
./macOS/lab usb-status "macOS/.build/usb.XXXXXXXX/GrapheneAnchor Lab.app"
```

默认包检查失败时仍可单独检查候选描述文件。每次成功构建产生单独的 `macOS/.build/usb.XXXXXXXX/GrapheneAnchor Lab.app`，不覆盖或启动已有应用。请勿提交或分享描述文件、构建包、身份或设备标识。预检只报告摘要，不办理登记、修改团队或访问开发者门户。

## 构建与校验

- `usb-status [APP]` 在下载、构建和发布分支前直接转交 `xcrun swift "$here/Tools/USBSigning.swift" status` 及可选路径，保留退出状态。仅诊断本地开发包。离线构建需预先备好 `macOS/.build/InstallationTool.entitlements`，否则现有构建脚本会尝试下载 Apple 样例。
- `usb-app PROFILE` 只走 GUI 主应用配置，不写入 `GrapheneAnchorLabCLI`。保留 Apple 样例与 XPC 权限摘要校验。主应用基础权限加入网络客户端、服务端后，调用 `USBSigning.swift prepare PROFILE BASE_PLIST NEW_DIR`。在私有暂存区新建目录，写入 `signer.plist`、`host.entitlements` 和原始描述文件。
- 仅在预检成功后消费输出。关闭命令跟踪，不打印签名材料。用 `signer.plist` 中的同一个 `identity` 和 `--options runtime` 从内向外分别签客机工具、两个 XPC 和主应用。仅限本机开发，使用 `--timestamp=none`。GuestTransfer 仍无权限，XPC 仍只有沙盒和网络客户端。分别签完再将其 CDHash 绑定入主应用 Info.plist。两个加解密服务分别校验 GrapheneAnchorCryptoHash 和 GrapheneAnchorCrypto2Hash，详见[双机并行](../security/parallel-workspaces.md)。禁止递归签名。
- 仅主应用增加 `Contents/embedded.provisionprofile`，签名前从 `$stage/usb` 原样复制。主应用仅在原三项权限上增加 USB、`com.apple.application-identifier` 和 `com.apple.developer.team-identifier`。不得照抄整个描述文件的授权列表或启用调试权限。
- 仅此模式扩展精确文件清单，逐字节核对内嵌描述文件。每个签名都在原有要求上追加 `signer.plist` 中的 `requirement`，检查 Apple 签发链、证书和团队。保留 `codesign --verify --deep --strict`、精确权限、运行时标志 `0x10000(runtime)`、Info.plist 和散列校验。临时签名路径的检查保持原样。隔离普通缓存与发布路径，失败清理本次暂存，拒绝降级重试。

预检使用系统 Security 框架离线检查 CMS 签名和签发链，核对描述文件中的平台、日期、团队、App ID、权限、本机和证书。SHA-1 仅用作 `codesign` 的证书选择标识。描述文件的 plist 视图供预检使用。系统以签名的 DER 内容判定实际授权。离线预检不能证明实时撤销状态、应用能启动、外设可独占或手机已批准。

## 验证范围

`./macOS/Tests/WorkspaceUSB/run` 用合成描述符、签名字段和模拟连接覆盖设备类型、逐实例拒绝、断开重插、授权撤销、迟到的连接回调及错误的签名输入。对应 T04、T05、T06 的局部逻辑。2027-01-02 在 macOS 27.3.1 上，Xcode 取得了仅用于本应用及本机的匹配描述文件。开发签名版构建和 `usb-status` 检查通过。系统弹窗、真实外设在客机中的接入和断开仍待实测。P0 不满足 S0。

## Apple 官方资料

- [Claim USB Accessory](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.accessory-access.usb) · [AAUSBAccessoryManager](https://developer.apple.com/documentation/accessoryaccess/aausbaccessorymanager) · [VZUSBPassthroughDeviceConfiguration](https://developer.apple.com/documentation/virtualization/vzusbpassthroughdeviceconfiguration)
- [开发描述文件和所需角色](https://developer.apple.com/help/account/provisioning-profiles/create-a-development-provisioning-profile/) · [Apple 芯片 Mac 的 Provisioning UDID](https://developer.apple.com/help/account/devices/register-a-single-device/)
- [TN3125 中的 macOS 权限、内嵌路径和 DER](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles) · [TN3127 中的代码签名要求](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements) · [macOS 签名顺序及身份选择](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac)
