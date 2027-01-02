# Android 后台验证的紧急锁屏

手机在限时后台验证中，展开锁屏通知或回到应用，点一次「终止并锁定」。手机立即停止验证并调用系统强制锁屏，Mac 收到断开或验证超时后按原有策略冻结。下次解锁必须输入系统 PIN、图案或密码。输入正确后，系统可以重新允许指纹和人脸解锁，原 Mac 会话仍然失效。

首次使用时在「启动自检」点「紧急锁屏」。已绑定的手机可在连接前点「设置紧急锁屏」。先设置安全锁屏凭据，再按系统提示启用设备管理员。应用仅声明 `force-lock`，不申请擦除设备、重置密码或无障碍权限，不读取凭据或指纹模板。未授权可使用前台验证。

## 范围与失败处理

- 仅允许当前前台的完整 Android 用户使用后台验证。要求安全锁屏、系统设备管理功能、本应用管理员有效且已授予锁屏策略。开始、续时和验证期间重新检查。失效或状态不明时，停止后台验证。
- 普通熄屏和锁屏遵循原有限时规则。切回前台只结束计时。划掉通知、到期和断线会停权，均不请求强制锁屏。只有应用或通知的显式终止按钮同时锁定手机。
- 先清除当前服务器引用并终止会话，再请求系统强制锁屏。即使手机已锁屏也发出请求。若系统拒绝请求，Mac 授权仍失效，应用在手动继续前显示失败提示。Android 接口没有成功回执。应用无法保证各厂商实现相同，也不永久关闭传感器或移除已录入的指纹。
- 首次发布通知前记录必须手动继续的标记。明确失败时可另存锁屏失败标记。两者都不授予访问权。重启或回到应用后，点「继续验证」也不能恢复旧审批。
- 通知公开通用倒计时和终止按钮。对旧版未调整过的低优先级渠道，升级到默认重要性、无声无振动的新渠道。保留用户设置过的重要性、声音、锁屏可见性和禁用选择。系统仍可能隐藏锁屏通知或要求先解锁。拿到手机的人或有通知读取权限的应用可能触发终止，无法通过该动作批准、续时或解密。
- 终止和划除各用单独的不可变广播，接收器不对外导出。每次进入后台验证生成新的通知标识，同一会话重新计时沿用。接收时检查标识与单调时钟截止时间，退出时取消两个动作。

本次不改变配对、密钥、数据流、授权协议或网络依赖。没有新增明文副本、密钥导出或离线授权。已交付的明文和工作密钥无法通过停权收回。P0 原有限时验证允许已授权卷在锁屏时继续使用，不满足严格 S0-02，亦未验证 S0-01 的硬件保护。

## 依据与实测

[Android 设备管理策略](https://developer.android.com/reference/android/app/admin/DeviceAdminInfo#USES_POLICY_FORCE_LOCK) 与 [lockNow](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#lockNow()) 规定管理员授权和下次解锁要求。[Android 16](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/services/devicepolicy/java/com/android/server/devicepolicy/DevicePolicyManagerService.java#6334) 和 [Android 17](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-17.0.0_r1/services/devicepolicy/java/com/android/server/devicepolicy/DevicePolicyManagerService.java#5671) 的系统实现先要求强认证，再执行锁定。[通知动作](https://developer.android.com/reference/android/app/Notification.Action.Builder#setAuthenticationRequired(boolean)) 是否在锁屏直接投递由系统决定。

2027-01-02，基于 `33297dd` 的 Android 调试版 1.0.1 (5)，编译和目标 API 36。使用一次性 Android 16 Google APIs arm64 模拟器、测试 PIN、模拟指纹和 Mac 临时身份。Mac 测试程序只做登记及在线验证，未接通工作区磁盘。Gradle 9.5.1 的 `:app:testDebugUnitTest`、`:app:lintDebug`、`:app:assembleDebug` 通过，80 个单测无失败。Lint 有 4 条目标版本、构建工具、依赖和电池策略警告。独立安全复核通过。

| 用例 | 操作与观察 |
| --- | --- |
| T03、T05 部分 | 登记后启动限时验证。普通锁屏可用已录入的模拟指纹解锁。分别在应用和已锁屏的通知点终止，Mac 测试端原授权与会话均失效。Android 的 `strongAuthRequired` 从 `0x0` 变为 `0x2`，相同模拟指纹无法解锁，输入正确 PIN 后恢复。 |
| T06、T09 部分 | 单测拒绝旧通知标识和过期动作。终止后覆盖安装并重开，仍停留在「后台验证已结束」。重新计时和切回前台不锁手机。撤掉设备管理员权限后限时验证失效，新连接仅可前台验证。 |
| T12 部分 | 锁屏展开通知可见通用计时与「终止并锁定」，未显示设备或请求内容。划除通知后 Mac 失去授权，手机未触发强制锁屏。 |

未在 GrapheneOS Pixel 或其他实体设备验证生物识别、通知策略及蓝牙断开延迟。未覆盖真实磁盘在途读写、硬件密钥等级或厂商后台限制。

## 1.0.1 (6) 锁屏倒计时

通知栏能收到倒计时，锁屏仍可能隐藏它。连接 Mac 前，在「后台验证 → 锁屏倒计时」检查系统或本应用的通知设置。应用仅在能读到明确限制时提示，无法确认厂商是否实际展示。「检查设置」不代表已验证可见。应用不修改系统设置，不唤醒屏幕。

编译 SDK 36.1，最低及目标 API 仍为 36。新增 `POST_PROMOTED_NOTIFICATIONS`，在 API 36.1 及以上查询[实时更新能力](https://developer.android.com/develop/ui/views/notifications/live-update)，允许时对同一条通知请求[优先展示](https://developer.android.com/reference/android/app/Notification.Builder#setRequestPromotedOngoing(boolean))。系统不支持、用户关闭或查询失败均保留普通通知。两种模式只公开通用倒计时、预计结束时间及终止动作。显示时间不参与授权，时钟调整可能影响预计结束时间。原有单调计时、通知确认、锁屏例外与紧急终止规则不变。无新增密钥、持久化数据、网络通信或离线授权。

2027-01-02，在 `dfe41ed` 基础上使用两个带测试 PIN 的 Google APIs arm64 模拟器和临时 Mac 身份。只连接在线验证，未接入真实卷。

- T12 部分。API 36.0 关闭系统锁屏通知时，通知栏仍可用，应用显示「系统已关闭」。点击进入系统锁屏设置。恢复后点击进入本应用倒计时渠道。API 36.0 普通通知、API 36.1 实时更新和关闭实时更新后的普通通知均在锁屏显示倒计时。API 36.1 开启时观察到 `FLAG_PROMOTED_ONGOING`，锁屏直接显示「终止并锁定」。
- T03、T05 部分。切回在线授权后倒计时通知消失，Mac 保持连接，再锁屏后 Mac 断开。在实时更新上点「终止并锁定」后，通知撤下，原连接失效，系统要求强认证。T04、T05 的创建卷和打开卷操作位置由单测覆盖，未实测真机建盘。上述 P0 限制仍然适用。
