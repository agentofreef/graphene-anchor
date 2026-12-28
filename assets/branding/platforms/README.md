# GrapheneAnchor 平台图标资源

保持同一个六边形抽象锚点标志，不因平台或外观主题改变几何形状。这些是可独立使用的设计源文件，并非已经安装或经过实机验证的应用图标资源。

![GrapheneAnchor 平台图标预览](platform-preview.svg)

## macOS

| 风格 | 合成 SVG | 独立背景 |
| --- | --- | --- |
| Platinum · 浅色银灰 | [platinum.svg](macos/platinum.svg) | [background-platinum.svg](macos/background-platinum.svg) |
| Graphite · 深色石墨 | [graphite.svg](macos/graphite.svg) | [background-graphite.svg](macos/background-graphite.svg) |
| Frost · 雾面钢灰 | [frost.svg](macos/frost.svg) | [background-frost.svg](macos/background-frost.svg) |

- 源画布 1024 × 1024，背景填满正方形；预览中的圆角和边缘效果只用于示意。
- 黑色标志前景：[foreground-black.svg](macos/foreground-black.svg)；白色标志前景：[foreground-white.svg](macos/foreground-white.svg)。Frost 合成稿另用灰黑色前景。
- 将独立背景和前景纳入 Xcode / Icon Composer 时，由实际系统和设计工具处理平台遮罩、材质与外观模式；尚未创建 .icon、.icns 或 AppIcon 资产目录。
- 参考 [Apple 图标指南](https://developer.apple.com/design/human-interface-guidelines/app-icons/) 与 [Icon Composer](https://developer.apple.com/documentation/xcode/creating-your-app-icon-using-icon-composer)。

## Android / GrapheneOS

| 风格 | 背景 | 前景 |
| --- | --- | --- |
| Porcelain · 浅色 | [background-light.svg](android/background-light.svg) | [foreground-black.svg](android/foreground-black.svg) |
| Carbon · 深色 | [background-dark.svg](android/background-dark.svg) | [foreground-white.svg](android/foreground-white.svg) |
| Themed · 系统主题 | 系统／启动器提供颜色 | [monochrome.svg](android/monochrome.svg) |

- 自适应图标独立图层采用 108 × 108 的 SVG 坐标画布。实际标志位于中央 66 单位安全区之内；背景覆盖整幅画布，前景保持透明。
- 主题图标用单色形状，颜色来自支持主题图标的系统或启动器；预览中的蓝灰色仅为效果示例，不是固定品牌色。
- 圆形和圆角矩形是两种示意遮罩，实际形状由启动器决定。源文件未预裁剪。
- 后续应由应用工程转换为 Android VectorDrawable 或其他适配资源、定义 adaptive-icon，并在目标 GrapheneOS / Android 设备上验证。现阶段不锁定 UI 技术栈。
- 参考 [Android 自适应图标指南](https://developer.android.com/develop/ui/compose/system/icon_design_adaptive)。

## 使用原则

以 [原始标志](../logo.svg) 与 [反白标志](../logo-dark.svg) 为品牌唯一几何基线。平台风格可改变背景、材质或受系统控制的配色，但不改变锚点形状。项目仍是独立产品，不采用 GrapheneOS 官方标志，也不暗示隶属关系。
