# 更新日志

## 0.3.10（iOS 15 / TrollStore 分支）

本版本属于基于 `nildeveloper/Encore-Lite-IPA` 0.1.2 独立演进的 iOS 15 适配分支，内置官方 `px86-dev/Encore-Lite` **0.6.12** 组件。

- 支持 iOS 15（15.4.1 实测）作为独立导出目标，生成 TrollStore 可安装的 `.tipa` 工具包与转换后的目标 IPA。
- 组件优先使用内置 0.6.12 离线包，避免在线检查官方组件源时卡住或失败。
- 转换器补齐未重写经典二进制（`rewrite == false`）的 `encore_give_caches` 泛型/协议缓存槽位分配，并在报告中新增 `swift_caches_given`。
- 随包注入库新增 `EncoreVisualFix.mm`（纯数据段重定向与 ObjC 方法替换，不改代码页、不导出 `MSHookFunction`）：
  - 自定义 symbol 图标 SVG 矩阵烘焙（修正大图标只剩圆圈/空白/错位）；
  - `AGGraphGetOutputValue` 动态定位官方 `outputValueOnce` 并安全重定向（缓解状态变化后界面不重算、遮罩卡住导致按钮无响应）；
  - iOS 15 下自动枚举实际 SwiftUI 类安装 `PlatformViewHost` 透明壳命中穿透与点击手势防抢占保护。
- 沿用并保留 App Group 容器回退、Keychain `-34018` 降级重试与首屏窗口唤醒逻辑；发布包不含 `EncoreDiag` 诊断探针、弹窗或悬浮窗。
- 开源整理：清理本地构建目录与备份文件，新增无硬编码路径的 `build_ios15_tipa.py`，`Tools/prepare_assets.py` 支持 `--download` 自动获取官方 0.6.12 组件包。

---

以下为上游 [nildeveloper/Encore-Lite-IPA](https://github.com/nildeveloper/Encore-Lite-IPA) 的原始更新记录，保留作历史参考。

## 0.1.2

独立导出核心和五套兼容组件从 Encore-Lite 0.6.5 更新到 [0.6.8](https://github.com/px86-dev/Encore-Lite/tree/dc1c54f9f6679ec875e6fdf70c6243b41ad0c339)。仍支持 **iOS 16.x 和 17.0.x ～ 17.3.x**。上游的 iOS 15 版本[尚不支持独立导出](https://github.com/px86-dev/Encore-Lite/blob/dc1c54f9f6679ec875e6fdf70c6243b41ad0c339/docs/IOS15.md#L15)。

### 启动和界面

- 部分应用编译时省略了 Swift 字段名。导出时会给这些字段补上空名称，减少旧版 Swift 读取 `ObservableObject` 时的闪退。报告中的 `swift_fields_named` 按文件记录修复数量。
- iOS 16 兼容库现在可以保留 Swift 泛型元数据和协议见证表函数的原名。检查报告会统计这两种调用的转接。
- 改进 SwiftUI `tag(_:)`、`task(name:)` 的版本判断，并更新 iOS 16 的列表分组间距兼容实现。
- 部分接口在新旧系统上分属不同框架。现在会为 UIKit 引用查找 SwiftUI 中的对应实现，也会在应用已加载的 CoreFoundation 中查找 `NSPort` 等符号。

### 导出和旧设备

- 调整 A12 设备上的指令替换方式，优先利用程序已有的空闲空间。空间不足时保留原指令，并在报告的 `instructions` 中计入 `left`。
- 将部分新版 Metal 着色器的纹理和深度读取转换为 Metal 3.0 支持的形式。
- 修正部分旧格式动态库的延迟绑定和弱引用处理，避免空符号表导致重签时覆盖导出数据。导出时一并清理工作副本中的 RootHide 残留文件。

请用有权修改的**未加密原始 IPA** 重新导出，再自行签名或导入兼容宿主。旧版导出文件不会自动更新，导出成功也不保证应用能启动或所有功能都可用。

## 0.1.1

独立导出核心和五套兼容组件从 Encore-Lite 0.5.7 更新到 [0.6.5](https://github.com/px86-dev/Encore-Lite/tree/a2d14927b7fc2533a0df6acf0b16a5bcf4e7e9c0)。支持范围仍为 **iOS 16.x 和 17.0.x ～ 17.3.x**。

### 启动与显示兼容性

- 部分 IPA 引用了 `libswiftCompatibilitySpan.dylib` 却没有附带它。导出时会将可用的 Swift Span 符号转到内嵌兼容库，并将缺失的库改为可选加载。应用自带该库时继续使用原件。
- 修正了弱引用 SwiftUI `Tab`、通过应用内框架转发系统符号，以及部分定位接口迁移后可能找错实现的问题。
- iOS 17 的普通 arm64 程序可直接使用兼容库中的新版 Swift 类型查找入口，保留原符号名和引用强弱。
- 更新 Swift `Observations`、SwiftUI 字体缩放和富文本编辑等兼容实现。UIKit 的四种玻璃按钮配置会使用旧系统上相近的样式。

### 旧设备与检查报告

导出时根据本机处理器能力，尝试替换部分较新的 ARM64 指令。报告的 `instructions` 按文件列出已替换的数量（`replaced`）和未能替换的数量（`left`）。若 `left` 大于零，应用执行到这些指令时仍可能闪退。

### 更新后如何使用

请从有权修改的**未加密原始 IPA** 重新导出，再自行签名或导入兼容宿主。旧版导出文件不会自动更新。导出成功不保证应用能启动或所有功能都可用。

上游新增的 iOS 15 支持[尚不包含独立 IPA 导出](https://github.com/px86-dev/Encore-Lite/blob/a2d14927b7fc2533a0df6acf0b16a5bcf4e7e9c0/docs/IOS15.md#L15)。本工具不包含越狱安装、商店下载和解密功能。
