# Encore-Lite-IPA-iOS15

在未越狱的 **iOS 15** 设备（**TrollStore** 环境）上，直接从「文件」选择高版本应用的 IPA，在本地完成兼容处理后导出可在 iOS 15 独立运行的新 IPA。目标 App 无需预先安装，原文件不会被修改。

实测环境：**iPhone 12（iPhone13,2）/ iOS 15.4.1 / TrollStore（无越狱、无 ElleKit）**，当前工具版本 **0.3.10**。

---

## 上游来源与借鉴说明（重要）

本项目是开源衍生作品，建立在以下**两个上游项目**的公开代码之上，特此明确署名与致谢：

| 角色 | 项目与作者 | 仓库地址 | 本项目借鉴 / 复用的内容 | 许可 |
| --- | --- | --- | --- | --- |
| **核心兼容库与转换引擎上游** | **[Encore-Lite](https://github.com/px86-dev/Encore-Lite)**，作者 **[@px86-dev](https://github.com/px86-dev)**（软件源 <https://repo.px86.dev>） | https://github.com/px86-dev/Encore-Lite | 核心兼容库 `EncoreApps16` / `EA15`、Swift 运行时与类型解析转接、Mach-O 导入表/符号重写与系统符号定义、独立 IPA 导出核心（`exportApp` / `makeStandalone`）。本仓库内置的兼容组件来自上游官方 **0.6.12** 软件包（哈希锁定于 `Native/Upstream.json`）。 | GPL-3.0 |
| **直接改编的母本项目（App 外壳与独立导出工具结构）** | **[Encore-Lite-IPA](https://github.com/nildeveloper/Encore-Lite-IPA)**（原名 *Encore Lite IPA*），作者 **[@nildeveloper](https://github.com/nildeveloper)** | https://github.com/nildeveloper/Encore-Lite-IPA | 本工程的源码起点基于其 **0.1.2** 版本（同步 Encore-Lite 0.6.8 的代码）：独立 App 内选择本地 IPA、运行兼容处理并导出 IPA 与检查报告的整体流程，以及 `Native/Core` 补丁器适配。原项目仅支持 iOS 16 / 17.0～17.3，并在上游说明中明确「iOS 15 尚不支持独立导出」。 | GPL-3.0 |

其他第三方组件与许可说明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。本项目整体同样采用 **[GNU GPL v3](LICENSE)** 开源。

---

## 我们在这套代码上做了哪些 iOS 15 适配

相对母项目（仅支持 iOS 16/17），本仓库为 **iOS 15 无越狱独立运行** 补齐了以下能力：

- **iOS 15 目标系统支持**：工具本身最低部署版本适配 iOS 15，Bundle ID 为 `local.encorelite.ipa15`，面向 TrollStore 安装与重签分发（输出 `.tipa` 格式的工具包）。
- **内置并锁定官方 0.6.12 组件**：内置 `15`（iOS 15）组件集合（含 `EA15` / `EncoreApps16`），优先使用包内离线组件完成导出，避免在线检查组件源时卡死或下载失败；同时保留组件检查代码并兼容新版。
- **无越狱下的纯数据段函数重定向（不依赖 ElleKit / Substrate）**：随包编译的 `EncoreSideLoadFix.dylib` 在导出时自动注入目标 App（`Frameworks/e/EncoreSideLoadFix.dylib`），只使用 **导入表/GOT 数据槽重绑定** 与 **ObjC 方法替换**，**不修改可执行代码页、不导出全局 `MSHookFunction`**（避免覆盖官方类型解析在无 hook 环境下的数据段兜底分支），并支持 ARMv8.3 PAC（`__auth_got` 签名槽）校验后重签。
- **补齐无 hook 独立包漏装的关键运行时修复**（`ObjC/EncoreVisualFix.mm`）：
  - **Swift 泛型/协议缓存补齐**：在转换器 `ELBridge.mm` 中补上官方对未重写经典二进制也会执行的 `encore_give_caches`（原转换器漏了 `rewrite == false` 分支），并在报告 `swift_caches_given` 字段中记录补齐数量。
  - **自定义图标 SVG 矩阵烘焙**：将官方 `SymbolTransforms.m` 的自定义 symbol SVG `<g transform="matrix(...)">` 矩阵烘焙逻辑做成无 hook 独立版本，修正 iOS 15 上部分大图标只剩圆圈底框/空白或错位的问题。
  - **SwiftUI 状态刷新拦截**：动态定位官方 `EA15` 内部的 `outputValueOnce` 与 `&outputValue`（按指令与符号字符串定位，**不硬编码偏移**），在无 hook 环境下把导入表中的 `AGGraphGetOutputValue` 指向官方自己的刷新入口，缓解数据变化后界面不重算、透明遮罩/按钮状态卡住导致的“点了没反应”。
  - **iOS 15 触摸命中与手势保护**：自动枚举实际加载的 SwiftUI 宿主视图和手势识别器类（官方原实现只认单一固定类名，在 iOS 15 上可能挂不上），补上透明 `PlatformViewHost` 壳的触摸穿透，以及外层 SwiftUI 点击手势不抢占内部 UIKit 按钮点击。
- **沙盒权限环境兼容**（继承并改进 0.2/0.3 系列）：App Group 容器路径回退、Keychain `-34018`（缺失 access group entitlement）时按官方安全策略降级参数重试、首屏窗口唤醒（渲染出内容后停止）。
- **去诊断化正式包**：发布工具与转换出的目标包均不包含诊断弹窗、悬浮窗、试验按钮或 `EncoreDiag` 探针。

## 下载与使用

1. 前往 [Releases](https://github.com/tjcfyf/Encore-Lite-IPA-iOS15/releases) 下载最新的 `Encore-IPA-x.y.z-iOS15-TrollStore.tipa`（附带 `.sha256` 校验文件）。
2. 使用 **TrollStore** 安装该 `.tipa` 工具。
3. 准备**已解密（无 FairPlay 加密）的原始 IPA**（本工具不负责解密 App Store 已安装应用，请使用你合法拥有并有权修改的已解密 IPA 包）。
4. 打开 **Encore IPA**，点击「从文件选择 IPA」选取 IPA，确认目标系统为当前 iOS 15，点击「处理并导出」，处理期间尽量保持工具在前台。
5. 完成后将导出的 IPA 保存到「文件」，再用 **TrollStore** 安装导出的 IPA 运行。

转换报告（`.report.json`）中的常用排错字段：

- `summary` / `strong_unresolved` / `weak_unresolved`：缺失符号统计；
- `swift_fields_named`：补空字段名的文件计数；
- `swift_caches_given`：本次为未重写二进制补齐的 Swift 泛型缓存槽位数；
- `instructions`：A12/A14 指令替换的 `replaced` / `left` 计数。

## 从源码构建

当前 iOS 15 TrollStore 版采用 **LLVM 交叉编译**（已在 Linux 上验证），产出带 `EncoreSideLoadFix.dylib` 的 TrollStore `.tipa`。

> 目录中的 `App/`（SwiftUI 界面）、`Makefile`、`Tools/build_release.py` 与 `Tests/` 主要来自上游 `nildeveloper/Encore-Lite-IPA` 的 iOS 16/17 SwiftUI 版本，未用于当前的 iOS 15 TrollStore 构建流程，保留以便对照和参考。

### 1. 准备组件（生成 `Resources/Components.xz` 和 `Components.json`）

需要本机有 `curl` 和 `ar`：

```bash
# 方式 A：自动下载官方 Encore-Lite 0.6.12 iphoneos-arm64 包（脚本会自动校验官方 SHA-256）
python3 Tools/prepare_assets.py --download

# 方式 B：已有官方 deb 文件时直接指定
python3 Tools/prepare_assets.py --deb /path/to/dev.px86.encore-lite_0.6.12_iphoneos-arm64.deb
```

软件源 `https://repo.px86.dev` 偶尔响应较慢，若在线下载超时，可以先用浏览器下载对应 deb 再用方式 B 离线打包。`Resources/Components.xz` 与 `Resources/Components.json` 属于上游预编译组件的构建产物，按上游惯例不提交进 git 仓库，而是在 Release 成品中随包分发。

### 2. 交叉编译打包 `.tipa`

依赖：LLVM 14+（含 `clang++`、`lld`，支持 arm64 交叉编译）、`libc++` 头文件与库、iPhoneOS SDK（如 16.5 SDK）、`ldid`。

```bash
export IOS_SDK=/path/to/iPhoneOS16.5.sdk
# 可选：指定 LLVM 工具链前缀与 ldid 路径（默认尝试 /usr/lib/llvm-14、PATH 中的 clang++-14 与 ldid）
export LLVM_TOOLCHAIN=/path/to/toolchain_llvm14
export LDID=/path/to/ldid

python3 build_ios15_tipa.py
# 或直接执行包装脚本：
./build_ios15_linux.sh
```

产物输出在 `dist/Encore-IPA-<版本号>-iOS15-TrollStore.tipa` 及其 `.sha256` 文件。

## 已知限制与声明

- 这是基于 Encore-Lite 的研究性兼容方案，**导出成功不等于所有功能都可用**。依赖新版系统框架独有实现、特定权限（推送、App Group 内购等）或安全加固的应用仍可能闪退或部分功能不可用。
- 自定义图标矩阵烘焙、Graph 状态刷新与触摸命中修复在 iOS 15.4.1 的独立包环境下实现；不同 App 的混淆、内嵌框架结构或后续版本变动仍可能需要针对性适配。
- 本工具在设备本地处理文件，不会上传你的 IPA。日志仅写入 App 自身沙盒（`Documents/EncoreFix/`）。
- 请只处理你拥有合法使用权并有权修改的 IPA。使用者需自行承担使用第三方修改包带来的风险，并遵守原应用的许可协议与服务条款。

## 许可证与致谢

- 本项目遵循 **[GNU GPL v3](LICENSE)**，与两个上游项目保持一致。
- 特别感谢 **[@px86-dev](https://github.com/px86-dev)** 开源 **[Encore-Lite](https://github.com/px86-dev/Encore-Lite)**，以及 **[@nildeveloper](https://github.com/nildeveloper)** 开源 **[Encore-Lite-IPA](https://github.com/nildeveloper/Encore-Lite-IPA)**。没有这两个项目的基础工作，就没有本项目的 iOS 15 适配。
