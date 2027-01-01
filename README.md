# Encore-Lite-IPA-iOS15

在未越狱的 **iOS 15** 设备（**TrollStore** 环境）上，直接从「文件」选择高版本应用的 IPA，在本地完成兼容处理后导出可在 iOS 15 独立运行的新 IPA。目标 App 无需预先安装，原文件不会被修改。

实测环境：**iPhone 12（iPhone13,2 / A14）/ iOS 15.4.1（19E258）/ TrollStore（无越狱）**，当前开源同步版本 **0.5.7（build 57）**。

---

## 上游来源与借鉴说明（重要）

本项目是开源衍生作品，建立在以下**两个上游项目**的公开代码之上，特此明确署名与致谢：

| 角色 | 项目与作者 | 仓库地址 | 本项目借鉴 / 复用的内容 | 许可 |
| --- | --- | --- | --- | --- |
| **核心兼容库与转换引擎上游** | **[Encore-Lite](https://github.com/px86-dev/Encore-Lite)**，作者 **[@px86-dev](https://github.com/px86-dev)**（软件源 <https://repo.px86.dev>） | https://github.com/px86-dev/Encore-Lite | 核心兼容库 `EncoreApps16` / `EA15`、Swift 运行时与类型解析转接、Mach-O 导入表/符号重写与系统符号定义、独立 IPA 导出核心（`exportApp` / `makeStandalone`）。本仓库发布包内置的兼容组件来自上游官方 **0.6.12** 软件包（哈希锁定于 `Native/Upstream.json`，按清单生成的 `15/` 目录兼容库文件与官方 `0.6.14` 包内的 `15/` 文件逐字节一致）。 | GPL-3.0 |
| **直接改编的母本项目（App 外壳与独立导出工具结构）** | **[Encore-Lite-IPA](https://github.com/nildeveloper/Encore-Lite-IPA)**（原名 *Encore Lite IPA*），作者 **[@nildeveloper](https://github.com/nildeveloper)** | https://github.com/nildeveloper/Encore-Lite-IPA | 本工程的源码起点基于其 **0.1.2** 版本（同步 Encore-Lite 0.6.8 的代码）：独立 App 内选择本地 IPA、运行兼容处理并导出 IPA 与检查报告的整体流程，以及 `Native/Core` 补丁器适配。原项目仅支持 iOS 16 / 17.0～17.3，并在上游说明中明确「iOS 15 尚不支持独立导出」。 | GPL-3.0 |

其他第三方组件与许可说明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。本项目整体同样采用 **[GNU GPL v3](LICENSE)** 开源。

---

## 当前 0.5.7 版本的适配与实现说明

### 1. 无越狱兼容与安全底线（0.5.2 / 0.5.3 / 0.5.6 沉淀至 0.5.7）

- **零 ElleKit、零 `MSHookFunction`、零代码页改写**：实测发现非越狱 iOS 15.4.1 下把 `libellekit.dylib` 注入目标 App 并让 `EA15` 调 `MSHookFunction` inline patch `libswiftCore` 的 `__TEXT` 页，会导致该页被标记为已写入（`wpmapped`），内核 `cs_enforcement` 拒绝执行并报 `EXC_BAD_ACCESS (SIGBUS)`、`KERN_CODESIGN_ERROR (50)`（`esr=0x8200000f`）。0.5.6 起彻底移除 ElleKit 与 `get-task-allow` 注入，本仓库源码与发布包均**不含 `libellekit.dylib`**。
- **启动栈与权限修复**：
  - `ELBridge.mm` 对主二进制 `LC_MAIN.stacksize` 设为 **32 MB**（修复部分 SwiftUI App 主线程 1MB 栈递归溢出，如 ChatGPT 早期适配中的 `PropertyList.Element.deinit` 栈溢出）；所有补丁在签名校验前完成。
  - 保留 0.3.11 验证过的离线防闪退链：`libswift_StringProcessing.dylib` 等非系统缓存库转弱加载、`rewrite.cpp` 将缺失的 StringProcessing / Regex 等符号重定向到 `EA15`（兼容 `Ma` / `Mn` / `Mp` 后缀判定）、`SignFix.mm` 保留原 entitlements 并合并 `embedded.mobileprovision`（修复签名 entitlement 丢失导致的闪退/容器异常）。
  - **不改目标 App 版本号**（`CFBundleShortVersionString` / `CFBundleVersion` 保持原包值），不做版本伪装。
- **离线固定内置组件（关闭在线组件更新检测）**：`ComponentUpdater.mm` 在本地内置包校验通过后直接返回内置组件（固定使用包内组件，不发起官方源网络请求，也不依赖本地缓存版本目录），避免官方软件源响应慢/超时卡住转换。界面已移除【组合版】字样与调试日志卡片。

### 2. 随包嵌入的 `libEncoreBaseEnv.dylib`（源码 `ObjC/EncoreBaseEnv.mm` + `ObjC/OfficialVisualFix.mm`）

导出时由 `ELBridge.mm` 拷贝到目标 App 的 `Frameworks/` 并添加 `LC_LOAD_DYLIB`（不再单独注入旧的 `EncoreSideLoadFix.dylib`）：

- **沙盒与容器兼容**（`EncoreBaseEnv.mm`）：Keychain `-34018` 降级重试、App Group 容器路径回退、首帧渲染后窗口唤醒。
- **官方 SVG 图标烘焙**（`OfficialVisualFix.mm`）：恢复上游 `SymbolTransforms.m` 的无 hook 数据槽版本（重绑 `__got`/`__la_symbol_ptr`/`__auth_got` 中含 PAC 同 key 重签，不扫 `__data`），修复 ChatGPT 等 App 自定义大图标只剩圆圈底框/空白。
- **Graph 纯数据槽重定向**：动态定位官方 `EA15` 的 `outputValueOnce` 与内部 `outputValue` 槽（非硬编码偏移），写入真实 `AGGraphGetOutputValue` 并通过 `__got`/`__auth_got` 与指令流模拟 + `aut` 自验证（仅写无 `VM_PROT_EXECUTE` 权限的数据页，绝不触碰代码页）重绑调用点。
- **保守导航栏策略（0.5.7）**：不再依据文字/图片猜测主动隐藏系统导航栏，避免把 SwiftUI 自绘菜单所在的顶栏误判为空栏藏掉。导航栏显隐交还给系统，仅复原本进程自己曾隐藏过的实例。
- **建议卡片完整行适配（0.5.7）**：针对「我们要做什么？」等卡片第 3 行被容器裁切的问题，识别等距多行卡片并对切在第 3 行中间的容器放宽裁剪与高度。
- **不做的事**：不 hook `hitTest` / `setState:`，不写日志文件，不使用 `MSHookFunction` 或 `mprotect` 改代码页。

### 3. 无越狱环境已知边界（如实说明）

上游 `0.6.12` / `0.6.14` 的部分界面修复（如 Grok 回复正文不刷新、SwiftUI `Menu` 顶栏按钮）在越狱环境下依赖 ElleKit 拦截 SwiftUI/AttributeGraph 内部函数。非越狱 TrollStore 环境无法使用 inline hook，因此个别高版本 SwiftUI 应用（实测如 Grok 1.4.63）仍可能存在**顶栏菜单点击无响应、回复正文不刷新只显示操作图标**等残留问题，不在 `0.5.7` 中保证解决。欢迎测试反馈不同应用的表现。

---

## 下载与使用

1. 前往 [Releases](https://github.com/tjcfyf/Encore-Lite-IPA-iOS15/releases) 下载最新的 `Encore-IPA-x.y.z-iOS15-TrollStore.tipa`（附带 `.sha256` 校验文件，例如 `v0.5.7-ios15`）。
2. 使用 **TrollStore** 安装该 `.tipa` 工具（覆盖安装旧版即可）。
3. 准备**已解密（无 FairPlay 加密）的原始 IPA**（本工具不负责解密 App Store 已安装应用，请使用你合法拥有并有权修改的已解密 IPA 包）。
4. 打开 **Encore IPA**，点击「从文件选择 IPA」选取 IPA，确认目标系统为当前 iOS 15，点击「处理并导出」，处理期间尽量保持工具在前台。
5. 完成后将导出的 IPA 保存到「文件」，再用 **TrollStore** 安装导出的 IPA 运行。

转换报告（`.report.json`）中的常用排错字段：

- `summary` / `strong_unresolved` / `weak_unresolved`：缺失符号统计；
- `swift_fields_named`：补空字段名的文件计数；
- `import_changes`：本次导入符号重定向与强弱引用变更明细；
- `instructions`：A12/A14 指令替换的 `replaced` / `left` 计数。

## 从源码构建（iOS 15 TrollStore `.tipa`）

`build_ios15_tipa.py`（或包装脚本 `build_ios15_linux.sh`）是本分支维护的交叉构建入口：同时编译主程序 `EncoreIPA` 与嵌入目标 App 用的 `libEncoreBaseEnv.dylib`，输出 `.tipa` 与 `.sha256` 到 `dist/`。

依赖：LLVM/clang 交叉编译工具链（含 `lld`，已在 LLVM 14 验证）、`iPhoneOS` SDK（例如 `iPhoneOS16.5.sdk`）、`ldid`、`python3`（标准库即可），以及 `ar`/`tar`（用于 `prepare_assets.py` 解压官方 deb）。

```bash
# 1. 生成内置组件包（校验官方 0.6.12 deb 的 SHA-256，生成 Resources/Components.xz 与 Components.json）
python3 Tools/prepare_assets.py --download
# 或指定已下载的官方 Encore-Lite 0.6.12 iphoneos-arm64 deb：
# python3 Tools/prepare_assets.py --deb /path/to/dev.px86.encore-lite_0.6.12_iphoneos-arm64.deb

# 2. 交叉编译并打包 .tipa
export IOS_SDK=/path/to/iPhoneOS16.5.sdk
export LLVM_TOOLCHAIN=/usr/lib/llvm-14   # 可选，默认 /usr/lib/llvm-14；也可直接把 clang++ 放入 PATH
export LDID=/path/to/ldid                # 可选，默认在 PATH 中查找 ldid
python3 build_ios15_tipa.py
# 产物：dist/Encore-IPA-0.5.7-iOS15-TrollStore.tipa（与同名 .sha256）
```

> 说明：`Resources/Components.xz` 与 `Resources/Components.json` 由 `Tools/prepare_assets.py` 从上游官方软件包生成（`Native/Upstream.json` 固定上游版本与 deb 哈希），不直接提交进 git。仓库根目录的 `Makefile` 与 `Tools/build_release.py` 为母项目保留的旧版构建文件，不包含本分支完整的 ObjC 工具源码与 `libEncoreBaseEnv.dylib` 编译流程，请以上述 `build_ios15_tipa.py` 为准。

## 目录说明

- `Native/Core/`：Mach-O 符号与导入表重写、链式修复（chained fixups）解析、IPA 打包与补丁器核心（源自上游 Encore-Lite / nildeveloper 母本，含本分支 iOS 15 缺失符号/弱加载适配）。
- `Native/ELBridge.mm`、`Native/Target.mm`、`Native/Image.cpp`：转换桥接、基础环境 dylib 注入、主栈 `LC_MAIN.stacksize` 调整、目标权限合并等。
- `ObjC/`：iOS 工具界面（`ViewController.m`）、任务执行（`JobRunner.mm`）、签名修复（`SignFix.mm`）、内置组件加载（`ComponentUpdater.mm`）、目标内基础环境库（`EncoreBaseEnv.mm` + `OfficialVisualFix.mm`）。
- `Tools/prepare_assets.py`：从官方 `.deb` 提取组件并打包为 `Components.xz` 的脚本。

## 法律与许可说明

本项目仅供学习交流与兼容性研究。请仅转换你有权使用与修改的应用。所有第三方代码与原许可归各自作者所有；本项目按 **GPL-3.0** 分发。
