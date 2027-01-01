# Third-party notices

## Encore-Lite (upstream compatibility libraries and core engine)

Author: **px86** / GitHub **[@px86-dev](https://github.com/px86-dev)**
Repository: <https://github.com/px86-dev/Encore-Lite> (software repository: <https://repo.px86.dev>)

This project uses and builds upon Encore-Lite under the **GNU General Public License v3**. It uses upstream system definitions and standalone export helpers in `Native/Official/`, adapts the C++ patcher in `Native/Core/` (see `Native/Upstream.json` for pinned upstream source hashes and revision `dae3a70bec61d8e1fdb283993b9e9fe43fd3356e`), and embeds upstream's precompiled component set version **0.6.12** (`iphoneos-arm64` official package) in release builds. Unmodified official Encore-Lite components (such as `EA15.dylib` / `EncoreApps16.dylib` and related overlays) remain licensed under their upstream terms (GPL-3.0, with third-party Swift and Opus notices below).

The official Encore-Lite `.deb` and extracted binaries are excluded from git source control and generated at build time by `Tools/prepare_assets.py` (or bundled into release `.tipa` assets). For upstream component sources and notices, see <https://github.com/px86-dev/Encore-Lite>. Associated [Swift license and Runtime Library Exception](docs/licenses/swift.txt) and [Opus license](docs/licenses/opus.txt) texts are included under `docs/licenses/`.

## Encore-Lite-IPA (immediate parent application project)

Author: **@nildeveloper** on GitHub
Repository: <https://github.com/nildeveloper/Encore-Lite-IPA> (original project name: *Encore Lite IPA*, bundle id `local.encorelite.ipa`, baseline version `0.1.2`)

The standalone app structure, local IPA file selection flow, in-app conversion pipeline and report UI in this repository originate as an adaptation of `nildeveloper/Encore-Lite-IPA` 0.1.2 (which itself adapted Encore-Lite 0.6.8, commit `dc1c54f9f6679ec875e6fdf70c6243b41ad0c339`) under **GPL-3.0**. Upstream `Encore-Lite-IPA` only supported iOS 16.x and iOS 17.0–17.3 standalone export; iOS 15 standalone support, TrollStore packaging and the visual/touch/sandbox compatibility shims in this repository are downstream additions maintained independently.

### Target-embedded compatibility support library (`libEncoreBaseEnv.dylib`)

In `0.5.x` builds, exported apps embed `libEncoreBaseEnv.dylib`, compiled from `ObjC/EncoreBaseEnv.mm` and `ObjC/OfficialVisualFix.mm` in this repository (linking only public system frameworks: Foundation, UIKit, Security, CoreFoundation, CoreGraphics, QuartzCore). Parts of the SVG baking and Graph refresh logic in `OfficialVisualFix.mm` derive from `px86-dev/Encore-Lite`'s `SymbolTransforms.m` and `shims/mobile/Graph.c` (GPL-3.0), adapted to run via pure data-slot binding without `MSHookFunction` / inline code patching. `ObjC/EncoreBaseEnv.mm` carries over the sandbox/App Group/Keychain fallback logic previously verified in `EncoreSideLoadFix.mm`.

## ZIPFoundation

The Theos build uses an archived copy of the Swift source files from [ZIPFoundation 0.9.19](https://github.com/weichsel/ZIPFoundation/tree/0.9.19). The Xcode project resolves the same version through Swift Package Manager. Both builds include the [MIT license](Tools/Theos/Resources/ZIPFoundation-LICENSE.txt).
