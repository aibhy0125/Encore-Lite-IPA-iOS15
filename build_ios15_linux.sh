#!/usr/bin/env bash
# Linux cross-build wrapper for Encore-Lite-IPA-iOS15 (outputs dist/*.tipa and .sha256).
# Required environment: IOS_SDK (path to iPhoneOS SDK)
# Optional: LLVM_TOOLCHAIN, LDID
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
test -f "$ROOT/Resources/Components.xz" || {
  echo "缺少 Resources/Components.xz，请先运行: python3 Tools/prepare_assets.py --download" >&2
  exit 1
}
exec python3 "$ROOT/build_ios15_tipa.py"
