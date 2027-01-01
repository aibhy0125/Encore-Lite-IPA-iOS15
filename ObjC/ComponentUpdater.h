#pragma once
#import <Foundation/Foundation.h>

// Resolves the best available official Encore-Lite component directory for `key` (e.g. "15").
// - Built-in Components.xz is unpacked once into Application Support and reused afterwards.
// - Checks https://repo.px86.dev/Packages (iphoneos-arm64) for a newer official release; if newer,
//   downloads the official .deb, verifies SHA256, extracts only `key`'s libraries and config into
//   a versioned cache directory, and uses it for this run.
// - Any online failure falls back to the newest locally available version (never blocks conversion).
// Returned dictionary keys:
//   assets       : directory ending with `key`, containing libraries/ and config/
//   version      : official package version actually used (e.g. "0.6.11")
//   source       : short human-readable source label ("内置官方组件" / "在线更新官方组件" / "本机缓存最新组件")
NSDictionary<NSString *, NSString *> *EUResolveComponentAssets(NSString *key,
    void (^progress)(NSString *step, double fraction));
