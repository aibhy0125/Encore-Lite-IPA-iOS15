// GPT logo fix: conversion-time Assets.car SVG baking (ChatGPT logo).
// ChatGPT ONLY: the sole caller (JobRunner) gates on bundle ID
// com.openai.chat; this is never invoked for any other app.
#pragma once
#include <Foundation/Foundation.h>

// Bakes SVG transforms inside every Assets.car under appDir (main bundle and
// Frameworks/*.framework/*.bundle, found by recursive scan) so the icons
// render correctly on older iOS versions that ignore the outer <g> matrix
// of SF Symbol glyphs and honour the intrinsic width/height of plain SVGs.
//
// Each LZFSE slot (bvxn...bvx$) is decompressed, rewritten, recompressed and
// written back into its original slot with zero padding: file length and all
// bytes outside slots stay untouched. Slots that cannot be parsed or do not
// fit back into their slot are left as-is. A file that raises while being
// processed is not written back at all; other files still proceed.
// Never throws for per-file/per-slot problems. Returns a summary string
// (file count / baked slot count / skipped slot count, plus per-file detail).
NSString *BakeAssetsCarsInApp(NSString *appDir);
