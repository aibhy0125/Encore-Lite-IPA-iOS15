#pragma once
#include <Foundation/Foundation.h>

NSDictionary<NSString *, NSData *> *SignFixCollectEntitlements(NSString *dirPath);
NSDictionary<NSString *, NSData *> *collectOriginalEntitlementsWithMobileProvision(NSString *appDir);
BOOL SignFixMachOFilesInDirectory(NSString *dirPath, NSDictionary<NSString *, NSData *> *entMap, NSString **logSummary);
