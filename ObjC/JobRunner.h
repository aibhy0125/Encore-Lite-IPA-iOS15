#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface JobRunner : NSObject
+ (NSDictionary<NSString *, id> *)inspectDevice;
+ (nullable NSString *)supportedComponentKeyForVersion:(uint32_t)packed;

// Runs synchronously on a background thread. Returns nil and fills error on failure.
+ (NSDictionary<NSString *, id> *)runWithInput:(NSString *)inputPath progress:(void (^)(NSString *, double))progress;

+ (BOOL)cleanCache;
@end

NS_ASSUME_NONNULL_END
