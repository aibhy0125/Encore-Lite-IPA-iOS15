#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

void TraceSetup(void);
void TraceLog(NSString *fmt, ...);
void TraceStage(NSString *stage);
NSString *TraceLogPath(void);
BOOL TraceDetectsLastCrash(NSString **summaryOut);
NSString *TraceReadLogTail(NSUInteger maxBytes);
void TraceBeginRun(void);
void TraceEndRun(BOOL ok);

#ifdef __cplusplus
}
#endif
