#import "AppDelegate.h"
#import "ViewController.h"
#import "TraceLog.h"
@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    TraceSetup();
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    ViewController *vc = [ViewController new];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    self.window.rootViewController = nav;
    self.window.backgroundColor = UIColor.systemGroupedBackgroundColor;
    [self.window makeKeyAndVisible];
    return YES;
}
@end
