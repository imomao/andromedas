#import "hooks.h"
#import <Andromeda.h>

void andromeda_hook_Adaptive(void) {
    NSString *bundleID = [[NSBundle mainBundle] bundleIdentifier];
    if (!bundleID) return;

    // Run the scan after launch, not during the dylib constructor.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSLog(@"[Andromeda Adaptive] Starting adaptive scan for %@", bundleID);

        [[AdaptiveScanner sharedInstance] scanAndHookTargetAppWithCompletion:^(NSArray<NSString *> *selectors, NSArray<NSString *> *classes) {
            NSLog(@"[Andromeda Adaptive] Completed for %@: %lu selectors, %lu classes",
                  bundleID,
                  (unsigned long)selectors.count,
                  (unsigned long)classes.count);
        }];
    });
}
