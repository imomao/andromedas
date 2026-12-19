#import "hooks.h"

%hook UIKeyboardImpl
- (BOOL)isAutoFillMode {
    return NO;
}
%end

%hook UIPasteboard
- (BOOL)hasStrings {
    return %orig;
}
- (NSInteger)changeCount {
    return %orig;
}
%end

%ctor {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @try {
            if(andromeda_shouldInitHooks() && andromeda_prefEnabled(@"Hook_IOHID")) {
                DLog(@"module IOHID: init");
                %init;
                DLog(@"module IOHID: done");
            }
        } @catch(NSException *e) {}
    });
}

void andromeda_hook_IOHID(void) {}
