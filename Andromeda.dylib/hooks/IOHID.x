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
    @try {
        if(andromeda_shouldInitHooks() && andromeda_prefEnabled(@"Hook_IOHID")) {
            %init;
        }
    } @catch(NSException *e) {}
}

void andromeda_hook_IOHID(void) {}
