#import "hooks.h"

%hook UIApplication

- (BOOL)canOpenURL:(NSURL*)url {
    if(url) {
        NSString* urlString = [url absoluteString];
        NSString* scheme = [[url scheme] lowercaseString];

        for(NSString* banned in [DetectionSignatures bannedURLSchemes]) {
            if([urlString hasPrefix:banned]) {
                DLog(@"Blocked URL scheme: %@", urlString);
                return NO;
            }
        }

        if(scheme) {
            for(NSString* banned in [DetectionSignatures bannedURLSchemes]) {
                NSString* bannedScheme = [banned stringByReplacingOccurrencesOfString:@"://" withString:@""];
                if([scheme isEqualToString:bannedScheme]) {
                    DLog(@"Blocked URL scheme: %@", scheme);
                    return NO;
                }
            }
        }
    }
    return %orig;
}

- (BOOL)openURL:(NSURL*)url {
    if(url) {
        NSString* urlString = [url absoluteString];
        for(NSString* banned in [DetectionSignatures bannedURLSchemes]) {
            if([urlString hasPrefix:banned]) {
                return NO;
            }
        }
    }
    return %orig;
}

- (void)openURL:(NSURL*)url options:(NSDictionary*)options completionHandler:(void (^)(BOOL))completion {
    if(url) {
        NSString* urlString = [url absoluteString];
        for(NSString* banned in [DetectionSignatures bannedURLSchemes]) {
            if([urlString hasPrefix:banned]) {
                if(completion) completion(NO);
                return;
            }
        }
    }
    %orig;
}

%end

%ctor {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @try {
            if(andromeda_shouldInitHooks() && andromeda_prefEnabled(@"Hook_URLScheme")) {
                DLog(@"module URLScheme: init");
                %init;
                DLog(@"module URLScheme: done");
            }
        } @catch(NSException *e) {}
    });
}

void andromeda_hook_URLScheme(void) {}
