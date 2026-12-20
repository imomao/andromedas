#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>

#import "../common.h"
#import "hooks/hooks.h"
#import <Andromeda.h>
#import "policy/crash_guard.h"
#include <time.h>

#define ANDROMEDA_MARK_DIR @"/var/jb/var/mobile/Library/Caches/com.andromeda.bypass"

static BOOL andromeda_hookEnabled(NSString* key) {
    NSNumber* val = andromeda_prefs()[key];
    if(!val) return YES;
    return [val boolValue];
}

static void andromeda_runHook(NSString* prefKey, void (^block)(void), NSString* name) {
    if(andromeda_hookEnabled(prefKey)) {
        DLog(@"hook %@: ON", name);
        @try { block(); }
        @catch(NSException *e) { NSLog(@"[Andromeda] %@ err: %@", name, e); }
    } else {
        DLog(@"hook %@: OFF", name);
    }
}

static void andromeda_mark(NSString* bundleId, NSString* decision) {
    DLog(@"%@ -> %@", bundleId, decision);
    @try {
        if(!bundleId) bundleId = @"unknown";
        [[NSFileManager defaultManager] createDirectoryAtPath:ANDROMEDA_MARK_DIR
                                 withIntermediateDirectories:YES attributes:nil error:NULL];
        NSDictionary* p = andromeda_prefs();
        NSString* body = [NSString stringWithFormat:
            @"app=%@\nGlobal_Enabled=%@\nAutoPatch_Enabled=%@\nApplyToAll=%@\nDebug=%@\nprefsCount=%lu\ndecision=%@\n",
            bundleId,
            p[@"Global_Enabled"], p[@"AutoPatch_Enabled"],
            p[@"Global_ApplyToAll"], p[@"Debug_Mode"],
            (unsigned long)p.count, decision];
        NSString* path = [ANDROMEDA_MARK_DIR stringByAppendingPathComponent:
            [bundleId stringByAppendingString:@".txt"]];
        [body writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    } @catch(NSException *e) {}
}

static void andromeda_clear_crash_guard(void) {
    const char* home = getenv("HOME");
    if(!home || home[0] != '/') home = [NSHomeDirectory() fileSystemRepresentation];
    if(!home || home[0] != '/') return;
    char path[1024];
    if(core_guard_build_path(home, path, sizeof(path))) unlink(path);
}

static void andromeda_prefs_changed(CFNotificationCenterRef center, void* observer,
                                    CFNotificationName name, const void* object,
                                    CFDictionaryRef info) {
    @try { [_andromeda loadPreferences]; } @catch(NSException *e) {}
}

__attribute__((constructor)) static void andromeda_main_ctor(void) {
    NSLog(@"[Andromeda] ctor enter pid=%d", getpid());
    @try {
        NSLog(@"[Andromeda] main bundle=%@", [[NSBundle mainBundle] bundleIdentifier]);
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL,
            andromeda_prefs_changed, CFSTR("com.andromeda.bypass/settingsChanged"), NULL,
            CFNotificationSuspensionBehaviorDeliverImmediately);

        NSString* bundleIdentifier = [[NSBundle mainBundle] bundleIdentifier];
        if(!bundleIdentifier) return;

        if([bundleIdentifier hasPrefix:@"com.andromeda"]) return;

        NSNumber* globalEnabled = andromeda_prefs()[@"Global_Enabled"];
        if(globalEnabled && ![globalEnabled boolValue]) {
            andromeda_clear_crash_guard();
            andromeda_mark(bundleIdentifier, @"skip:Global_Enabled");
            return;
        }

        NSNumber* autoPatch = andromeda_prefs()[@"AutoPatch_Enabled"];
        if(autoPatch && ![autoPatch boolValue]) {
            andromeda_mark(bundleIdentifier, @"skip:AutoPatch_Enabled");
            return;
        }

        BOOL applyToAll = [andromeda_prefs()[@"Global_ApplyToAll"] boolValue];
        BOOL debugMode = [andromeda_prefs()[@"Debug_Mode"] boolValue];

        BOOL isDating = [[AndromedaCore sharedInstance] isDatingApp];
        BOOL isSocial = [[AndromedaCore sharedInstance] isSocialApp];
        BOOL isProtected = isDating || isSocial;

        NSString* appKey = [@"App_" stringByAppendingString:bundleIdentifier];
        id appOverride = andromeda_prefs()[appKey];
        BOOL hasAppOverride = (appOverride != nil);
        if(hasAppOverride) {
            // The per-app switch wins over everything except the master switches.
            isProtected = [appOverride boolValue];
            if(!isProtected) {
                andromeda_mark(bundleIdentifier, @"skip:app-disabled");
                return;
            }
        }

        DLog(@"prefs count=%lu app=%@ applyAll=%@ debug=%@",
             (unsigned long)andromeda_prefs().count, appOverride ?: @"nil",
             applyToAll ? @"YES" : @"NO", debugMode ? @"YES" : @"NO");

        if(!isProtected && !debugMode && !applyToAll) {
            andromeda_mark(bundleIdentifier, @"skip:not-in-app-list");
            return;
        }

        NSString* executablePath = [[NSBundle mainBundle] executablePath];
        BOOL isSystemProcess = NO;
        if(executablePath) {
            isSystemProcess = ([executablePath hasPrefix:@"/Applications"]
            || [executablePath hasPrefix:@"/System"]
            || [executablePath hasPrefix:@"/private/preboot"]
            || [executablePath hasPrefix:@"/usr/libexec"]
            || [executablePath hasPrefix:@"/usr/bin"]
            || [executablePath hasPrefix:@"/usr/sbin"]
            || [executablePath hasPrefix:@"/var/jb"]);
        }

        if(isSystemProcess) {
            andromeda_mark(bundleIdentifier, @"skip:system-process");
            return;
        }

        if([bundleIdentifier hasPrefix:@"com.apple"]
        || [bundleIdentifier hasPrefix:@"org.coolstar"]
        || [bundleIdentifier hasPrefix:@"me.jjolano"]
        || [bundleIdentifier hasPrefix:@"com.saurik"]) {
            andromeda_mark(bundleIdentifier, @"skip:excluded-prefix");
            return;
        }

        NSString* guardHome = nil;
        int64_t guardStart = 0;
        const char* homePath = getenv("HOME");
        if(!homePath || homePath[0] != '/') homePath = [NSHomeDirectory() fileSystemRepresentation];
        if(homePath && homePath[0] == '/') {
            guardHome = [NSString stringWithUTF8String:homePath];
        }
        if(guardHome) {
            core_guard_state_t guardState;
            core_guard_decision_t guardDecision = core_guard_begin_launch(guardHome.UTF8String,
                                                                          CORE_RULE_STANDARD,
                                                                          (int64_t)time(NULL),
                                                                          (int32_t)getpid(),
                                                                          &guardState);
            if(!guardDecision.use_corenext) {
                andromeda_mark(bundleIdentifier, @"skip:crash-guard");
                return;
            }
            guardStart = guardState.start_sec;
        }

        andromeda_mark(bundleIdentifier, @"install:begin");

        // Install the C hooks now so the app sees the tweak hidden from the
        // start. The class scans and the ObjC modules stay deferred.
        @try {
                DLog(@"install:start");
                [[DeviceFingerprintSpoofer sharedInstance] reloadFromPreferences:andromeda_prefs()];

                andromeda_runHook(@"Hook_DetectionBypass", ^{ andromeda_hook_DetectionBypass(); }, @"DetectionBypass");
                andromeda_runHook(@"Hook_Filesystem", ^{ andromeda_hook_Filesystem(); }, @"Filesystem");
                andromeda_runHook(@"Hook_Dyld", ^{ andromeda_hook_Dyld(); }, @"Dyld");
                andromeda_runHook(@"Hook_AntiDebug", ^{ andromeda_hook_AntiDebug(); }, @"AntiDebug");
                andromeda_runHook(@"Hook_DeviceCheck", ^{ andromeda_hook_DeviceCheck(); }, @"DeviceCheck");
                andromeda_runHook(@"Hook_Sandbox", ^{ andromeda_hook_Sandbox(); }, @"Sandbox");
                andromeda_runHook(@"Hook_EnvVars", ^{ andromeda_hook_EnvVars(); }, @"EnvVars");
                andromeda_runHook(@"Hook_MachBootstrap", ^{ andromeda_hook_MachBootstrap(); }, @"MachBootstrap");
                andromeda_runHook(@"Hook_ObjCRuntime", ^{ andromeda_hook_ObjCRuntime(); }, @"ObjCRuntime");
                andromeda_runHook(@"Hook_Syscall", ^{ andromeda_hook_Syscall(); }, @"Syscall");
                andromeda_runHook(@"Hook_Behavioral", ^{ andromeda_hook_Behavioral(); }, @"Behavioral");
                andromeda_runHook(@"Hook_UIImage", ^{ andromeda_hook_UIImage(); }, @"UIImage");
                andromeda_runHook(@"Hook_HardwareFingerprint", ^{ andromeda_hook_HardwareFingerprint(); }, @"HardwareFingerprint");
                andromeda_runHook(@"Hook_IOKit", ^{ andromeda_hook_IOKit(); }, @"IOKit");
                andromeda_runHook(@"Hook_MobileGestalt", ^{ andromeda_hook_MobileGestalt(); }, @"MobileGestalt");
                andromeda_runHook(@"Hook_NetworkInterface", ^{ andromeda_hook_NetworkInterface(); }, @"NetworkInterface");
                andromeda_runHook(@"Hook_Sensors", ^{ andromeda_hook_Sensors(); }, @"Sensors");
                andromeda_runHook(@"Hook_ProcFiles", ^{ andromeda_hook_ProcFiles(); }, @"ProcFiles");
                andromeda_runHook(@"Hook_IOHID", ^{ andromeda_hook_IOHID(); }, @"IOHID");

                andromeda_runHook(@"Hook_ProcessHiding", ^{ andromeda_hook_ProcessHiding(); }, @"ProcessHiding");
                andromeda_runHook(@"Hook_FridaBypass", ^{ andromeda_hook_FridaBypass(); }, @"FridaBypass");
                andromeda_runHook(@"Hook_DynamicHooker", ^{ andromeda_hook_DynamicHooker(); }, @"DynamicHooker");
                andromeda_runHook(@"Hook_AppAttest", ^{ andromeda_hook_AppAttestBypass_install(); }, @"AppAttestBypass");
                andromeda_runHook(@"Hook_URLScheme", ^{ andromeda_hook_URLSchemeBypass_install(); }, @"URLSchemeBypass");

                if(isDating && andromeda_hookEnabled(@"Hook_DatingApps")) {
                    @try { andromeda_hook_DatingApps(); } @catch(NSException *e) {}
                }
                if(isSocial && andromeda_hookEnabled(@"Hook_SocialApps")) {
                    @try { andromeda_hook_SocialApps(); } @catch(NSException *e) {}
                }

                if([andromeda_prefs()[@"Adaptive_Mode"] boolValue]) {
                    andromeda_runHook(@"Adaptive_Mode", ^{ andromeda_hook_Adaptive(); }, @"Adaptive");
                }

                andromeda_mark(bundleIdentifier, @"install:done");

                if(guardStart > 0 && guardHome) {
                    int32_t selfPid = (int32_t)getpid();
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                                 (int64_t)(CORE_GUARD_ALIVE_SECONDS + 1) * NSEC_PER_SEC),
                                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                        (void)core_guard_mark_alive_file(guardHome.UTF8String, guardStart,
                                                         selfPid, (int64_t)time(NULL));
                    });
                }
        } @catch(NSException *e) {
                andromeda_mark(bundleIdentifier, @"install:exception");
        }
    } @catch(NSException *e) {
        andromeda_mark([[NSBundle mainBundle] bundleIdentifier], @"ctor:exception");
    }
}
