#import "Headers/AndromedaCore.h"
#import "Headers/DetectionSignatures.h"
#import "../common.h"
#import "../Andromeda.dylib/policy/path_norm.h"
#import <dlfcn.h>
#import <sys/stat.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <objc/runtime.h>

static NSArray* g_prefixes;
static NSArray* g_namePrefixes;
static NSArray* g_suffixes;
static NSArray* g_containing;
static volatile int g_cacheReady = 0;
static uintptr_t g_mainStart;
static uintptr_t g_mainEnd;
static dispatch_queue_t g_cacheQueue;

static void andromeda_build_path_cache(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableArray* a = [NSMutableArray array];
        [a addObjectsFromArray:[DetectionSignatures jailbreakPaths_fs]];
        for(NSString* s in [DetectionSignatures jailbreakSymlinks]) {
            char r[PATH_MAX];
            if(realpath(s.UTF8String, r)) [a addObject:@(r)];
        }
        g_prefixes = [a copy];

        g_namePrefixes = [[DetectionSignatures jailbreakPaths_prefix] copy];
        g_suffixes = [[DetectionSignatures jailbreakPaths_suffix] copy];
        g_containing = [[DetectionSignatures jailbreakPaths_containing] copy];

        const struct mach_header_64* h = (const struct mach_header_64*)_dyld_get_image_header(0);
        if(h) {
            g_mainStart = (uintptr_t)h;
            const struct load_command* c = (const struct load_command*)(g_mainStart + sizeof(struct mach_header_64));
            for(uint32_t i = 0; i < h->ncmds; i++) {
                if(c->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* s = (const struct segment_command_64*)c;
                    if(strcmp(s->segname, "__TEXT") == 0) {
                        g_mainEnd = g_mainStart + s->vmsize;
                        break;
                    }
                }
                c = (const struct load_command*)((uintptr_t)c + c->cmdsize);
            }
            if(!g_mainEnd) g_mainEnd = g_mainStart + 0x10000000;
        }

        g_cacheReady = 1;
    });
}

static inline BOOL andromeda_hasJailbreakLead(NSString* path) {
    return [path hasPrefix:@"/var/jb"]
        || [path hasPrefix:@"/usr"]
        || [path hasPrefix:@"/Library"]
        || [path hasPrefix:@"/private/preboot"]
        || [path hasPrefix:@"/.installed"]
        || [path hasPrefix:@"/bin"]
        || [path hasPrefix:@"/sbin"]
        || [path hasPrefix:@"/etc"]
        || [path hasPrefix:@"/var/lib"]
        || [path hasPrefix:@"/cores"]
        || [path hasPrefix:@"/Applications"];
}

@implementation AndromedaCore {
    NSDictionary* _prefs;
    NSArray* _appSpecificBypasses;
    NSMutableSet* _enabledHooks;
}

+ (instancetype)sharedInstance {
    static AndromedaCore* instance = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        instance = [[AndromedaCore alloc] init];
    });
    return instance;
}

- (instancetype)init {
    if(self = [super init]) {
        _enabledHooks = [NSMutableSet set];
        static dispatch_once_t queueOnce;
        dispatch_once(&queueOnce, ^{
            g_cacheQueue = dispatch_queue_create("com.andromeda.cache", DISPATCH_QUEUE_SERIAL);
        });
        dispatch_async(g_cacheQueue, ^{ andromeda_build_path_cache(); });
        [self loadPreferences];
    }
    return self;
}

- (NSString*)bundleIdentifier {
    return [[NSBundle mainBundle] bundleIdentifier] ?: @"com.unknown.app";
}

- (NSString*)executablePath {
    return [[NSBundle mainBundle] executablePath] ?: @"/unknown";
}

- (BOOL)isSystemApp {
    NSString* path = self.executablePath;
    return [path hasPrefix:@"/Applications"]
        || [path hasPrefix:@"/System"]
        || [path hasPrefix:@"/private/preboot"]
        || [path hasPrefix:@"/var/jb"];
}

- (BOOL)isDatingApp {
    return [self isDatingAppBundleId:self.bundleIdentifier];
}

- (BOOL)isSocialApp {
    return [self isSocialAppBundleId:self.bundleIdentifier];
}

- (BOOL)isProtectedApp {
    return self.isDatingApp || self.isSocialApp;
}

- (BOOL)isDatingAppBundleId:(NSString*)bundleId {
    NSDictionary* datingApps = [DetectionSignatures datingAppBundleIds];
    for(NSString* category in datingApps) {
        if([datingApps[category] containsObject:bundleId]) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)isSocialAppBundleId:(NSString*)bundleId {
    NSDictionary* socialApps = [DetectionSignatures socialAppBundleIds];
    for(NSString* category in socialApps) {
        if([socialApps[category] containsObject:bundleId]) {
            return YES;
        }
    }
    return NO;
}

- (NSDictionary*)preferences {
    return _prefs;
}

- (NSArray*)appSpecificBypasses {
    return _appSpecificBypasses;
}

- (void)loadPreferences {
    // The settings file is the single source of truth. On rootless the shared
    // tweak prefs live under /var/jb, which the app sandbox can read.
    // Do not use CFPreferences here: inside an app sandbox it points at the
    // app container, not the shared file.
    NSMutableDictionary* merged = [NSMutableDictionary dictionary];
    NSDictionary* filePrefs = [NSDictionary dictionaryWithContentsOfFile:@ANDROMEDA_PREFS];
    if(filePrefs.count) [merged addEntriesFromDictionary:filePrefs];

    // The settings app writes through cfprefsd too. Take those values when
    // they exist, so the per-app switches always reach the tweak.
    CFDictionaryRef shared = CFPreferencesCopyMultiple(NULL, CFSTR(BUNDLE_ID),
                                                      kCFPreferencesCurrentUser,
                                                      kCFPreferencesAnyHost);
    if(shared) {
        [merged addEntriesFromDictionary:(__bridge NSDictionary*)shared];
        CFRelease(shared);
    }

    if(merged.count) {
        _prefs = merged;
        return;
    }

    _prefs = @{
        @"Global_Enabled": @YES,
        @"AutoPatch_Enabled": @YES,
        @"Hook_Filesystem": @YES,
        @"Hook_Dyld": @YES,
        @"Hook_AntiDebug": @YES,
        @"Hook_DeviceCheck": @YES,
        @"Hook_AppAttest": @YES,
        @"Hook_HardwareFingerprint": @YES,
        @"Hook_IOKit": @YES,
        @"Hook_Sandbox": @YES,
        @"Hook_SymLookup": @YES,
        @"Hook_URLScheme": @YES,
        @"Hook_EnvVars": @YES,
        @"Hook_MachBootstrap": @YES,
        @"Hook_ObjCRuntime": @YES,
        @"Hook_Syscall": @YES,
        @"Hook_TweakClasses": @YES,
        @"Hook_Behavioral": @YES,
        @"Hook_VnodeBypass": @YES,
        @"Hook_UIImage": @YES,
        @"Adaptive_Mode": @NO,
        @"Adaptive_Log": @YES,
        @"Strengths_DatingApps": @"maximum",
        @"Strengths_SocialApps": @"high"
    };
}

- (BOOL)isPathRestricted:(NSString*)path {
    if(!path || !g_cacheReady) return NO;

    const char* raw = path.UTF8String;
    if(!raw) return NO;

    if(core_path_is_restricted(raw)) return YES;

    char cleaned[PATH_MAX];
    NSString* checkPath = path;
    if(core_path_normalize(raw, cleaned, sizeof(cleaned))) {
        checkPath = @(cleaned);
    }

    NSString* canonical = checkPath;
    if([canonical hasPrefix:@"/private/var/"]) {
        canonical = [canonical substringFromIndex:8];
    }

    if(andromeda_hasJailbreakLead(checkPath) || andromeda_hasJailbreakLead(canonical)) {
        for(NSString* jbPath in g_prefixes) {
            if([checkPath hasPrefix:jbPath] || [checkPath isEqualToString:jbPath]) return YES;
            if([canonical hasPrefix:jbPath] || [canonical isEqualToString:jbPath]) return YES;
        }
    }

    for(NSString* containingPart in g_containing) {
        if([checkPath rangeOfString:containingPart options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
        if([canonical rangeOfString:containingPart options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }

    return [self isPathJailbreakRelated:checkPath] || [self isPathJailbreakRelated:canonical];
}

- (BOOL)isPathJailbreakRelated:(NSString*)path {
    if(!path || !g_cacheReady) return NO;
    NSString* last = [path lastPathComponent];
    for(NSString* p in g_namePrefixes) {
        if([last hasPrefix:p]) return YES;
    }
    for(NSString* s in g_suffixes) {
        if([path hasSuffix:s]) return YES;
    }
    return NO;
}

- (BOOL)isAddrExternal:(const void*)addr {
    if(!addr) return YES;
    if(!g_mainStart) return YES;
    uintptr_t a = (uintptr_t)addr;
    return !(a >= g_mainStart && a < g_mainEnd);
}

- (BOOL)shouldDisableTweakForApp:(NSString*)bundleId {
    if([self isDatingAppBundleId:bundleId]) return YES;
    if([self isSocialAppBundleId:bundleId]) return YES;
    return NO;
}

@end
