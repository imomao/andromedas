// Andromeda bypass layer for CoreNext.
// Ported from the Andromeda tweak (Andromeda.dylib/hooks and
// Andromeda.framework) and adapted to CoreNext's Objective-C runtime
// swizzling and dyld symbol rebinding model.
// BSD 3-Clause License. See the repository LICENSE and NOTICE files.

#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#include <mach/kern_return.h>
#include <mach/mach_types.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "../../include/core_pac.h"
#include "../policy/path_norm.h"
#include "core_andromeda.h"
#include "core_hooks.h"
#include "core_objc.h"

typedef mach_port_t am_io_entry_t;
typedef uint32_t am_io_option_t;

#ifndef IFT_ETHER_VLAN
#define IFT_ETHER_VLAN 0xec
#endif

static NSString *g_model = nil;
static NSString *g_product_type = nil;
static NSString *g_os_version = nil;
static NSString *g_build_version = nil;
static NSString *g_device_name = nil;
static NSString *g_udid = nil;
static NSString *g_serial_number = nil;
static NSString *g_ecid = nil;
static NSString *g_mlb_serial = nil;
static NSString *g_wifi_mac = nil;
static NSString *g_bt_mac = nil;
static NSString *g_resolution = nil;
static NSString *g_adv_uuid = nil;
static NSNumber *g_battery_level = nil;
static uint8_t g_wifi_mac_bytes[6];
static _Atomic bool g_overrides_ready = false;
static _Atomic bool g_installed = false;

/* Original C functions, resolved once. */
static int (*g_orig_uname)(struct utsname *) = NULL;
static int (*g_orig_getifaddrs)(struct ifaddrs **) = NULL;
static CFTypeRef (*g_orig_MGCopyAnswer)(CFStringRef) = NULL;
static CFTypeRef (*g_orig_io_reg_prop)(am_io_entry_t, CFStringRef, CFAllocatorRef, am_io_option_t) = NULL;
static kern_return_t (*g_orig_io_reg_props)(am_io_entry_t, CFMutableDictionaryRef *, CFAllocatorRef, am_io_option_t) = NULL;
static CFTypeRef (*g_orig_sectask_copy)(void *, CFTypeRef, void *) = NULL;
static int (*g_orig_setenv)(const char *, const char *, int) = NULL;
static int (*g_orig_unsetenv)(const char *) = NULL;
static void *(*g_orig_dlopen)(const char *, int) = NULL;
static int (*g_orig_statvfs)(const char *, struct statvfs *) = NULL;
static int (*g_orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int (*g_orig_getattrlist)(const char *, struct attrlist *, void *, size_t, unsigned long) = NULL;
static const char **(*g_orig_objc_copyImageNames)(unsigned int *) = NULL;
static const char *(*g_orig_class_getImageName)(Class) = NULL;

/* ------------------------------------------------------------------------- */
/* Device profile (Andromeda DeviceFingerprintSpoofer)                       */
/* ------------------------------------------------------------------------- */

static NSString *am_random_string(const char *alphabet, NSUInteger len) {
    NSString *chars = [NSString stringWithUTF8String:alphabet];
    NSMutableString *out = [NSMutableString stringWithCapacity:len];
    for (NSUInteger i = 0; i < len; i++) {
        unichar c = [chars characterAtIndex:arc4random_uniform((uint32_t)chars.length)];
        [out appendFormat:@"%C", c];
    }
    return [out copy];
}

static void am_parse_mac(const char *mac, uint8_t out[6]) {
    if (!mac) return;
    unsigned int b[6] = {0};
    if (sscanf(mac, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        for (int i = 0; i < 6; i++) out[i] = (uint8_t)b[i];
    }
}

static void am_profile_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *profiles = @[
            @{ @"model": @"iPhone14,2", @"productType": @"iPhone14,2", @"osVersion": @"18.4.1",
               @"buildVersion": @"22E240", @"resolution": @"1170x2532" },
            @{ @"model": @"iPhone14,3", @"productType": @"iPhone14,3", @"osVersion": @"18.4.1",
               @"buildVersion": @"22E240", @"resolution": @"1284x2778" },
            @{ @"model": @"iPhone15,2", @"productType": @"iPhone15,2", @"osVersion": @"18.5",
               @"buildVersion": @"22F76", @"resolution": @"1290x2796" },
            @{ @"model": @"iPhone15,3", @"productType": @"iPhone15,3", @"osVersion": @"18.5",
               @"buildVersion": @"22F76", @"resolution": @"1290x2796" },
            @{ @"model": @"iPhone16,1", @"productType": @"iPhone16,1", @"osVersion": @"18.3.1",
               @"buildVersion": @"22D63", @"resolution": @"1179x2556" }
        ];
        NSDictionary *base = profiles[arc4random_uniform((uint32_t)profiles.count)];
        g_model = base[@"model"];
        g_product_type = base[@"productType"];
        g_os_version = base[@"osVersion"];
        g_build_version = base[@"buildVersion"];
        g_resolution = base[@"resolution"];
        g_device_name = @"iPhone";
        g_adv_uuid = [[NSUUID UUID] UUIDString];
        g_battery_level = @(arc4random_uniform(80) + 20);
        g_udid = am_random_string("0123456789ABCDEF", 40);
        g_serial_number = am_random_string("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 12);
        g_ecid = am_random_string("0123456789ABCDEF", 16);
        g_mlb_serial = [NSString stringWithFormat:@"F2LQ%@", am_random_string("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 11)];
        g_wifi_mac = [NSString stringWithFormat:@"%@:%@:%@:%@:%@:%@",
                      am_random_string("0123456789ABCDEF", 2), am_random_string("0123456789ABCDEF", 2),
                      am_random_string("0123456789ABCDEF", 2), am_random_string("0123456789ABCDEF", 2),
                      am_random_string("0123456789ABCDEF", 2), am_random_string("0123456789ABCDEF", 2)];
        g_bt_mac = [NSString stringWithFormat:@"%@:%@:%@:%@:%@:%@",
                    am_random_string("0123456789ABCDEF", 2), am_random_string("0123456789ABCDEF", 2),
                    am_random_string("0123456789ABCDEF", 2), am_random_string("0123456789ABCDEF", 2),
                    am_random_string("0123456789ABCDEF", 2), am_random_string("0123456789ABCDEF", 2)];
        am_parse_mac(g_wifi_mac.UTF8String, g_wifi_mac_bytes);
    });
}

const char *core_andromeda_device_model(void) { am_profile_init(); return g_model.UTF8String; }
const char *core_andromeda_os_version(void) { am_profile_init(); return g_os_version.UTF8String; }
const char *core_andromeda_build_version(void) { am_profile_init(); return g_build_version.UTF8String; }
const char *core_andromeda_udid(void) { am_profile_init(); return g_udid.UTF8String; }
const char *core_andromeda_serial_number(void) { am_profile_init(); return g_serial_number.UTF8String; }
const char *core_andromeda_ecid(void) { am_profile_init(); return g_ecid.UTF8String; }
const char *core_andromeda_mlb_serial(void) { am_profile_init(); return g_mlb_serial.UTF8String; }
const char *core_andromeda_wifi_mac(void) { am_profile_init(); return g_wifi_mac.UTF8String; }
const char *core_andromeda_device_name(void) { am_profile_init(); return g_device_name.UTF8String; }

/* ------------------------------------------------------------------------- */
/* Shared lists and helpers                                                  */
/* ------------------------------------------------------------------------- */

bool core_andromeda_env_name_blocked(const char *name) {
    if (!name || !name[0]) return false;
    static const char *const kBlocked[] = {
        "LD_PRELOAD", "CYDIA", "Substrate", "SileoClient", "ZebraClient",
        "_MSSafeMode", "_SafeMode", "_SubstituteSafeMode", "MSSafeMode", "SafeMode",
        "Jailbreak", "JB_ROOT", "__XINA", "CHOICY", "PALERA1N",
        "FRIDA", "FRIDA_SERVER", "FRIDA_VERSION",
        "_SubstrateLoader", "LIBSubstitute", "_SubstituteLoader", "_TweakInject",
        "ELLEKIT", "LIBHOOKER", "SubstrateLoader", "SubstituteLoader"
    };
    if (strncmp(name, "DYLD_", 5) == 0) return true;
    for (size_t i = 0; i < sizeof(kBlocked) / sizeof(kBlocked[0]); i++) {
        if (strcmp(name, kBlocked[i]) == 0) return true;
    }
    return false;
}

static bool am_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, n) == 0) return true;
    }
    return false;
}

bool core_andromeda_is_jb_process_name(const char *name) {
    if (!name || !name[0]) return false;
    static const char *const kProc[] = {
        "frida", "cycript", "sshd", "ssh", "dropbear", "sftp", "scp",
        "dpkg", "apt-get", "apt", "cydia", "sileo", "zebra", "filza",
        "newterm", "mterminal", "androguard", "SSLKillSwitch", "sslkillswitch",
        "substrate", "substitute", "ellekit", "libhooker"
    };
    for (size_t i = 0; i < sizeof(kProc) / sizeof(kProc[0]); i++) {
        if (am_contains_ci(name, kProc[i])) return true;
    }
    return false;
}

bool core_andromeda_entitlement_blocked(const char *entitlement) {
    if (!entitlement || !entitlement[0]) return false;
    static const char *const kEnt[] = {
        "get-task-allow", "task_for_pid-allow",
        "dynamic-codesigning", "platform-application"
    };
    for (size_t i = 0; i < sizeof(kEnt) / sizeof(kEnt[0]); i++) {
        if (strstr(entitlement, kEnt[i]) != NULL) return true;
    }
    return false;
}

static bool am_is_suspicious_lib_name(const char *name) {
    if (!name || !name[0]) return false;
    if (core_objc_is_hidden_image_path(name)) return true;
    static const char *const kBad[] = {
        "Substrate", "substitute", "TweakInject", "MobileSubstrate",
        "CydiaSubstrate", "libsubstrate", "libsubstitute", "SubstrateLoader",
        "SubstrateInserter", "substitute-loader", "SubstrateInserter",
        "ellekit", "libhooker", "Cephei", "preferenceloader", "PreferenceLoader",
        "rocketbootstrap", "AppList", "Flipswitch", "Activator", "Crane",
        "Watusi", "iGameGod", "Hestia", "Shadow", "A-Bypass", "ABypass",
        "FlyJB", "KernBypass", "Liberty", "Choicy", "HideJB", "vnodebypass",
        "SSLKillSwitch", "sslkillswitch", "FridaGadget", "frida-agent",
        "frida-server", "libcycript", "cycript", "Andromeda",
        "DynamicLibraries", "PreferenceBundles"
    };
    for (size_t i = 0; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
        if (strstr(name, kBad[i]) != NULL) return true;
    }
    return false;
}

static bool am_is_jb_scheme(NSString *scheme) {
    if (!scheme) return false;
    NSString *low = [scheme lowercaseString];
    static const char *const kSchemes[] = {
        "cydia", "sileo", "zbra", "zebra", "apt", "filza", "icleaner",
        "undecimus", "newterm", "mterminal", "activator", "ssh", "openssh",
        "santander", "cydia+package", "sileo+package", "zbra+package",
        "com+sileo", "com+cydia"
    };
    const char *s = low.UTF8String;
    if (!s) return false;
    for (size_t i = 0; i < sizeof(kSchemes) / sizeof(kSchemes[0]); i++) {
        if (strcmp(s, kSchemes[i]) == 0) return true;
    }
    return false;
}

static bool am_is_jb_bundle_id(NSString *bundle_id) {
    if (!bundle_id) return false;
    NSString *low = [bundle_id lowercaseString];
    static const char *const kIds[] = {
        "cydia", "sileo", "zebra", "filza", "terminal", "newterm", "mterminal",
        "ssh", "dropbear", "activator", "flipswitch", "substrate", "substitute",
        "ellekit", "libhooker", "preferenceloader", "rocketbootstrap",
        "applist", "cephei", "frida", "cycript", "sslkillswitch", "opa334",
        "dopamine", "trollstore", "unc0ver", "palera1n", "checkra1n"
    };
    const char *s = low.UTF8String;
    if (!s) return false;
    for (size_t i = 0; i < sizeof(kIds) / sizeof(kIds[0]); i++) {
        if (strstr(s, kIds[i]) != NULL) return true;
    }
    return false;
}

static bool am_ns_is_restricted(id path) {
    if (!path || ![path isKindOfClass:[NSString class]]) return false;
    const char *u = [(NSString *)path UTF8String];
    return u && core_path_is_restricted(u);
}

static bool am_url_is_restricted(id url) {
    if (!url || ![url isKindOfClass:[NSURL class]]) return false;
    NSString *p = [(NSURL *)url path];
    return p ? am_ns_is_restricted(p) : false;
}

static NSError *am_read_error(NSString *path) {
    NSDictionary *info = path ? @{ NSFilePathErrorKey : path } : nil;
    return [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:info];
}

/* Swizzle helper. Returns false when the class/method is missing or the
 * implementation is already installed. */
static bool am_swizzle(const char *cls_name, bool meta, const char *sel_name,
                       IMP repl, IMP *out_orig) {
    if (!cls_name || !sel_name || !repl) return false;
    Class cls = objc_getClass(cls_name);
    if (!cls) return false;
    Class target = meta ? object_getClass(cls) : cls;
    SEL sel = sel_registerName(sel_name);
    Method m = class_getInstanceMethod(target, sel);
    if (!m) return false;
    IMP cur = method_getImplementation(m);
    if (cur == repl) return false;
    IMP old = method_setImplementation(m, repl);
    if (out_orig) *out_orig = old;
    core_objc_record_swizzle(repl, old);
    return true;
}

/* ------------------------------------------------------------------------- */
/* Generic table hooks from Andromeda DeviceCheck/DatingApps/SocialApps      */
/* ------------------------------------------------------------------------- */

typedef struct {
    const char *cls;
    bool meta;
    const char *sel;
    int kind;
} am_hook_entry_t;

static BOOL am_ret_no(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return NO;
}

static BOOL am_ret_yes(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static id am_ret_nil(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return nil;
}

static NSDictionary *am_fp_dictionary(void) {
    am_profile_init();
    return @{
        @"model": g_model ?: @"iPhone15,2",
        @"os_version": g_os_version ?: @"18.5",
        @"screen_resolution": g_resolution ?: @"1290x2796",
        @"device_type": @"iPhone",
        @"is_jailbroken": @NO,
        @"is_compromised": @NO,
        @"is_rooted": @NO
    };
}

static id am_ret_fp(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return am_fp_dictionary();
}

static id am_ret_empty_array(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return @[];
}

static id am_ret_iphone(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return @"iPhone";
}

static BOOL am_ret_fail_message(id self, SEL _cmd, NSString **message) {
    (void)self;
    (void)_cmd;
    if (message) *message = @"";
    return NO;
}

static IMP am_repl_for_kind(int kind) {
    switch (kind) {
        case 1: return (IMP)am_ret_yes;
        case 2: return (IMP)am_ret_fp;
        case 3: return (IMP)am_ret_fail_message;
        case 4: return (IMP)am_ret_empty_array;
        case 5: return (IMP)am_ret_iphone;
        default: return (IMP)am_ret_no;
    }
}

static const am_hook_entry_t kAmHooks[] = {
    { "ADYSecurityChecks", true, "isDeviceJailbroken", 0 },
    { "AWMyDeviceGeneralInfo", false, "isCompliant", 1 },
    { "AppsFlyerUtils", true, "isJailBreakon", 0 },
    { "AppsFlyerUtils", true, "isJailbrokenWithSkipAdvancedJailbreakValidation:", 0 },
    { "BDODeviceFingerprint", false, "deviceFingerprint", 2 },
    { "BDODeviceFingerprint", false, "fingerprint", 2 },
    { "BDODeviceInfo", false, "hasSuspiciousLibraries", 0 },
    { "BDODeviceInfo", false, "isAppSignatureValid", 1 },
    { "BDODeviceInfo", false, "isCompromised", 0 },
    { "BDODeviceInfo", false, "isDebuggerPresent", 0 },
    { "BDODeviceInfo", false, "isDeviceSafe", 1 },
    { "BDODeviceInfo", false, "isEmulator", 0 },
    { "BDODeviceInfo", false, "isJailbroken", 0 },
    { "BDODeviceInfo", false, "isRooted", 0 },
    { "BDODeviceInfo", false, "isRuntimePatched", 0 },
    { "BDODeviceInfo", false, "isTampered", 0 },
    { "BDOIntegrityCheck", false, "checkCodeSignature", 1 },
    { "BDOIntegrityCheck", false, "checkIntegrity", 1 },
    { "BDOIntegrityCheck", false, "hasSuspiciousLibraries", 0 },
    { "BDOIntegrityCheck", false, "isDebuggerPresent", 0 },
    { "BDOIntegrityCheck", false, "isRuntimePatched", 0 },
    { "BDOIntegrityCheck", false, "isTampered", 0 },
    { "BDOIntegrityCheck", false, "isValid", 1 },
    { "BDOIntegrityCheck", false, "validateAppSignature", 1 },
    { "BDORuntimeSecurity", false, "hasInjectedDynamicLibraries", 0 },
    { "BDORuntimeSecurity", false, "isHooked", 0 },
    { "BDORuntimeSecurity", false, "isRuntimePatched", 0 },
    { "BDORuntimeSecurity", false, "isSubstituteLoaded", 0 },
    { "BDORuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "BDOSecurity", false, "checkDeviceSecurity", 1 },
    { "BDOSecurity", false, "checkRuntimeIntegrity", 1 },
    { "BDOSecurity", false, "hasDetectedSuspicion", 0 },
    { "BDOSecurity", false, "isAppEnvironmentTrusted", 1 },
    { "BDOSecurity", false, "isAttestationValid", 1 },
    { "BDOSecurity", false, "isDebuggerPresent", 0 },
    { "BDOSecurity", false, "isDeviceRooted", 0 },
    { "BDOSecurity", false, "isJailbroken", 0 },
    { "BDOSecurity", false, "isSafeEnvironment", 1 },
    { "BDOSecurity", false, "isTampered", 0 },
    { "BHInstagramAppIntegrity", false, "checkIntegrity", 1 },
    { "BHInstagramAppIntegrity", false, "isValid", 1 },
    { "BMBLAccountManager", false, "isBanned", 0 },
    { "BMBLAccountManager", false, "isSuspended", 0 },
    { "BMBLDeviceChecker", false, "isDeviceBanned", 0 },
    { "BMBLDeviceChecker", false, "isDeviceCompromised", 0 },
    { "BMBLDeviceChecker", false, "isJailbrokenDevice", 0 },
    { "BMBLIntegrityCheck", false, "checkIntegrity", 1 },
    { "BMBLIntegrityCheck", false, "isDebuggerPresent", 0 },
    { "BMBLIntegrityCheck", false, "isTampered", 0 },
    { "BMBLSecurityManager", false, "isDeviceCompromised", 0 },
    { "BMBLSecurityManager", false, "isDeviceRooted", 0 },
    { "BMBLSecurityManager", false, "isJailbroken", 0 },
    { "BMBLSecurityManager", false, "isSafeEnvironment", 1 },
    { "CMARAppRestrictionsDelegate", false, "isDeviceNonCompliant", 0 },
    { "CPWRDeviceInfo", false, "isJailbroken", 0 },
    { "CPWRSessionInfo", false, "isJailbroken", 0 },
    { "DTDeviceInfo", true, "isJailbreak", 0 },
    { "DTTJailbreakDetection", true, "isJailbroken", 0 },
    { "DTXDeviceInfo", false, "isJailbroken", 0 },
    { "DTXSessionInfo", false, "isJailbroken", 0 },
    { "DeviceCheck", false, "isJailbroken", 0 },
    { "DeviceCheck", true, "isJailbroken", 0 },
    { "DigiPassHandler", false, "rootedDeviceTestResult", 0 },
    { "EMDSKPPConfiguration", false, "jailBroken", 0 },
    { "EMDskppConfigurationBuilder", false, "jailbreakStatus", 0 },
    { "EnrollParameters", false, "jailbroken", 0 },
    { "FBAdBotDetector", false, "isJailBrokenDevice", 0 },
    { "FBAnalytics", false, "isDeviceCompromised", 0 },
    { "FBAnalytics", false, "isDeviceJailbroken", 0 },
    { "FBAppIntegrity", false, "checkIntegrity", 1 },
    { "FBAppIntegrity", false, "isCodeSigned", 1 },
    { "FBAppIntegrity", false, "isValid", 1 },
    { "FBBuildEnvironment", false, "isAppStoreBuild", 1 },
    { "FBBuildEnvironment", false, "isDebuggerAttached", 0 },
    { "FBBuildEnvironment", false, "isInternalBuild", 0 },
    { "FBDeviceCheck", false, "isDeviceCompromised", 0 },
    { "FBDeviceCheck", false, "isDeviceJailbroken", 0 },
    { "FBDeviceInformation", false, "isCompromised", 0 },
    { "FBDeviceInformation", false, "isDeviceSafe", 1 },
    { "FBDeviceInformation", false, "isJailbroken", 0 },
    { "FBDeviceInformation", false, "isRooted", 0 },
    { "FBDeviceInformation", false, "isTampered", 0 },
    { "FBDeviceIntegrity", false, "hasValidSignature", 1 },
    { "FBDeviceIntegrity", false, "isDeviceIntact", 1 },
    { "FBDeviceIntegrity", false, "isTamperDetected", 0 },
    { "FBSecurityManager", false, "isCompromised", 0 },
    { "FBSecurityManager", false, "isDeviceSafe", 1 },
    { "FBSecurityManager", false, "isJailbroken", 0 },
    { "FCRSystemMetadata", false, "isJailbroken", 0 },
    { "FLSDeviceFingerprint", false, "fingerprint", 2 },
    { "FLSIntegrityCheck", false, "checkIntegrity", 1 },
    { "FLSIntegrityCheck", false, "hasSuspiciousLibraries", 0 },
    { "FLSIntegrityCheck", false, "isDebuggerPresent", 0 },
    { "FLSIntegrityCheck", false, "isTampered", 0 },
    { "FLSSecurityManager", false, "isDeviceCompromised", 0 },
    { "FLSSecurityManager", false, "isDeviceSafe", 1 },
    { "FLSSecurityManager", false, "isInsecureEnvironment", 0 },
    { "FLSSecurityManager", false, "isJailbroken", 0 },
    { "FLSSecurityManager", false, "isRooted", 0 },
    { "FRZDeviceFingerprint", false, "deviceFingerprint", 2 },
    { "FRZDeviceFingerprint", false, "fingerprint", 2 },
    { "FRZIntegrityValidator", false, "checkCodeSignature", 1 },
    { "FRZIntegrityValidator", false, "checkIntegrity", 1 },
    { "FRZIntegrityValidator", false, "hasSuspiciousLibraries", 0 },
    { "FRZIntegrityValidator", false, "isDebuggerPresent", 0 },
    { "FRZIntegrityValidator", false, "isRuntimePatched", 0 },
    { "FRZIntegrityValidator", false, "isTampered", 0 },
    { "FRZIntegrityValidator", false, "validate", 1 },
    { "FRZIntegrityValidator", false, "validateAppSignature", 1 },
    { "FRZRuntimeSecurity", false, "hasInjectedDynamicLibraries", 0 },
    { "FRZRuntimeSecurity", false, "isHooked", 0 },
    { "FRZRuntimeSecurity", false, "isRuntimePatched", 0 },
    { "FRZRuntimeSecurity", false, "isSubstituteLoaded", 0 },
    { "FRZRuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "FRZSecurityCheck", false, "hasSuspiciousLibraries", 0 },
    { "FRZSecurityCheck", false, "isCompromised", 0 },
    { "FRZSecurityCheck", false, "isDebuggerPresent", 0 },
    { "FRZSecurityCheck", false, "isDeviceSafe", 1 },
    { "FRZSecurityCheck", false, "isEmulator", 0 },
    { "FRZSecurityCheck", false, "isJailbroken", 0 },
    { "FRZSecurityCheck", false, "isRooted", 0 },
    { "FRZSecurityCheck", false, "isTampered", 0 },
    { "FreeraspCore", false, "detectJailbreak", 0 },
    { "FreeraspPlugin", false, "init", 0 },
    { "GBDeviceInfo", false, "isJailbroken", 0 },
    { "GRDRSecurityManager", false, "isCompromised", 0 },
    { "GRDRSecurityManager", false, "isDeviceSafe", 1 },
    { "GRDRSecurityManager", false, "isJailbroken", 0 },
    { "GemaltoConfiguration", true, "isJailbreak", 0 },
    { "HLYAppIntegrityCheck", false, "checkBundleIntegrity", 1 },
    { "HLYAppIntegrityCheck", false, "checkCodeSignature", 1 },
    { "HLYAppIntegrityCheck", false, "isValid", 1 },
    { "HLYDeviceIntegrity", false, "checkIntegrity", 1 },
    { "HLYDeviceIntegrity", false, "hasSuspiciousLibraries", 0 },
    { "HLYDeviceIntegrity", false, "isDebuggerPresent", 0 },
    { "HLYDeviceIntegrity", false, "isEmulator", 0 },
    { "HLYDeviceIntegrity", false, "isRuntimePatched", 0 },
    { "HLYDeviceIntegrity", false, "isTampered", 0 },
    { "HLYDeviceIntegrity", false, "validateAppSignature", 1 },
    { "HLYFingerprintManager", false, "deviceFingerprint", 2 },
    { "HLYRuntimeSecurity", false, "hasInjectedDynamicLibraries", 0 },
    { "HLYRuntimeSecurity", false, "isHooked", 0 },
    { "HLYRuntimeSecurity", false, "isRuntimePatched", 0 },
    { "HLYRuntimeSecurity", false, "isSubstituteLoaded", 0 },
    { "HLYRuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "HLYSecurityManager", false, "isAttestationValid", 1 },
    { "HLYSecurityManager", false, "isDeviceCompromised", 0 },
    { "HLYSecurityManager", false, "isDeviceSafe", 1 },
    { "HLYSecurityManager", false, "isInsecureEnvironment", 0 },
    { "HLYSecurityManager", false, "isJailbroken", 0 },
    { "HLYSecurityManager", false, "isRooted", 0 },
    { "HLYTrustEvaluator", false, "evaluateDevice", 1 },
    { "HLYTrustEvaluator", false, "isDeviceTrusted", 1 },
    { "HNGDeviceCheck", false, "isCompromised", 0 },
    { "HNGDeviceCheck", false, "isDeviceSafe", 1 },
    { "HNGDeviceCheck", false, "isJailbroken", 0 },
    { "HNGSecurityIntegration", false, "isDeviceCompromised", 0 },
    { "HNGSecurityIntegration", false, "isJailbroken", 0 },
    { "HPNDeviceSecurity", false, "isDeviceCompromised", 0 },
    { "HPNDeviceSecurity", false, "isDeviceSafe", 1 },
    { "HPNDeviceSecurity", false, "isJailbreakDetected", 0 },
    { "IGAnalyticsSession", false, "isDeviceCompromised", 0 },
    { "IGAnalyticsSession", false, "isJailbroken", 0 },
    { "IGDeviceChecker", false, "isDeveloperModeEnabled", 0 },
    { "IGDeviceChecker", false, "isDeviceCompromised", 0 },
    { "IGDeviceChecker", false, "isDeviceJailbroken", 0 },
    { "IGDeviceChecker", false, "isDeviceSafe", 1 },
    { "IGDeviceFingerprint", false, "deviceFingerprint", 2 },
    { "IGDirectSecurity", false, "isDeviceSafe", 1 },
    { "IGDirectSecurity", false, "isDeviceTrusted", 1 },
    { "IGIntegrityCheck", false, "checkAppIntegrity", 1 },
    { "IGIntegrityCheck", false, "checkDeviceIntegrity", 1 },
    { "IGIntegrityCheck", false, "isTampered", 0 },
    { "IGIntegrityCheck", false, "isValid", 1 },
    { "IGRuntimeSecurity", false, "hasInjectedDynamicLibraries", 0 },
    { "IGRuntimeSecurity", false, "isRuntimePatched", 0 },
    { "IGRuntimeSecurity", false, "isSubstituteLoaded", 0 },
    { "IGRuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "IGSecurityController", false, "isDeviceCompromised", 0 },
    { "IGSecurityController", false, "isJailbroken", 0 },
    { "IGSecurityController", false, "isRootDetectionEnabled", 0 },
    { "IGSecurityManager", false, "isCompromised", 0 },
    { "IGSecurityManager", false, "isDeviceSafe", 1 },
    { "IGSecurityManager", false, "isJailbroken", 0 },
    { "IGUserSession", false, "isBanned", 0 },
    { "IGUserSession", false, "isSuspended", 0 },
    { "IOSSecuritySuite", false, "amIDebugged", 0 },
    { "IOSSecuritySuite", false, "amIJailbroken", 0 },
    { "IOSSecuritySuite", false, "amIJailbrokenWithFailMessage:", 0 },
    { "IOSSecuritySuite", false, "amIJailbrokenWithFailedChecks:", 0 },
    { "IOSSecuritySuite", false, "amIProxied", 0 },
    { "IOSSecuritySuite", false, "amIReverseEngineered", 0 },
    { "IOSSecuritySuite", false, "amIRunInEmulator", 0 },
    { "IOSSecuritySuite", true, "amIAttachedToDebugger", 4 },
    { "IOSSecuritySuite", true, "amIDebugged", 0 },
    { "IOSSecuritySuite", true, "amIJailbroken", 0 },
    { "IOSSecuritySuite", true, "amIJailbrokenWithFailMessage:", 3 },
    { "IOSSecuritySuite", true, "amIManipulated", 0 },
    { "IOSSecuritySuite", true, "amIProxied", 0 },
    { "IOSSecuritySuite", true, "amIReverseEngineered", 0 },
    { "IOSSecuritySuite", true, "deviceIdiomString", 5 },
    { "JailbreakDetection", false, "isJailbroken", 0 },
    { "JailbreakDetection", false, "jailbroken", 0 },
    { "JailbreakDetectionVC", false, "isJailbroken", 0 },
    { "KSSystemInfo", true, "isJailbroken", 0 },
    { "MTCSecurityManager", false, "isDeviceSafe", 1 },
    { "MTCSecurityManager", false, "isJailbroken", 0 },
    { "OKCDeviceCheck", false, "isDeviceSafe", 1 },
    { "OKCDeviceCheck", false, "isJailbroken", 0 },
    { "OneSignalJailbreakDetection", true, "isJailbroken", 0 },
    { "RCTDeviceInfo", false, "isDeviceCompromised", 0 },
    { "RCTDeviceInfo", false, "isDeviceJailbroken", 0 },
    { "RVPBridgeExtension4Jailbroken", false, "isJailbroken", 0 },
    { "SCDeviceCheck", false, "isDeviceCompromised", 0 },
    { "SCDeviceCheck", false, "isDeviceJailbroken", 0 },
    { "SCDeviceFingerprint", false, "deviceFingerprint", 2 },
    { "SCIntegrityValidator", false, "hasTamperDetection", 0 },
    { "SCIntegrityValidator", false, "validateAppIntegrity", 1 },
    { "SCIntegrityValidator", false, "validateDeviceIntegrity", 1 },
    { "SCRuntimeSecurity", false, "hasInjectedLibraries", 0 },
    { "SCRuntimeSecurity", false, "isHooked", 0 },
    { "SCRuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "SCSecurityManager", false, "isCompromised", 0 },
    { "SCSecurityManager", false, "isDeviceSafe", 1 },
    { "SCSecurityManager", false, "isJailbroken", 0 },
    { "SDMUtils", false, "isJailBroken", 0 },
    { "SecVIDeviceUtil", true, "isJailbreak", 0 },
    { "THAppSecurityManager", false, "isDeviceCompromised", 0 },
    { "THAppSecurityManager", false, "isDeviceSafe", 1 },
    { "THAppSecurityManager", false, "isJailbroken", 0 },
    { "THAppSecurityManager", false, "isRooted", 0 },
    { "THDeviceFingerprint", false, "deviceFingerprint", 2 },
    { "THDeviceIntegrity", false, "checkIntegrity", 1 },
    { "THDeviceIntegrity", false, "isDebuggerPresent", 0 },
    { "THDeviceIntegrity", false, "isTampered", 0 },
    { "THDeviceIntegrity", false, "isValid", 1 },
    { "THIntegrityValidator", false, "hasTampering", 0 },
    { "THIntegrityValidator", false, "validateAppIntegrity", 1 },
    { "THIntegrityValidator", false, "validateDeviceIntegrity", 1 },
    { "THRuntimeSecurity", false, "hasInjectedDynamicLibraries", 0 },
    { "THRuntimeSecurity", false, "isSubstituteLoaded", 0 },
    { "THRuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "THSecurityCheck", false, "isCompromised", 0 },
    { "THSecurityCheck", false, "isDeviceSafe", 1 },
    { "THSecurityCheck", false, "isJailbroken", 0 },
    { "TNDRAppIntegrity", false, "checkCodeSignature", 1 },
    { "TNDRAppIntegrity", false, "isValid", 1 },
    { "TNDRDeletionDetector", false, "isDeviceBanned", 0 },
    { "TNDRDeletionDetector", false, "isDeviceFlagged", 0 },
    { "TNDRDeviceIntegrity", false, "checkIntegrity", 1 },
    { "TNDRDeviceIntegrity", false, "hasSuspiciousLibraries", 0 },
    { "TNDRDeviceIntegrity", false, "isDebuggerPresent", 0 },
    { "TNDRDeviceIntegrity", false, "isTampered", 0 },
    { "TNDRMetaManager", false, "hasBannedDevice", 0 },
    { "TNDRMetaManager", false, "isDeviceBlacklisted", 0 },
    { "TNDRSecurityManager", false, "isDeviceCompromised", 0 },
    { "TNDRSecurityManager", false, "isJailbroken", 0 },
    { "TNDRSecurityManager", false, "isRooted", 0 },
    { "TNDRSecurityManager", false, "isSafeEnvironment", 1 },
    { "TNDRUser", false, "isBanned", 0 },
    { "TNDRUser", false, "isShadowBanned", 0 },
    { "TNDRUser", false, "isSuspended", 0 },
    { "TNGDeviceTool", true, "isJailBreak", 0 },
    { "TNGDeviceTool", true, "isJailBreak_appList", 0 },
    { "TNGDeviceTool", true, "isJailBreak_cydia", 0 },
    { "TNGDeviceTool", true, "isJailBreak_env", 0 },
    { "TNGDeviceTool", true, "isJailBreak_file", 0 },
    { "TTDeviceCheck", false, "isDeviceCompromised", 0 },
    { "TTDeviceCheck", false, "isDeviceJailbroken", 0 },
    { "TTDeviceFingerprint", false, "deviceFingerprint", 2 },
    { "TTIntegrityValidator", false, "hasTamperDetection", 0 },
    { "TTIntegrityValidator", false, "validateAppIntegrity", 1 },
    { "TTIntegrityValidator", false, "validateDeviceIntegrity", 1 },
    { "TTRuntimeSecurity", false, "hasInjectedLibraries", 0 },
    { "TTRuntimeSecurity", false, "isDebuggerDetected", 0 },
    { "TTRuntimeSecurity", false, "isHooked", 0 },
    { "TTRuntimeSecurity", false, "isSubstrateLoaded", 0 },
    { "TTSecurityController", false, "isDeviceCompromised", 0 },
    { "TTSecurityController", false, "isJailbroken", 0 },
    { "TTSecurityManager", false, "isCompromised", 0 },
    { "TTSecurityManager", false, "isDeviceSafe", 1 },
    { "TTSecurityManager", false, "isJailbroken", 0 },
    { "UBReportMetadataDevice", false, "is_rooted", 0 },
    { "UIDevice", false, "isJailBreak", 0 },
    { "UIDevice", false, "isJailBroken", 0 },
    { "UIDevice", false, "jailbroken", 0 },
    { "UIDevice", true, "isJailbroken", 0 },
    { "UtilitySystem", true, "isJailbreak", 0 },
    { "ZDetection", true, "isRootedOrJailbroken", 0 },
    { "flutter_jailbreak_detection", true, "isDebugged", 0 },
    { "flutter_jailbreak_detection", true, "isJailBroken", 0 },
    { "jailBreak", true, "isJailBreak", 0 },
    { "jailBrokenJudge", false, "boolIsjailbreak", 0 },
    { "jailBrokenJudge", false, "isApplicationsJailBreak", 0 },
    { "jailBrokenJudge", false, "isCydiaJailBreak", 0 },
    { "jailBrokenJudge", false, "isJailBreak", 0 },
    { "jailBrokenJudge", false, "isPathJailBreak", 0 },
    { "jailBrokenJudge", false, "ischeckCydiaJailBreak", 0 },
    { "v_VDMap", false, "isAppSignerCheckDetectedByVOS", 0 },
    { "v_VDMap", false, "isCodeInjectionDetectedByVOS", 0 },
    { "v_VDMap", false, "isDFPHookedDetecedByVOS", 0 },
    { "v_VDMap", false, "isDebuggerCheckDetectedByVOS", 0 },
    { "v_VDMap", false, "isJailBrokenDetectedByVOS", 0 },
    { "v_VDMap", false, "isJailbrokenDetected", 0 },
    { "v_VDMap", false, "isRuntimeTamperingDetected", 0 },
};

static void am_install_table_hooks(void) {
    size_t n = sizeof(kAmHooks) / sizeof(kAmHooks[0]);
    for (size_t i = 0; i < n; i++) {
        IMP repl = am_repl_for_kind(kAmHooks[i].kind);
        (void)am_swizzle(kAmHooks[i].cls, kAmHooks[i].meta, kAmHooks[i].sel, repl, NULL);
    }
}

/* ------------------------------------------------------------------------- */
/* UIDevice / hardware / sensor spoof hooks                                  */
/* ------------------------------------------------------------------------- */

static id am_uid_device_model(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return g_model;
}
static id am_uid_device_udid(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return g_udid;
}
static id am_uid_device_vendor(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init();
    return [[NSUUID alloc] initWithUUIDString:g_adv_uuid];
}
static id am_uid_device_version(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return g_os_version;
}
static id am_uid_device_system_name(id self, SEL _cmd) {
    (void)self; (void)_cmd; return @"iOS";
}
static id am_uid_device_name(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return g_device_name;
}
static float am_uid_device_battery(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return [g_battery_level floatValue] / 100.0f;
}
static NSInteger am_ret_battery_unplugged(id self, SEL _cmd) {
    (void)self; (void)_cmd; return 1;
}
static BOOL am_ret_no_any(id self, SEL _cmd) {
    (void)self; (void)_cmd; return NO;
}
static BOOL am_ret_yes_any(id self, SEL _cmd) {
    (void)self; (void)_cmd; return YES;
}
static NSInteger am_ret_restricted_unknown(id self, SEL _cmd) {
    (void)self; (void)_cmd; return 0;
}
static NSInteger am_ret_auth_when_in_use(id self, SEL _cmd) {
    (void)self; (void)_cmd; return 3;
}

static BOOL (*g_orig_la_can_eval)(id, SEL, NSInteger, NSError **) = NULL;
static BOOL am_la_can_evaluate(id self, SEL _cmd, NSInteger policy, NSError **error) {
    if (policy == 2) { /* LAPolicyDeviceOwnerAuthentication */
        if (error) *error = [NSError errorWithDomain:@"LAErrorDomain" code:-6 userInfo:nil];
        return NO;
    }
    return g_orig_la_can_eval ? g_orig_la_can_eval(self, _cmd, policy, error) : NO;
}

static void am_install_uikit_hooks(void) {
    /* UIDevice */
    (void)am_swizzle("UIDevice", false, "model", (IMP)am_uid_device_model, NULL);
    (void)am_swizzle("UIDevice", false, "uniqueIdentifier", (IMP)am_uid_device_udid, NULL);
    (void)am_swizzle("UIDevice", false, "identifierForVendor", (IMP)am_uid_device_vendor, NULL);
    (void)am_swizzle("UIDevice", false, "systemVersion", (IMP)am_uid_device_version, NULL);
    (void)am_swizzle("UIDevice", false, "systemName", (IMP)am_uid_device_system_name, NULL);
    (void)am_swizzle("UIDevice", false, "name", (IMP)am_uid_device_name, NULL);
    (void)am_swizzle("UIDevice", false, "batteryLevel", (IMP)am_uid_device_battery, NULL);
    (void)am_swizzle("UIDevice", false, "batteryState", (IMP)am_ret_battery_unplugged, NULL);
    (void)am_swizzle("UIDevice", false, "isProximityMonitoringEnabled", (IMP)am_ret_no_any, NULL);

    /* Screen capture and keyboard details */
    (void)am_swizzle("UIScreen", false, "isCaptured", (IMP)am_ret_no_any, NULL);
    (void)am_swizzle("UIScreen", false, "_isCaptured", (IMP)am_ret_no_any, NULL);
    (void)am_swizzle("UIKeyboardImpl", false, "isAutoFillMode", (IMP)am_ret_no_any, NULL);

    /* Sensors and capture hardware */
    (void)am_swizzle("CMMotionManager", false, "isDeviceMotionAvailable", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("CMMotionManager", false, "isAccelerometerAvailable", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("CMMotionManager", false, "isGyroAvailable", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("CMMotionManager", false, "isMagnetometerAvailable", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("AVCaptureDevice", false, "hasFlash", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("AVCaptureDevice", false, "hasTorch", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("AVCaptureDevice", false, "isFlashAvailable", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("CTCellularData", false, "restrictedState", (IMP)am_ret_restricted_unknown, NULL);
    (void)am_swizzle("CLLocationManager", true, "locationServicesEnabled", (IMP)am_ret_yes_any, NULL);
    (void)am_swizzle("CLLocationManager", true, "authorizationStatus", (IMP)am_ret_auth_when_in_use, NULL);
    (void)am_swizzle("CLLocationManager", false, "authorizationStatus", (IMP)am_ret_auth_when_in_use, NULL);

    /* DeviceCheck / App Attest */
    (void)am_swizzle("DCAppAttestService", true, "isSupported", (IMP)am_ret_no_any, NULL);
    (void)am_swizzle("DCAppAttestService", false, "isSupported", (IMP)am_ret_no_any, NULL);
    (void)am_swizzle("DCAppAttestService", true, "sharedService", (IMP)am_ret_nil, NULL);
    (void)am_swizzle("DCDevice", true, "currentDeviceSupportsDeviceCheck", (IMP)am_ret_no_any, NULL);
    (void)am_swizzle("DCDevice", false, "currentDeviceSupportsDeviceCheck", (IMP)am_ret_no_any, NULL);
    (void)am_swizzle("LAContext", false, "canEvaluatePolicy:error:",
                     (IMP)am_la_can_evaluate, (IMP *)&g_orig_la_can_eval);
}

/* App Attest callbacks: make sure attestation flows fail closed. */
typedef void (^am_key_cb_t)(NSString *, NSError *);
typedef void (^am_data_cb_t)(NSData *, NSError *);

static void am_attest_generate_key(id self, SEL _cmd, am_key_cb_t cb) {
    (void)self; (void)_cmd;
    if (cb) {
        cb(nil, [NSError errorWithDomain:@"DCErrorDomain" code:1
                                userInfo:@{ NSLocalizedDescriptionKey : @"App Attest not supported" }]);
    }
}

static void am_attest_no_data(id self, SEL _cmd, id a, id b, am_data_cb_t cb) {
    (void)self; (void)_cmd; (void)a; (void)b;
    if (cb) {
        cb(nil, [NSError errorWithDomain:@"DCErrorDomain" code:2
                                userInfo:@{ NSLocalizedDescriptionKey : @"Attestation failed" }]);
    }
}

static void am_install_attest_callbacks(void) {
    (void)am_swizzle("DCAppAttestService", false, "generateKeyWithCompletionHandler:",
                     (IMP)am_attest_generate_key, NULL);
    (void)am_swizzle("DCAppAttestService", false, "attestKey:clientDataHash:completionHandler:",
                     (IMP)am_attest_no_data, NULL);
    (void)am_swizzle("DCAppAttestService", false, "generateAssertion:clientDataHash:completionHandler:",
                     (IMP)am_attest_no_data, NULL);
}

/* ------------------------------------------------------------------------- */
/* URL schemes and installed application hiding                              */
/* ------------------------------------------------------------------------- */

static NSArray *am_filter_installed_apps(NSArray *apps) {
    if (!apps || apps.count == 0) return apps;
    NSMutableArray *kept = [NSMutableArray arrayWithCapacity:apps.count];
    SEL idSel = sel_registerName("applicationIdentifier");
    for (id app in apps) {
        NSString *bundleId = nil;
        if (app && [app respondsToSelector:idSel]) {
            bundleId = ((NSString *(*)(id, SEL))objc_msgSend)(app, idSel);
        }
        if (!am_is_jb_bundle_id(bundleId)) [kept addObject:app];
    }
    return kept.count == apps.count ? apps : [kept copy];
}

static NSArray *(*g_orig_all_installed)(id, SEL) = NULL;
static NSArray *am_ls_all_installed(id self, SEL _cmd) {
    NSArray *raw = g_orig_all_installed ? g_orig_all_installed(self, _cmd) : nil;
    return am_filter_installed_apps(raw);
}

static NSArray *(*g_orig_avail_scheme)(id, SEL, NSString *) = NULL;
static NSArray *am_ls_avail_scheme(id self, SEL _cmd, NSString *scheme) {
    if (am_is_jb_scheme(scheme)) return @[];
    return g_orig_avail_scheme ? g_orig_avail_scheme(self, _cmd, scheme) : @[];
}

static NSArray *(*g_orig_avail_url)(id, SEL, NSURL *) = NULL;
static NSArray *am_ls_avail_url(id self, SEL _cmd, NSURL *url) {
    if (url && am_is_jb_scheme([url scheme])) return @[];
    return g_orig_avail_url ? g_orig_avail_url(self, _cmd, url) : @[];
}

static NSArray *(*g_orig_apps_for_scheme)(id, SEL, NSString *) = NULL;
static NSArray *am_ls_apps_for_scheme(id self, SEL _cmd, NSString *scheme) {
    if (am_is_jb_scheme(scheme)) return @[];
    return g_orig_apps_for_scheme ? g_orig_apps_for_scheme(self, _cmd, scheme) : @[];
}

static void am_install_ls_hooks(void) {
    (void)am_swizzle("LSApplicationWorkspace", false, "allInstalledApplications",
                     (IMP)am_ls_all_installed, (IMP *)&g_orig_all_installed);
    (void)am_swizzle("LSApplicationWorkspace", false, "applicationsAvailableForHandlingURLScheme:",
                     (IMP)am_ls_avail_scheme, (IMP *)&g_orig_avail_scheme);
    (void)am_swizzle("LSApplicationWorkspace", false, "applicationsAvailableForOpeningURL:",
                     (IMP)am_ls_avail_url, (IMP *)&g_orig_avail_url);
    (void)am_swizzle("LSApplicationWorkspace", false, "applicationsForScheme:",
                     (IMP)am_ls_apps_for_scheme, (IMP *)&g_orig_apps_for_scheme);
}

/* ------------------------------------------------------------------------- */
/* File API coverage (UIImage / NSDictionary / NSArray / NSURL / NSFM)       */
/* ------------------------------------------------------------------------- */

static NSData *(*g_orig_fm_contents)(id, SEL, NSString *) = NULL;
static NSData *am_fm_contents(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_fm_contents ? g_orig_fm_contents(self, _cmd, path) : nil;
}

static NSArray *(*g_orig_fm_subpaths)(id, SEL, NSString *, NSError **) = NULL;
static NSArray *am_fm_subpaths(id self, SEL _cmd, NSString *path, NSError **error) {
    if (am_ns_is_restricted(path)) {
        if (error) *error = am_read_error(path);
        return nil;
    }
    NSArray *raw = g_orig_fm_subpaths ? g_orig_fm_subpaths(self, _cmd, path, error) : nil;
    if (!raw || raw.count == 0) return raw;
    NSMutableArray *kept = [NSMutableArray arrayWithCapacity:raw.count];
    for (NSString *item in raw) {
        NSString *full = [path stringByAppendingPathComponent:item];
        if (!am_ns_is_restricted(full)) [kept addObject:item];
    }
    return kept.count == raw.count ? raw : [kept copy];
}

static id (*g_orig_uiimage_file)(id, SEL, NSString *) = NULL;
static id am_uiimage_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_uiimage_file ? g_orig_uiimage_file(self, _cmd, path) : nil;
}
static id (*g_orig_uiimage_init_file)(id, SEL, NSString *) = NULL;
static id am_uiimage_init_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_uiimage_init_file ? g_orig_uiimage_init_file(self, _cmd, path) : nil;
}

static id (*g_orig_nsdata_file)(id, SEL, NSString *) = NULL;
static id am_nsdata_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_nsdata_file ? g_orig_nsdata_file(self, _cmd, path) : nil;
}
static id (*g_orig_nsdata_file_opts)(id, SEL, NSString *, NSUInteger, NSError **) = NULL;
static id am_nsdata_file_opts(id self, SEL _cmd, NSString *path, NSUInteger mask, NSError **error) {
    if (am_ns_is_restricted(path)) {
        if (error) *error = am_read_error(path);
        return nil;
    }
    return g_orig_nsdata_file_opts ? g_orig_nsdata_file_opts(self, _cmd, path, mask, error) : nil;
}
static id (*g_orig_nsdata_url)(id, SEL, NSURL *) = NULL;
static id am_nsdata_url(id self, SEL _cmd, NSURL *url) {
    if (am_url_is_restricted(url)) return nil;
    return g_orig_nsdata_url ? g_orig_nsdata_url(self, _cmd, url) : nil;
}

static id (*g_orig_dict_cls_file)(id, SEL, NSString *) = NULL;
static id am_dict_cls_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_dict_cls_file ? g_orig_dict_cls_file(self, _cmd, path) : nil;
}
static id (*g_orig_dict_inst_file)(id, SEL, NSString *) = NULL;
static id am_dict_inst_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_dict_inst_file ? g_orig_dict_inst_file(self, _cmd, path) : nil;
}
static BOOL (*g_orig_dict_write)(id, SEL, NSString *, BOOL) = NULL;
static BOOL am_dict_write(id self, SEL _cmd, NSString *path, BOOL atomically) {
    if (am_ns_is_restricted(path)) return NO;
    return g_orig_dict_write ? g_orig_dict_write(self, _cmd, path, atomically) : NO;
}

static id (*g_orig_array_cls_file)(id, SEL, NSString *) = NULL;
static id am_array_cls_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_array_cls_file ? g_orig_array_cls_file(self, _cmd, path) : nil;
}
static id (*g_orig_array_inst_file)(id, SEL, NSString *) = NULL;
static id am_array_inst_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_array_inst_file ? g_orig_array_inst_file(self, _cmd, path) : nil;
}
static BOOL (*g_orig_array_write)(id, SEL, NSString *, BOOL) = NULL;
static BOOL am_array_write(id self, SEL _cmd, NSString *path, BOOL atomically) {
    if (am_ns_is_restricted(path)) return NO;
    return g_orig_array_write ? g_orig_array_write(self, _cmd, path, atomically) : NO;
}

static id (*g_orig_str_class_file)(id, SEL, NSString *, NSUInteger, NSError **) = NULL;
static id am_str_class_file(id self, SEL _cmd, NSString *path, NSUInteger enc, NSError **error) {
    if (am_ns_is_restricted(path)) {
        if (error) *error = am_read_error(path);
        return nil;
    }
    return g_orig_str_class_file ? g_orig_str_class_file(self, _cmd, path, enc, error) : nil;
}

static id (*g_orig_url_cls_file)(id, SEL, NSString *) = NULL;
static id am_url_cls_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_url_cls_file ? g_orig_url_cls_file(self, _cmd, path) : nil;
}
static id (*g_orig_url_inst_file)(id, SEL, NSString *) = NULL;
static id am_url_inst_file(id self, SEL _cmd, NSString *path) {
    if (am_ns_is_restricted(path)) return nil;
    return g_orig_url_inst_file ? g_orig_url_inst_file(self, _cmd, path) : nil;
}

static void am_install_file_hooks(void) {
    (void)am_swizzle("NSFileManager", false, "contentsAtPath:",
                     (IMP)am_fm_contents, (IMP *)&g_orig_fm_contents);
    (void)am_swizzle("NSFileManager", false, "subpathsOfDirectoryAtPath:error:",
                     (IMP)am_fm_subpaths, (IMP *)&g_orig_fm_subpaths);
    (void)am_swizzle("UIImage", true, "imageWithContentsOfFile:",
                     (IMP)am_uiimage_file, (IMP *)&g_orig_uiimage_file);
    (void)am_swizzle("UIImage", false, "initWithContentsOfFile:",
                     (IMP)am_uiimage_init_file, (IMP *)&g_orig_uiimage_init_file);
    (void)am_swizzle("NSData", true, "dataWithContentsOfFile:",
                     (IMP)am_nsdata_file, (IMP *)&g_orig_nsdata_file);
    (void)am_swizzle("NSData", true, "dataWithContentsOfFile:options:error:",
                     (IMP)am_nsdata_file_opts, (IMP *)&g_orig_nsdata_file_opts);
    (void)am_swizzle("NSData", true, "dataWithContentsOfURL:",
                     (IMP)am_nsdata_url, (IMP *)&g_orig_nsdata_url);
    (void)am_swizzle("NSDictionary", true, "dictionaryWithContentsOfFile:",
                     (IMP)am_dict_cls_file, (IMP *)&g_orig_dict_cls_file);
    (void)am_swizzle("NSDictionary", false, "initWithContentsOfFile:",
                     (IMP)am_dict_inst_file, (IMP *)&g_orig_dict_inst_file);
    (void)am_swizzle("NSDictionary", false, "writeToFile:atomically:",
                     (IMP)am_dict_write, (IMP *)&g_orig_dict_write);
    (void)am_swizzle("NSArray", true, "arrayWithContentsOfFile:",
                     (IMP)am_array_cls_file, (IMP *)&g_orig_array_cls_file);
    (void)am_swizzle("NSArray", false, "initWithContentsOfFile:",
                     (IMP)am_array_inst_file, (IMP *)&g_orig_array_inst_file);
    (void)am_swizzle("NSArray", false, "writeToFile:atomically:",
                     (IMP)am_array_write, (IMP *)&g_orig_array_write);
    (void)am_swizzle("NSString", true, "stringWithContentsOfFile:encoding:error:",
                     (IMP)am_str_class_file, (IMP *)&g_orig_str_class_file);
    (void)am_swizzle("NSURL", true, "fileURLWithPath:",
                     (IMP)am_url_cls_file, (IMP *)&g_orig_url_cls_file);
    (void)am_swizzle("NSURL", false, "initFileURLWithPath:",
                     (IMP)am_url_inst_file, (IMP *)&g_orig_url_inst_file);
}

/* ------------------------------------------------------------------------- */
/* NSProcessInfo and NSThread coverage                                       */
/* ------------------------------------------------------------------------- */

static NSUInteger (*g_orig_proc_count)(id, SEL) = NULL;
static NSUInteger am_proc_count(id self, SEL _cmd) {
    NSUInteger n = g_orig_proc_count ? g_orig_proc_count(self, _cmd) : 0;
    return n > 8 ? 8 : n;
}
static NSUInteger (*g_orig_active_count)(id, SEL) = NULL;
static NSUInteger am_active_count(id self, SEL _cmd) {
    NSUInteger n = g_orig_active_count ? g_orig_active_count(self, _cmd) : 0;
    return n > 8 ? 8 : n;
}
static unsigned long long (*g_orig_phys_mem)(id, SEL) = NULL;
static unsigned long long am_phys_mem(id self, SEL _cmd) {
    unsigned long long n = g_orig_phys_mem ? g_orig_phys_mem(self, _cmd) : 0;
    const unsigned long long four_gb = 4ULL * 1024ULL * 1024ULL * 1024ULL;
    return n < four_gb ? four_gb : n;
}
static id am_machine_hw_name(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return g_model;
}
static id am_globally_unique(id self, SEL _cmd) {
    (void)self; (void)_cmd; am_profile_init(); return g_udid;
}

static NSArray *(*g_orig_callstack_symbols)(id, SEL) = NULL;
static NSArray *am_callstack_symbols(id self, SEL _cmd) {
    NSArray *raw = g_orig_callstack_symbols ? g_orig_callstack_symbols(self, _cmd) : nil;
    if (!raw || raw.count == 0) return raw;
    NSMutableArray *kept = [NSMutableArray arrayWithCapacity:raw.count];
    for (NSString *sym in raw) {
        if (![sym isKindOfClass:[NSString class]]) { [kept addObject:sym]; continue; }
        const char *s = sym.UTF8String;
        if (!s || !am_is_suspicious_lib_name(s)) [kept addObject:sym];
    }
    return kept.count == raw.count ? raw : [kept copy];
}

static void am_install_process_hooks(void) {
    (void)am_swizzle("NSProcessInfo", false, "processorCount",
                     (IMP)am_proc_count, (IMP *)&g_orig_proc_count);
    (void)am_swizzle("NSProcessInfo", false, "activeProcessorCount",
                     (IMP)am_active_count, (IMP *)&g_orig_active_count);
    (void)am_swizzle("NSProcessInfo", false, "physicalMemory",
                     (IMP)am_phys_mem, (IMP *)&g_orig_phys_mem);
    (void)am_swizzle("NSProcessInfo", false, "machineHardwareName",
                     (IMP)am_machine_hw_name, NULL);
    (void)am_swizzle("NSProcessInfo", false, "globallyUniqueString",
                     (IMP)am_globally_unique, NULL);
    (void)am_swizzle("NSThread", true, "callStackSymbols",
                     (IMP)am_callstack_symbols, (IMP *)&g_orig_callstack_symbols);
}

/* ------------------------------------------------------------------------- */
/* Behavioral jitter (Andromeda Behavioral.x)                                */
/* ------------------------------------------------------------------------- */

static CGPoint (*g_orig_touch_loc)(id, SEL, id) = NULL;
static CGPoint am_touch_loc(id self, SEL _cmd, id view) {
    CGPoint p = g_orig_touch_loc ? g_orig_touch_loc(self, _cmd, view) : (CGPoint){0.0, 0.0};
    p.x += ((double)(arc4random_uniform(100)) - 50.0) / 10000.0;
    p.y += ((double)(arc4random_uniform(100)) - 50.0) / 10000.0;
    return p;
}
static CGPoint (*g_orig_touch_prev_loc)(id, SEL, id) = NULL;
static CGPoint am_touch_prev_loc(id self, SEL _cmd, id view) {
    CGPoint p = g_orig_touch_prev_loc ? g_orig_touch_prev_loc(self, _cmd, view) : (CGPoint){0.0, 0.0};
    p.x += ((double)(arc4random_uniform(80)) - 40.0) / 10000.0;
    p.y += ((double)(arc4random_uniform(80)) - 40.0) / 10000.0;
    return p;
}
static double (*g_orig_touch_ts)(id, SEL) = NULL;
static double am_touch_ts(id self, SEL _cmd) {
    double ts = g_orig_touch_ts ? g_orig_touch_ts(self, _cmd) : 0.0;
    return ts + ((double)(arc4random_uniform(50)) - 25.0) / 1000000.0;
}
static double (*g_orig_event_ts)(id, SEL) = NULL;
static double am_event_ts(id self, SEL _cmd) {
    double ts = g_orig_event_ts ? g_orig_event_ts(self, _cmd) : 0.0;
    return ts + ((double)(arc4random_uniform(100)) - 50.0) / 1000000.0;
}
static double (*g_orig_touch_force)(id, SEL) = NULL;
static double am_touch_force(id self, SEL _cmd) {
    double f = g_orig_touch_force ? g_orig_touch_force(self, _cmd) : 0.0;
    if (f == 0.0) return 1.0 + ((double)arc4random_uniform(200) / 1000.0);
    return f + ((double)arc4random_uniform(100) - 50.0) / 10000.0;
}
static CGPoint (*g_orig_gr_loc)(id, SEL, id) = NULL;
static CGPoint am_gr_loc(id self, SEL _cmd, id view) {
    CGPoint p = g_orig_gr_loc ? g_orig_gr_loc(self, _cmd, view) : (CGPoint){0.0, 0.0};
    p.x += ((double)(arc4random_uniform(60)) - 30.0) / 10000.0;
    p.y += ((double)(arc4random_uniform(60)) - 30.0) / 10000.0;
    return p;
}
static CGPoint (*g_orig_gr_trans)(id, SEL, id) = NULL;
static CGPoint am_gr_trans(id self, SEL _cmd, id view) {
    CGPoint p = g_orig_gr_trans ? g_orig_gr_trans(self, _cmd, view) : (CGPoint){0.0, 0.0};
    p.x += ((double)(arc4random_uniform(40)) - 20.0) / 10000.0;
    p.y += ((double)(arc4random_uniform(40)) - 20.0) / 10000.0;
    return p;
}
static double (*g_orig_gr_scale)(id, SEL) = NULL;
static double am_gr_scale(id self, SEL _cmd) {
    double s = g_orig_gr_scale ? g_orig_gr_scale(self, _cmd) : 1.0;
    return s + ((double)(arc4random_uniform(20)) - 10.0) / 10000.0;
}
static double (*g_orig_gr_rotation)(id, SEL) = NULL;
static double am_gr_rotation(id self, SEL _cmd) {
    double r = g_orig_gr_rotation ? g_orig_gr_rotation(self, _cmd) : 0.0;
    return r + ((double)(arc4random_uniform(10)) - 5.0) / 10000.0;
}
static CGPoint (*g_orig_pan_velocity)(id, SEL, id) = NULL;
static CGPoint am_pan_velocity(id self, SEL _cmd, id view) {
    CGPoint p = g_orig_pan_velocity ? g_orig_pan_velocity(self, _cmd, view) : (CGPoint){0.0, 0.0};
    p.x += ((double)(arc4random_uniform(100)) - 50.0) / 100.0;
    p.y += ((double)(arc4random_uniform(100)) - 50.0) / 100.0;
    return p;
}
static CGPoint (*g_orig_swipe_loc)(id, SEL, id) = NULL;
static CGPoint am_swipe_loc(id self, SEL _cmd, id view) {
    CGPoint p = g_orig_swipe_loc ? g_orig_swipe_loc(self, _cmd, view) : (CGPoint){0.0, 0.0};
    p.x += ((double)(arc4random_uniform(40)) - 20.0) / 10000.0;
    p.y += ((double)(arc4random_uniform(40)) - 20.0) / 10000.0;
    return p;
}

static void am_install_behavioral_hooks(void) {
    (void)am_swizzle("UITouch", false, "locationInView:",
                     (IMP)am_touch_loc, (IMP *)&g_orig_touch_loc);
    (void)am_swizzle("UITouch", false, "previousLocationInView:",
                     (IMP)am_touch_prev_loc, (IMP *)&g_orig_touch_prev_loc);
    (void)am_swizzle("UITouch", false, "timestamp",
                     (IMP)am_touch_ts, (IMP *)&g_orig_touch_ts);
    (void)am_swizzle("UITouch", false, "force",
                     (IMP)am_touch_force, (IMP *)&g_orig_touch_force);
    (void)am_swizzle("UIEvent", false, "timestamp",
                     (IMP)am_event_ts, (IMP *)&g_orig_event_ts);
    (void)am_swizzle("UIGestureRecognizer", false, "locationInView:",
                     (IMP)am_gr_loc, (IMP *)&g_orig_gr_loc);
    (void)am_swizzle("UIGestureRecognizer", false, "translationInView:",
                     (IMP)am_gr_trans, (IMP *)&g_orig_gr_trans);
    (void)am_swizzle("UIGestureRecognizer", false, "scale",
                     (IMP)am_gr_scale, (IMP *)&g_orig_gr_scale);
    (void)am_swizzle("UIGestureRecognizer", false, "rotation",
                     (IMP)am_gr_rotation, (IMP *)&g_orig_gr_rotation);
    (void)am_swizzle("UIPanGestureRecognizer", false, "velocityInView:",
                     (IMP)am_pan_velocity, (IMP *)&g_orig_pan_velocity);
    (void)am_swizzle("UISwipeGestureRecognizer", false, "locationInView:",
                     (IMP)am_swipe_loc, (IMP *)&g_orig_swipe_loc);
}

/* ------------------------------------------------------------------------- */
/* Dynamic detection-class scanner (Andromeda DynamicHooker/AdaptiveScanner) */
/* ------------------------------------------------------------------------- */

static const char *const kClassKeywords[] = {
    "Security", "Jailbreak", "Jailbroken", "Integrity", "DeviceCheck",
    "DeviceInfo", "AppIntegrity", "AntiTamper", "RuntimeSecurity", "Fingerprint",
    "Attestation", "Compromise", "Rooted", "Root", "Debugged", "Debug",
    "Emulator", "ReverseEngineer", "Hooked", "Substrate", "Substitute",
    "Shadow", "Bypass", "Protected", "Secure", "Verifier", "Authenticity",
    "Tamper", "Shield", "Guard", "Defender", "Sentinel", "Inspector",
    "Detector", "Checker", "Validator", "Evaluator", "Authenticator",
    "Protector", "AntiCheat", "AntiFraud", "DeviceSecurity", "AppSecurity",
    "PlatformSecurity", "SystemSecurity", "Risk", "Fraud", "Compliance", "Trust"
};

static const char *const kSelectorPatterns[] = {
    "isJailbroken", "isJailBreak", "isJailBroken", "jailbroken", "isJailbreak",
    "isDeviceJailbroken", "isJailbreakDetected", "amIJailbroken", "amIReverseEngineered",
    "amIDebugged", "amIRunInEmulator", "amIProxied", "amIManipulated",
    "isCompromised", "isDeviceCompromised", "isRooted", "isDeviceRooted", "isRoot",
    "isRootedOrJailbroken", "isTampered", "isDeviceTampered", "isRuntimeTampered",
    "isDebuggerPresent", "isDebuggerAttached", "isDebugged", "isBeingDebugged",
    "isEmulator", "isSimulator", "isHooked", "isSubstrateLoaded", "isSubstituteLoaded",
    "isSubstratePresent", "isSubstitutePresent", "hasSuspiciousLibraries",
    "hasInjectedDynamicLibraries", "hasInjectedLibraries", "isRuntimePatched",
    "checkIntegrity", "checkDeviceIntegrity", "checkAppIntegrity", "checkCodeSignature",
    "checkBundleIntegrity", "checkDeviceSecurity", "checkRuntimeIntegrity",
    "evaluateDevice", "isDeviceTrusted", "isDeviceSafe", "isSafeEnvironment",
    "isInsecureEnvironment", "isDeviceIntact", "hasValidSignature", "isTamperDetected",
    "isCodeSigned", "isAppStoreBuild", "isInternalBuild", "isDeviceBanned",
    "isDeviceFlagged", "isBanned", "isShadowBanned", "isSuspended", "isBlocked",
    "hasBannedDevice", "isDeviceBlacklisted", "isValid", "validate",
    "validateAppIntegrity", "validateDeviceIntegrity", "validateAppSignature",
    "hasTampering", "hasTamperDetection", "isCompliant", "isDeviceNonCompliant",
    "isAttestationValid", "isAppSignatureValid", "isDeviceSecure", "passesSecurityCheck",
    "isDeviceFlagged", "detectJailbreak", "checkJailbreak", "isJailBreakon"
};

static const char *const kYesPatterns[] = {
    "checkIntegrity", "checkDeviceIntegrity", "checkAppIntegrity",
    "checkCodeSignature", "checkBundleIntegrity", "checkDeviceSecurity",
    "checkRuntimeIntegrity", "evaluateDevice", "isDeviceSafe",
    "isSafeEnvironment", "isDeviceTrusted", "isDeviceIntact",
    "hasValidSignature", "isCodeSigned", "isAppStoreBuild",
    "isAttestationValid", "isAppSignatureValid", "isDeviceSecure",
    "passesSecurityCheck", "isCompliant", "validate", "isValid"
};

static bool am_name_contains_any(const char *name, const char *const *list, size_t n) {
    if (!name) return false;
    for (size_t i = 0; i < n; i++) {
        if (strstr(name, list[i]) != NULL) return true;
    }
    return false;
}

static bool am_selector_is_detection(const char *sel) {
    return am_name_contains_any(sel, kSelectorPatterns,
                                sizeof(kSelectorPatterns) / sizeof(kSelectorPatterns[0]));
}

static bool am_selector_returns_yes(const char *sel) {
    return am_name_contains_any(sel, kYesPatterns,
                                sizeof(kYesPatterns) / sizeof(kYesPatterns[0]));
}

static bool am_class_is_detection(const char *cls) {
    return am_name_contains_any(cls, kClassKeywords,
                                sizeof(kClassKeywords) / sizeof(kClassKeywords[0]));
}

static void am_scan_and_hook_detection_classes(void) {
    @autoreleasepool {
        NSBundle *bundle = [NSBundle mainBundle];
        NSString *bundlePath = bundle ? [bundle bundlePath] : nil;
        if (!bundlePath || bundlePath.length == 0) return;
        const char *bundlePrefix = bundlePath.UTF8String;

        unsigned int classCount = 0;
        Class *classes = objc_copyClassList(&classCount);
        if (!classes) return;
        size_t hookedCount = 0;

        for (unsigned int i = 0; i < classCount; i++) {
            Class cls = classes[i];
            if (!cls) continue;
            const char *className = class_getName(cls);
            if (!className || !am_class_is_detection(className)) continue;

            const char *imageName = class_getImageName(cls);
            if (!imageName || strncmp(imageName, bundlePrefix, strlen(bundlePrefix)) != 0) continue;
            if (strstr(imageName, "/System/") != NULL || strstr(imageName, "/usr/lib/") != NULL) continue;

            unsigned int methodCount = 0;
            Method *methods = class_copyMethodList(cls, &methodCount);
            if (!methods) continue;
            for (unsigned int j = 0; j < methodCount; j++) {
                Method m = methods[j];
                const char *selName = sel_getName(method_getName(m));
                if (!selName || !am_selector_is_detection(selName)) continue;
                char ret[8] = {0};
                method_getReturnType(m, ret, sizeof(ret));
                if (ret[0] != 'B' && ret[0] != 'c') continue;
                IMP cur = method_getImplementation(m);
                if (cur == (IMP)am_ret_no || cur == (IMP)am_ret_yes) continue;
                IMP repl = am_selector_returns_yes(selName) ? (IMP)am_ret_yes : (IMP)am_ret_no;
                IMP old = method_setImplementation(m, repl);
                core_objc_record_swizzle(repl, old);
                hookedCount++;
            }
            free(methods);
        }
        free(classes);
        (void)hookedCount;
    }
}

static void am_schedule_scans(void) {
    static _Atomic bool s_scheduled = false;
    bool exp = false;
    if (!atomic_compare_exchange_strong(&s_scheduled, &exp, true)) return;
    dispatch_queue_t mq = dispatch_get_main_queue();
    if (!mq) return;
    const int64_t delays[] = {4, 8, 12};
    for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delays[i] * NSEC_PER_SEC), mq, ^{
            am_scan_and_hook_detection_classes();
        });
    }
}

/* ------------------------------------------------------------------------- */
/* C function overrides (used through CoreNext rebinding / dlsym hook)       */
/* ------------------------------------------------------------------------- */

static int am_hook_uname(struct utsname *name) {
    int r = g_orig_uname ? g_orig_uname(name) : -1;
    if (r == 0 && name) {
        am_profile_init();
        snprintf(name->release, sizeof(name->release), "%s", g_os_version.UTF8String);
        snprintf(name->version, sizeof(name->version), "Darwin Kernel Version 23.0.0");
        snprintf(name->machine, sizeof(name->machine), "%s", g_model.UTF8String);
    }
    return r;
}

static int am_hook_getifaddrs(struct ifaddrs **ifap) {
    int r = g_orig_getifaddrs ? g_orig_getifaddrs(ifap) : -1;
    if (r == 0 && ifap && *ifap) {
        am_profile_init();
        for (struct ifaddrs *ifa = *ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_LINK) continue;
            struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_type != IFT_ETHER && sdl->sdl_type != IFT_ETHER_VLAN) continue;
            if (sdl->sdl_alen != 6) continue;
            uint8_t *mac = (uint8_t *)LLADDR(sdl);
            memcpy(mac, g_wifi_mac_bytes, 6);
        }
    }
    return r;
}

static bool am_cfstring_equals(CFStringRef key, const char *value) {
    if (!key || !value || CFGetTypeID(key) != CFStringGetTypeID()) return false;
    NSString *s = (__bridge NSString *)key;
    return [s isEqualToString:[NSString stringWithUTF8String:value]];
}

static CFTypeRef am_retain_cfstring(NSString *value) {
    if (!value) return NULL;
    return CFRetain((__bridge CFTypeRef)value);
}

static CFTypeRef am_hook_MGCopyAnswer(CFStringRef question) {
    CFTypeRef result = g_orig_MGCopyAnswer ? g_orig_MGCopyAnswer(question) : NULL;
    if (!question || CFGetTypeID(question) != CFStringGetTypeID()) return result;
    am_profile_init();
    id replacement = nil;
    if (am_cfstring_equals(question, "ProductType")) replacement = g_product_type;
    else if (am_cfstring_equals(question, "hw.model") || am_cfstring_equals(question, "HWModelStr") ||
             am_cfstring_equals(question, "hw.machine")) replacement = g_model;
    else if (am_cfstring_equals(question, "UniqueDeviceID")) replacement = g_udid;
    else if (am_cfstring_equals(question, "UniqueChipID")) replacement = g_ecid;
    else if (am_cfstring_equals(question, "SerialNumber")) replacement = g_serial_number;
    else if (am_cfstring_equals(question, "MLBSerialNumber")) replacement = g_mlb_serial;
    else if (am_cfstring_equals(question, "DeviceName")) replacement = g_device_name;
    else if (am_cfstring_equals(question, "ProductVersion")) replacement = g_os_version;
    else if (am_cfstring_equals(question, "BuildVersion")) replacement = g_build_version;
    else if (am_cfstring_equals(question, "WifiAddress")) replacement = g_wifi_mac;
    else if (am_cfstring_equals(question, "BluetoothAddress")) replacement = g_bt_mac;
    else if (am_cfstring_equals(question, "DeviceSupportsAppAttest") ||
               am_cfstring_equals(question, "DeviceSupportsDCAppAttest")) {
        if (result) CFRelease(result);
        return CFRetain(kCFBooleanFalse);
    }
    if (replacement) {
        if (result) CFRelease(result);
        return CFRetain((__bridge CFTypeRef)replacement);
    }
    return result;
}

static CFTypeRef am_hook_io_reg_prop(am_io_entry_t entry, CFStringRef key,
                                     CFAllocatorRef allocator, am_io_option_t options) {
    CFTypeRef result = g_orig_io_reg_prop ? g_orig_io_reg_prop(entry, key, allocator, options) : NULL;
    if (!result || !key || CFGetTypeID(key) != CFStringGetTypeID()) return result;
    am_profile_init();
    id replacement = nil;
    if (am_cfstring_equals(key, "model") || am_cfstring_equals(key, "product-description") ||
        am_cfstring_equals(key, "hw.model")) replacement = g_model;
    else if (am_cfstring_equals(key, "serial-number") || am_cfstring_equals(key, "IOPlatformSerialNumber"))
        replacement = g_serial_number;
    else if (am_cfstring_equals(key, "unique-chip-id") || am_cfstring_equals(key, "device-id") ||
             am_cfstring_equals(key, "IOPlatformUUID")) replacement = g_udid;
    else if (am_cfstring_equals(key, "WifiAddress") || am_cfstring_equals(key, "BluetoothAddress"))
        replacement = g_wifi_mac;
    if (replacement) {
        CFRelease(result);
        return am_retain_cfstring(replacement);
    }
    return result;
}

static kern_return_t am_hook_io_reg_props(am_io_entry_t entry, CFMutableDictionaryRef *properties,
                                          CFAllocatorRef allocator, am_io_option_t options) {
    kern_return_t r = g_orig_io_reg_props ? g_orig_io_reg_props(entry, properties, allocator, options)
                                          : KERN_FAILURE;
    if (r == KERN_SUCCESS && properties && *properties) {
        am_profile_init();
        CFDictionarySetValue(*properties, CFSTR("model"), (__bridge CFStringRef)g_model);
        CFDictionarySetValue(*properties, CFSTR("serial-number"), (__bridge CFStringRef)g_serial_number);
        CFDictionarySetValue(*properties, CFSTR("unique-chip-id"), (__bridge CFStringRef)g_udid);
    }
    return r;
}

static CFTypeRef am_hook_sectask_copy(void *task, CFTypeRef entitlement, void *error) {
    if (entitlement && CFGetTypeID(entitlement) == CFStringGetTypeID()) {
        NSString *ent = (__bridge NSString *)entitlement;
        const char *u = ent.UTF8String;
        if (u && core_andromeda_entitlement_blocked(u)) return NULL;
    }
    return g_orig_sectask_copy ? g_orig_sectask_copy(task, entitlement, error) : NULL;
}

static int am_hook_setenv(const char *name, const char *value, int overwrite) {
    if (core_andromeda_env_name_blocked(name)) return 0;
    return g_orig_setenv ? g_orig_setenv(name, value, overwrite) : -1;
}

static int am_hook_unsetenv(const char *name) {
    if (name && strcmp(name, "DYLD_INSERT_LIBRARIES") == 0) return 0;
    if (core_andromeda_env_name_blocked(name)) return 0;
    return g_orig_unsetenv ? g_orig_unsetenv(name) : -1;
}

static void *am_hook_dlopen(const char *path, int mode) {
    if (am_is_suspicious_lib_name(path)) return NULL;
    return g_orig_dlopen ? g_orig_dlopen(path, mode) : NULL;
}

static int am_hook_statvfs(const char *path, struct statvfs *buf) {
    if (path && core_path_is_restricted(path)) { errno = ENOENT; return -1; }
    return g_orig_statvfs ? g_orig_statvfs(path, buf) : -1;
}

static int am_hook_fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    if (path && core_path_is_restricted(path)) { errno = ENOENT; return -1; }
    return g_orig_fstatat ? g_orig_fstatat(dirfd, path, buf, flags) : -1;
}

static int am_hook_getattrlist(const char *path, struct attrlist *attrs, void *attrbuf,
                               size_t attrbufsize, unsigned long options) {
    if (path && core_path_is_restricted(path)) { errno = ENOENT; return -1; }
    return g_orig_getattrlist ? g_orig_getattrlist(path, attrs, attrbuf, attrbufsize, options) : -1;
}

static const char **am_hook_objc_copyImageNames(unsigned int *outCount) {
    const char **raw = g_orig_objc_copyImageNames ? g_orig_objc_copyImageNames(outCount) : NULL;
    if (!raw || !outCount || *outCount == 0) return raw;
    unsigned int count = *outCount;
    unsigned int kept = 0;
    for (unsigned int i = 0; i < count; i++) {
        if (raw[i] && !am_is_suspicious_lib_name(raw[i])) kept++;
    }
    if (kept == count) return raw;
    const char **out = (const char **)calloc(kept ? kept : 1, sizeof(const char *));
    if (!out) return raw;
    unsigned int j = 0;
    for (unsigned int i = 0; i < count; i++) {
        if (raw[i] && !am_is_suspicious_lib_name(raw[i])) out[j++] = raw[i];
    }
    free((void *)raw);
    *outCount = j;
    return out;
}

static const char *am_hook_class_getImageName(Class cls) {
    const char *name = g_orig_class_getImageName ? g_orig_class_getImageName(cls) : NULL;
    if (name && am_is_suspicious_lib_name(name)) return "/usr/lib/libobjc.A.dylib";
    return name;
}

/* Return true when the symbol name matches name with or without a leading '_'. */
static bool am_sym_is(const char *symbol, const char *name) {
    if (!symbol || !name) return false;
    if (strcmp(symbol, name) == 0) return true;
    size_t n = strlen(name);
    return symbol[0] == '_' && strcmp(symbol + 1, name) == 0 && n > 0;
}

void *core_andromeda_lookup_override(const char *symbol) {
    if (!symbol || !atomic_load_explicit(&g_overrides_ready, memory_order_acquire)) return NULL;
    if (g_orig_uname && am_sym_is(symbol, "uname")) return (void *)am_hook_uname;
    if (g_orig_getifaddrs && am_sym_is(symbol, "getifaddrs")) return (void *)am_hook_getifaddrs;
    if (g_orig_MGCopyAnswer && am_sym_is(symbol, "MGCopyAnswer")) return (void *)am_hook_MGCopyAnswer;
    if (g_orig_io_reg_prop && am_sym_is(symbol, "IORegistryEntryCreateCFProperty"))
        return (void *)am_hook_io_reg_prop;
    if (g_orig_io_reg_props && am_sym_is(symbol, "IORegistryEntryCreateCFProperties"))
        return (void *)am_hook_io_reg_props;
    if (g_orig_sectask_copy && am_sym_is(symbol, "SecTaskCopyValueForEntitlement"))
        return (void *)am_hook_sectask_copy;
    if (g_orig_setenv && am_sym_is(symbol, "setenv")) return (void *)am_hook_setenv;
    if (g_orig_unsetenv && am_sym_is(symbol, "unsetenv")) return (void *)am_hook_unsetenv;
    if (g_orig_dlopen && am_sym_is(symbol, "dlopen")) return (void *)am_hook_dlopen;
    if (g_orig_statvfs && am_sym_is(symbol, "statvfs")) return (void *)am_hook_statvfs;
    if (g_orig_fstatat && am_sym_is(symbol, "fstatat")) return (void *)am_hook_fstatat;
    if (g_orig_getattrlist && am_sym_is(symbol, "getattrlist")) return (void *)am_hook_getattrlist;
    if (g_orig_objc_copyImageNames && am_sym_is(symbol, "objc_copyImageNames"))
        return (void *)am_hook_objc_copyImageNames;
    if (g_orig_class_getImageName && am_sym_is(symbol, "class_getImageName"))
        return (void *)am_hook_class_getImageName;
    return NULL;
}

void *core_andromeda_lookup_override_by_addr(uintptr_t resolved_addr) {
    if (!resolved_addr || !atomic_load_explicit(&g_overrides_ready, memory_order_acquire)) return NULL;
    uintptr_t a = (uintptr_t)core_strip_u64((uint64_t)resolved_addr);
#define AM_ADDR_MATCH(orig, hook) do { \
    if ((orig) && (uintptr_t)core_strip_u64((uint64_t)(uintptr_t)(orig)) == a) return (void *)(hook); \
} while (0)
    AM_ADDR_MATCH(g_orig_uname, am_hook_uname);
    AM_ADDR_MATCH(g_orig_getifaddrs, am_hook_getifaddrs);
    AM_ADDR_MATCH(g_orig_MGCopyAnswer, am_hook_MGCopyAnswer);
    AM_ADDR_MATCH(g_orig_io_reg_prop, am_hook_io_reg_prop);
    AM_ADDR_MATCH(g_orig_io_reg_props, am_hook_io_reg_props);
    AM_ADDR_MATCH(g_orig_sectask_copy, am_hook_sectask_copy);
    AM_ADDR_MATCH(g_orig_setenv, am_hook_setenv);
    AM_ADDR_MATCH(g_orig_unsetenv, am_hook_unsetenv);
    AM_ADDR_MATCH(g_orig_dlopen, am_hook_dlopen);
    AM_ADDR_MATCH(g_orig_statvfs, am_hook_statvfs);
    AM_ADDR_MATCH(g_orig_fstatat, am_hook_fstatat);
    AM_ADDR_MATCH(g_orig_getattrlist, am_hook_getattrlist);
    AM_ADDR_MATCH(g_orig_objc_copyImageNames, am_hook_objc_copyImageNames);
    AM_ADDR_MATCH(g_orig_class_getImageName, am_hook_class_getImageName);
#undef AM_ADDR_MATCH
    return NULL;
}

void *core_andromeda_dlsym_override(const char *symbol) {
    if (!symbol || !atomic_load_explicit(&g_overrides_ready, memory_order_acquire)) return NULL;
    if (am_sym_is(symbol, "MGCopyAnswer") && g_orig_MGCopyAnswer) return (void *)am_hook_MGCopyAnswer;
    if (am_sym_is(symbol, "IORegistryEntryCreateCFProperty") && g_orig_io_reg_prop)
        return (void *)am_hook_io_reg_prop;
    if (am_sym_is(symbol, "IORegistryEntryCreateCFProperties") && g_orig_io_reg_props)
        return (void *)am_hook_io_reg_props;
    if (am_sym_is(symbol, "SecTaskCopyValueForEntitlement") && g_orig_sectask_copy)
        return (void *)am_hook_sectask_copy;
    if (am_sym_is(symbol, "uname") && g_orig_uname) return (void *)am_hook_uname;
    if (am_sym_is(symbol, "getifaddrs") && g_orig_getifaddrs) return (void *)am_hook_getifaddrs;
    if (am_sym_is(symbol, "statvfs") && g_orig_statvfs) return (void *)am_hook_statvfs;
    if (am_sym_is(symbol, "fstatat") && g_orig_fstatat) return (void *)am_hook_fstatat;
    if (am_sym_is(symbol, "getattrlist") && g_orig_getattrlist) return (void *)am_hook_getattrlist;
    if (am_sym_is(symbol, "objc_copyImageNames") && g_orig_objc_copyImageNames)
        return (void *)am_hook_objc_copyImageNames;
    if (am_sym_is(symbol, "class_getImageName") && g_orig_class_getImageName)
        return (void *)am_hook_class_getImageName;
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Install                                                                   */
/* ------------------------------------------------------------------------- */

static void am_resolve_originals(void) {
    g_orig_uname = (int (*)(struct utsname *))dlsym(RTLD_DEFAULT, "uname");
    g_orig_getifaddrs = (int (*)(struct ifaddrs **))dlsym(RTLD_DEFAULT, "getifaddrs");
    g_orig_setenv = (int (*)(const char *, const char *, int))dlsym(RTLD_DEFAULT, "setenv");
    g_orig_unsetenv = (int (*)(const char *))dlsym(RTLD_DEFAULT, "unsetenv");
    g_orig_dlopen = (void *(*)(const char *, int))dlsym(RTLD_DEFAULT, "dlopen");
    g_orig_statvfs = (int (*)(const char *, struct statvfs *))dlsym(RTLD_DEFAULT, "statvfs");
    g_orig_fstatat = (int (*)(int, const char *, struct stat *, int))dlsym(RTLD_DEFAULT, "fstatat");
    g_orig_getattrlist = (int (*)(const char *, struct attrlist *, void *, size_t, unsigned long))
                             dlsym(RTLD_DEFAULT, "getattrlist");
    g_orig_objc_copyImageNames = (const char **(*)(unsigned int *))dlsym(RTLD_DEFAULT, "objc_copyImageNames");
    g_orig_class_getImageName = (const char *(*)(Class))dlsym(RTLD_DEFAULT, "class_getImageName");

    void *mg = dlsym(RTLD_DEFAULT, "MGCopyAnswer");
    if (!mg) {
        void *h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
        if (!h) h = dlopen("/var/jb/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
        if (h) mg = dlsym(h, "MGCopyAnswer");
    }
    g_orig_MGCopyAnswer = (CFTypeRef (*)(CFStringRef))mg;

    g_orig_io_reg_prop = (CFTypeRef (*)(am_io_entry_t, CFStringRef, CFAllocatorRef, am_io_option_t))
        dlsym(RTLD_DEFAULT, "IORegistryEntryCreateCFProperty");
    if (!g_orig_io_reg_prop) {
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
        if (h) g_orig_io_reg_prop = (CFTypeRef (*)(am_io_entry_t, CFStringRef, CFAllocatorRef, am_io_option_t))
            dlsym(h, "IORegistryEntryCreateCFProperty");
    }
    g_orig_io_reg_props = (kern_return_t (*)(am_io_entry_t, CFMutableDictionaryRef *, CFAllocatorRef, am_io_option_t))
        dlsym(RTLD_DEFAULT, "IORegistryEntryCreateCFProperties");
    if (!g_orig_io_reg_props) {
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
        if (h) g_orig_io_reg_props = (kern_return_t (*)(am_io_entry_t, CFMutableDictionaryRef *, CFAllocatorRef, am_io_option_t))
            dlsym(h, "IORegistryEntryCreateCFProperties");
    }

    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    void *st = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    if (!st && sec) st = dlsym(sec, "SecTaskCopyValueForEntitlement");
    g_orig_sectask_copy = (CFTypeRef (*)(void *, CFTypeRef, void *))st;
    atomic_store_explicit(&g_overrides_ready, true, memory_order_release);
}

static bool am_process_should_run(void) {
    NSBundle *bundle = [NSBundle mainBundle];
    NSString *bundleId = bundle ? [bundle bundleIdentifier] : nil;
    if (!bundleId || bundleId.length == 0) return false;
    if ([bundleId hasPrefix:@"com.apple"] || [bundleId hasPrefix:@"org.coolstar"] ||
        [bundleId hasPrefix:@"me.jjolano"] || [bundleId hasPrefix:@"com.saurik"] ||
        [bundleId hasPrefix:@"com.opa334"]) {
        return false;
    }
    NSString *exe = bundle ? [bundle executablePath] : nil;
    if (exe && ([exe hasPrefix:@"/Applications"] || [exe hasPrefix:@"/System"] ||
                [exe hasPrefix:@"/private/preboot"] || [exe hasPrefix:@"/usr/libexec"] ||
                [exe hasPrefix:@"/usr/bin"] || [exe hasPrefix:@"/usr/sbin"] ||
                [exe hasPrefix:@"/var/jb"])) {
        return false;
    }
    return true;
}

static void am_install_objc_now(void) {
    am_install_table_hooks();
    am_install_uikit_hooks();
    am_install_attest_callbacks();
    am_install_ls_hooks();
    am_install_file_hooks();
    am_install_process_hooks();
    am_install_behavioral_hooks();
}

static void am_schedule_retries(void) {
    static _Atomic bool s_retry = false;
    bool exp = false;
    if (!atomic_compare_exchange_strong(&s_retry, &exp, true)) return;
    dispatch_queue_t mq = dispatch_get_main_queue();
    if (!mq) return;
    const int64_t delays_ms[] = {250, 750, 1500, 3000, 6000};
    for (size_t i = 0; i < sizeof(delays_ms) / sizeof(delays_ms[0]); i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delays_ms[i] * NSEC_PER_MSEC), mq, ^{
            am_install_objc_now();
        });
    }
}

void core_andromeda_install(void) {
    bool exp = false;
    if (!atomic_compare_exchange_strong(&g_installed, &exp, true)) return;
    if (!am_process_should_run()) return;
    am_profile_init();
    am_resolve_originals();
    am_install_objc_now();

    /* Re-bind the main image so its GOT uses the Andromeda C overrides too. */
    const struct mach_header *main_mh = _dyld_get_image_header(0);
    if (main_mh) {
        const char *main_path = _dyld_get_image_name(0);
        (void)core_hooks_bind_image(main_mh, main_path);
    }

    am_schedule_retries();
    am_schedule_scans();
}
