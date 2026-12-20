#ifndef CORE_NEXT_ANDROMEDA_H
#define CORE_NEXT_ANDROMEDA_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Andromeda bypass layer for CoreNext.
 *
 * This module ports the high-level Andromeda hooks (device fingerprint
 * spoofing, app-specific detection class hooks, runtime detection scanning,
 * URL scheme hiding, file API coverage, behavioral jitter, and the C-level
 * helper overrides used by those hooks) into Antumbra's CoreNext engine.
 * It uses Objective-C runtime swizzling and CoreNext's existing symbol
 * rebinding path instead of MobileSubstrate.
 */

#ifdef __cplusplus
extern "C" {
#endif

void core_andromeda_install(void);

const char *core_andromeda_device_model(void);
const char *core_andromeda_os_version(void);
const char *core_andromeda_build_version(void);
const char *core_andromeda_udid(void);
const char *core_andromeda_serial_number(void);
const char *core_andromeda_ecid(void);
const char *core_andromeda_mlb_serial(void);
const char *core_andromeda_wifi_mac(void);
const char *core_andromeda_device_name(void);

bool core_andromeda_env_name_blocked(const char *name);
bool core_andromeda_is_jb_process_name(const char *name);
bool core_andromeda_entitlement_blocked(const char *entitlement);

/* Symbol-name based replacement lookup, used by CoreNext's rebind table. */
void *core_andromeda_lookup_override(const char *symbol);
void *core_andromeda_lookup_override_by_addr(uintptr_t resolved_addr);
void *core_andromeda_dlsym_override(const char *symbol);

#ifdef __cplusplus
}
#endif

#endif
