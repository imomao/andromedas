include $(THEOS)/makefiles/common.mk

ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:12.0

FRAMEWORK_NAME = Andromeda
Andromeda_INSTALL_PATH = /Library/Frameworks

Andromeda_FILES = \
    Core.m \
    DetectionSignatures.m \
    DeviceFingerprintSpoofer.m \
    AdaptiveScanner.m \
    ../Andromeda.dylib/policy/path_norm.c

Andromeda_FRAMEWORKS = Foundation UIKit Security IOKit CoreTelephony SystemConfiguration
Andromeda_CFLAGS = -fobjc-arc -I.. -I../Andromeda.dylib/policy -Wno-unguarded-availability -Wno-deprecated-declarations
Andromeda_LDFLAGS = -rpath /Library/Frameworks -rpath /var/jb/Library/Frameworks

include $(THEOS_MAKE_PATH)/framework.mk
