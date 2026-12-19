#import "hooks.h"

%hook CMMotionManager

- (BOOL)isDeviceMotionAvailable {
    return YES;
}

- (BOOL)isAccelerometerAvailable {
    return YES;
}

- (BOOL)isGyroAvailable {
    return YES;
}

- (BOOL)isMagnetometerAvailable {
    return YES;
}

%end

%hook AVCaptureDevice

- (BOOL)hasFlash {
    return YES;
}

- (BOOL)hasTorch {
    return YES;
}

- (BOOL)isFlashAvailable {
    return YES;
}

%end

%hook CLLocationManager

+ (BOOL)locationServicesEnabled {
    return YES;
}

+ (CLAuthorizationStatus)authorizationStatus {
    return kCLAuthorizationStatusAuthorizedWhenInUse;
}

%end

%ctor {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @try {
            if(andromeda_shouldInitHooks() && andromeda_prefEnabled(@"Hook_Sensors")) {
                DLog(@"module Sensors: init");
                %init;
                DLog(@"module Sensors: done");
            }
        } @catch(NSException *e) {}
    });
}

void andromeda_hook_Sensors(void) {}
