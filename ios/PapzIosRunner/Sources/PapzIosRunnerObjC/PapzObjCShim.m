// Clean-room Objective-C runtime shim for PapzIosRunner.
// All private XCTest classes and selectors are resolved dynamically via NSClassFromString /
// NSSelectorFromString / respondsToSelector: so builds stay public-SDK clean and future iOS
// releases degrade gracefully if Apple renames internals.

#import "PapzObjCShim.h"
#import <CoreGraphics/CoreGraphics.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <math.h>

// Informal selector declarations used only behind dynamic NSClassFromString +
// respondsToSelector: checks so ARC handles ownership cleanly with zero private linkage.
@interface NSObject (PapzPrivateXCTestSelectors)
+ (nullable id)sharedDevice;
+ (nullable id)sharedClient;
+ (nullable id)sharedSession;
+ (nullable id)activeTestConfiguration;
- (nullable id)accessibilityInterface;
- (nullable NSArray *)activeApplications;
- (nullable NSArray *)activeForegroundApplications;
- (nullable id)applicationProcessTracker;
- (nullable id)applicationProcessWithPID:(int)pid;
- (nullable id)monitoredApplicationWithProcessIdentifier:(int)pid;
- (nullable id)accessibilityElementForElementAtPoint:(CGPoint)point error:(NSError * _Nullable * _Nullable)error;
- (int)processIdentifier;
- (int)processID;
- (nullable id)daemonProxy;
- (void)_XCT_requestBundleIDForPID:(int)pid
                             reply:(void (^)(NSString * _Nullable bundleID, NSError * _Nullable error))reply;
- (void)_XCT_requestElementAtPoint:(CGPoint)point
                             reply:(void (^)(id _Nullable element, NSError * _Nullable error))reply;
- (void)_XCT_synthesizeEvent:(id)event
                  completion:(void (^)(NSError * _Nullable error))completion;
- (void)setShouldHaltWhenReceivesControl:(BOOL)flag;
- (void)setShouldSetShouldHaltWhenReceivesControl:(BOOL)flag;
- (nullable NSDictionary *)additionalAttributes;
- (nullable NSString *)bundleID;
- (nullable NSString *)bundleIdentifier;
- (NSInteger)interfaceOrientation;
- (nullable instancetype)initForTouchAtPoint:(CGPoint)point offset:(NSTimeInterval)offset;
- (void)moveToPoint:(CGPoint)point atOffset:(NSTimeInterval)offset;
- (void)liftUpAtOffset:(NSTimeInterval)offset;
- (nullable instancetype)initWithName:(NSString *)name interfaceOrientation:(NSInteger)orientation;
- (void)addPointerEventPath:(id)path;
@end

static os_unfair_lock g_papzAxLock = OS_UNFAIR_LOCK_INIT;
static NSInteger g_papzMaxDepth = 0;
static NSInteger g_papzMaxChildren = 0;
static BOOL g_papzAxLimitsActive = NO;
static IMP g_origDefaultParametersIMP = NULL;

static BOOL g_papzWebKitGuardActive = NO;
static IMP g_origWaitQuiescence1IMP = NULL;
static IMP g_origWaitQuiescence2IMP = NULL;

// MARK: - Objective-C Exception Boundary

NSString * _Nullable papz_try_objc(void (NS_NOESCAPE ^ _Nonnull block)(void)) {
    @try {
        block();
        return nil;
    } @catch (NSException *exception) {
        NSString *name = exception.name.length > 0 ? exception.name : @"NSException";
        NSString *reason = exception.reason.length > 0 ? exception.reason : @"unknown Objective-C exception";
        return [NSString stringWithFormat:@"%@: %@", name, reason];
    }
}

// MARK: - XCAXClient_iOS Snapshot Parameter Capping

void papz_set_ax_snapshot_limits(NSInteger maxDepth, NSInteger maxChildren) {
    os_unfair_lock_lock(&g_papzAxLock);
    g_papzMaxDepth = maxDepth;
    g_papzMaxChildren = maxChildren;
    os_unfair_lock_unlock(&g_papzAxLock);
}

BOOL papz_ax_snapshot_limits_active(void) {
    os_unfair_lock_lock(&g_papzAxLock);
    BOOL active = g_papzAxLimitsActive;
    os_unfair_lock_unlock(&g_papzAxLock);
    return active;
}

BOOL papz_install_ax_snapshot_limits(NSInteger defaultMaxDepth, NSInteger defaultMaxChildren) {
    papz_set_ax_snapshot_limits(defaultMaxDepth, defaultMaxChildren);

    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        @try {
            Class axClientClass = NSClassFromString(@"XCAXClient_iOS");
            if (axClientClass == Nil) {
                return;
            }
            SEL sel = NSSelectorFromString(@"defaultParameters");
            Method method = class_getInstanceMethod(axClientClass, sel);
            if (method == NULL) {
                return;
            }
            // Verify the method returns an Objective-C object (`@`) before swizzling.
            char retType[8] = {0};
            method_getReturnType(method, retType, sizeof(retType));
            if (retType[0] != '@') {
                return;
            }

            g_origDefaultParametersIMP = method_getImplementation(method);
            id (^replacement)(id) = ^id(id selfObj) {
                typedef id (*OrigDefaultParamsFn)(id, SEL);
                OrigDefaultParamsFn orig = (OrigDefaultParamsFn)g_origDefaultParametersIMP;
                id baseResult = orig ? orig(selfObj, sel) : nil;
                if (![baseResult isKindOfClass:[NSDictionary class]]) {
                    return baseResult;
                }

                NSInteger maxDepth = 0;
                NSInteger maxChildren = 0;
                os_unfair_lock_lock(&g_papzAxLock);
                maxDepth = g_papzMaxDepth;
                maxChildren = g_papzMaxChildren;
                os_unfair_lock_unlock(&g_papzAxLock);

                if (maxDepth <= 0 && maxChildren <= 0) {
                    return baseResult;
                }

                NSMutableDictionary *merged = [(NSDictionary *)baseResult mutableCopy];
                if (maxDepth > 0) {
                    merged[@"maxDepth"] = @(maxDepth);
                }
                if (maxChildren > 0) {
                    merged[@"maxChildren"] = @(maxChildren);
                }
                return [merged copy];
            };

            IMP newIMP = imp_implementationWithBlock(replacement);
            method_setImplementation(method, newIMP);

            os_unfair_lock_lock(&g_papzAxLock);
            g_papzAxLimitsActive = YES;
            os_unfair_lock_unlock(&g_papzAxLock);
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    });

    return papz_ax_snapshot_limits_active();
}

// MARK: - WebKit Quiescence Skip Guard

static BOOL papz_is_webkit_process(id procObj) {
    if (procObj == nil) {
        return NO;
    }
    NSString *bid = nil;
    if ([procObj respondsToSelector:@selector(bundleID)]) {
        id raw = [procObj bundleID];
        if ([raw isKindOfClass:[NSString class]]) {
            bid = (NSString *)raw;
        }
    } else if ([procObj respondsToSelector:@selector(bundleIdentifier)]) {
        id raw = [procObj bundleIdentifier];
        if ([raw isKindOfClass:[NSString class]]) {
            bid = (NSString *)raw;
        }
    }
    return bid != nil && [bid hasPrefix:@"com.apple.WebKit."];
}

BOOL papz_install_webkit_quiescence_guard(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        @try {
            Class procClass = NSClassFromString(@"XCUIApplicationProcess");
            if (procClass == Nil) {
                return;
            }
            BOOL installed = NO;

            // 1. Guard waitForQuiescenceIncludingAnimationsIdle:
            SEL sel1 = NSSelectorFromString(@"waitForQuiescenceIncludingAnimationsIdle:");
            Method m1 = class_getInstanceMethod(procClass, sel1);
            if (m1 != NULL) {
                char ret1[8] = {0};
                method_getReturnType(m1, ret1, sizeof(ret1));
                if (ret1[0] == 'v') {
                    g_origWaitQuiescence1IMP = method_getImplementation(m1);
                    void (^repl1)(id, BOOL) = ^(id selfObj, BOOL waitForAnimations) {
                        if (papz_is_webkit_process(selfObj)) {
                            return;
                        }
                        typedef void (*OrigFn1)(id, SEL, BOOL);
                        OrigFn1 orig = (OrigFn1)g_origWaitQuiescence1IMP;
                        if (orig) {
                            orig(selfObj, sel1, waitForAnimations);
                        }
                    };
                    method_setImplementation(m1, imp_implementationWithBlock(repl1));
                    installed = YES;
                }
            }

            // 2. Guard waitForQuiescenceIncludingAnimationsIdle:isPreEvent:
            SEL sel2 = NSSelectorFromString(@"waitForQuiescenceIncludingAnimationsIdle:isPreEvent:");
            Method m2 = class_getInstanceMethod(procClass, sel2);
            if (m2 != NULL) {
                char ret2[8] = {0};
                method_getReturnType(m2, ret2, sizeof(ret2));
                if (ret2[0] == 'v') {
                    g_origWaitQuiescence2IMP = method_getImplementation(m2);
                    void (^repl2)(id, BOOL, BOOL) = ^(id selfObj, BOOL waitForAnimations, BOOL isPreEvent) {
                        if (papz_is_webkit_process(selfObj)) {
                            return;
                        }
                        typedef void (*OrigFn2)(id, SEL, BOOL, BOOL);
                        OrigFn2 orig = (OrigFn2)g_origWaitQuiescence2IMP;
                        if (orig) {
                            orig(selfObj, sel2, waitForAnimations, isPreEvent);
                        }
                    };
                    method_setImplementation(m2, imp_implementationWithBlock(repl2));
                    installed = YES;
                }
            }

            g_papzWebKitGuardActive = installed;
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    });

    return g_papzWebKitGuardActive;
}

// MARK: - Foreground Application Discovery

static id _Nullable papz_shared_ax_client(void) {
    // 1. Primary iOS 13-26+ path: Apple removed +[XCAXClient_iOS sharedClient] in Xcode 10.2
    // and exposes the active XCAXClient_iOS instance via XCUIDevice.sharedDevice.accessibilityInterface.
    @try {
        Class deviceClass = NSClassFromString(@"XCUIDevice");
        if (deviceClass != Nil && [deviceClass respondsToSelector:@selector(sharedDevice)]) {
            id device = [deviceClass sharedDevice];
            if (device != nil && [device respondsToSelector:@selector(accessibilityInterface)]) {
                id iface = [device accessibilityInterface];
                if (iface != nil) {
                    return iface;
                }
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }

    // 2. Legacy fallback for older runtimes that expose +[XCAXClient_iOS sharedClient].
    @try {
        Class axClientClass = NSClassFromString(@"XCAXClient_iOS");
        if (axClientClass != Nil && [axClientClass respondsToSelector:@selector(sharedClient)]) {
            return [axClientClass sharedClient];
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }

    return nil;
}

static NSString * _Nullable papz_extract_bundle_id_from_object(id _Nullable obj) {
    if (obj == nil) {
        return nil;
    }
    if ([obj respondsToSelector:@selector(bundleIdentifier)]) {
        id raw = [obj bundleIdentifier];
        if ([raw isKindOfClass:[NSString class]] && ((NSString *)raw).length > 0) {
            return [(NSString *)raw copy];
        }
    }
    if ([obj respondsToSelector:@selector(bundleID)]) {
        id raw = [obj bundleID];
        if ([raw isKindOfClass:[NSString class]] && ((NSString *)raw).length > 0) {
            return [(NSString *)raw copy];
        }
    }
    return nil;
}

static int papz_extract_pid_from_object(id _Nullable obj) {
    if (obj == nil) {
        return 0;
    }
    if ([obj respondsToSelector:@selector(processIdentifier)]) {
        int pid = [obj processIdentifier];
        if (pid > 0) {
            return pid;
        }
    }
    if ([obj respondsToSelector:@selector(processID)]) {
        int pid = [obj processID];
        if (pid > 0) {
            return pid;
        }
    }
    return 0;
}

static NSString * _Nullable papz_resolve_bundle_id_for_pid_with_client(int pid, id _Nullable axClient) {
    if (pid <= 0) {
        return nil;
    }

    // 1. Fast in-process lookup via XCAXClient_iOS.applicationProcessTracker (zero XPC).
    @try {
        id tracker = (axClient != nil && [axClient respondsToSelector:@selector(applicationProcessTracker)])
            ? [axClient applicationProcessTracker]
            : nil;
        if (tracker != nil && [tracker respondsToSelector:@selector(applicationProcessWithPID:)]) {
            id proc = [tracker applicationProcessWithPID:pid];
            NSString *bid = papz_extract_bundle_id_from_object(proc);
            if (bid.length > 0) {
                return bid;
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }

    // 2. Authoritative testmanagerd XPC lookup for any running process (including user-launched apps).
    @try {
        Class sessionClass = NSClassFromString(@"XCTRunnerDaemonSession");
        if (sessionClass != Nil && [sessionClass respondsToSelector:@selector(sharedSession)]) {
            id session = [sessionClass sharedSession];
            if (session != nil && [session respondsToSelector:@selector(daemonProxy)]) {
                id proxy = [session daemonProxy];
                if (proxy != nil && [proxy respondsToSelector:@selector(_XCT_requestBundleIDForPID:reply:)]) {
                    __block NSString *resolved = nil;
                    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                    [proxy _XCT_requestBundleIDForPID:pid reply:^(NSString * _Nullable bundleID, NSError * _Nullable error) {
                        (void)error;
                        if ([bundleID isKindOfClass:[NSString class]] && bundleID.length > 0) {
                            resolved = [bundleID copy];
                        }
                        dispatch_semaphore_signal(sem);
                    }];
                    dispatch_time_t waitUntil = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1000 * NSEC_PER_MSEC));
                    long waited = dispatch_semaphore_wait(sem, waitUntil);
                    if (waited == 0 && resolved.length > 0) {
                        return resolved;
                    }
                }
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }

    // 3. Fallback via applicationProcessTracker.monitoredApplicationWithProcessIdentifier:.
    @try {
        id tracker = (axClient != nil && [axClient respondsToSelector:@selector(applicationProcessTracker)])
            ? [axClient applicationProcessTracker]
            : nil;
        if (tracker != nil && [tracker respondsToSelector:@selector(monitoredApplicationWithProcessIdentifier:)]) {
            id monitoredApp = [tracker monitoredApplicationWithProcessIdentifier:pid];
            NSString *bid = papz_extract_bundle_id_from_object(monitoredApp);
            if (bid.length > 0) {
                return bid;
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }

    return nil;
}

static NSString * _Nullable papz_resolve_bundle_id_for_element(id _Nullable elem, id _Nullable axClient) {
    if (elem == nil) {
        return nil;
    }
    NSString *direct = papz_extract_bundle_id_from_object(elem);
    if (direct.length > 0) {
        return direct;
    }
    int pid = papz_extract_pid_from_object(elem);
    if (pid > 0) {
        return papz_resolve_bundle_id_for_pid_with_client(pid, axClient);
    }
    return nil;
}

static void papz_append_bundle_ids_from_elements(
    id _Nullable rawApps,
    id _Nullable axClient,
    NSMutableSet<NSString *> *seen,
    NSMutableArray<NSString *> *results
) {
    if (![rawApps isKindOfClass:[NSArray class]]) {
        return;
    }
    for (id elem in (NSArray *)rawApps) {
        @autoreleasepool {
            NSString *bid = papz_resolve_bundle_id_for_element(elem, axClient);
            if (bid.length > 0 && ![seen containsObject:bid]) {
                [seen addObject:bid];
                [results addObject:bid];
            }
        }
    }
}

NSString * _Nullable papz_bundle_id_for_pid(int pid) {
    return papz_resolve_bundle_id_for_pid_with_client(pid, papz_shared_ax_client());
}

NSString * _Nullable papz_foreground_bundle_id_at_point(double x, double y) {
    if (!isfinite(x) || !isfinite(y)) {
        return nil;
    }
    CGPoint pt = CGPointMake((CGFloat)x, (CGFloat)y);
    id axClient = papz_shared_ax_client();
    id element = nil;

    // 1. Query XCAXClient_iOS.accessibilityElementForElementAtPoint:error: when available.
    @try {
        if (axClient != nil && [axClient respondsToSelector:@selector(accessibilityElementForElementAtPoint:error:)]) {
            NSError *err = nil;
            id found = [axClient accessibilityElementForElementAtPoint:pt error:&err];
            if (found != nil) {
                element = found;
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }

    // 2. Fallback to XCTRunnerDaemonSession.daemonProxy._XCT_requestElementAtPoint:reply:.
    if (element == nil) {
        @try {
            Class sessionClass = NSClassFromString(@"XCTRunnerDaemonSession");
            if (sessionClass != Nil && [sessionClass respondsToSelector:@selector(sharedSession)]) {
                id session = [sessionClass sharedSession];
                if (session != nil && [session respondsToSelector:@selector(daemonProxy)]) {
                    id proxy = [session daemonProxy];
                    if (proxy != nil && [proxy respondsToSelector:@selector(_XCT_requestElementAtPoint:reply:)]) {
                        __block id found = nil;
                        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                        [proxy _XCT_requestElementAtPoint:pt reply:^(id _Nullable axElem, NSError * _Nullable error) {
                            (void)error;
                            if (axElem != nil) {
                                found = axElem;
                            }
                            dispatch_semaphore_signal(sem);
                        }];
                        dispatch_time_t waitUntil = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(400 * NSEC_PER_MSEC));
                        long waited = dispatch_semaphore_wait(sem, waitUntil);
                        if (waited == 0 && found != nil) {
                            element = found;
                        }
                    }
                }
            }
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    }

    if (element == nil) {
        return nil;
    }
    return papz_resolve_bundle_id_for_element(element, axClient);
}

NSArray<NSString *> *papz_active_foreground_bundle_ids(void) {
    NSMutableArray<NSString *> *results = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    @try {
        id client = papz_shared_ax_client();
        if (client == nil) {
            return results;
        }

        // 1. Primary activeApplications list (returns XCAccessibilityElement objects with PIDs).
        if ([client respondsToSelector:@selector(activeApplications)]) {
            papz_append_bundle_ids_from_elements([client activeApplications], client, seen, results);
        }

        // 2. Supplement with activeForegroundApplications (XCUIAccessibilityInterface on iOS 16-26+).
        if ([client respondsToSelector:@selector(activeForegroundApplications)]) {
            papz_append_bundle_ids_from_elements([client activeForegroundApplications], client, seen, results);
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return [results copy];
}

// MARK: - Test Case & Element Runtime Helpers

void papz_disable_halt_on_control(id testCase) {
    @try {
        if ([testCase respondsToSelector:@selector(setShouldHaltWhenReceivesControl:)]) {
            [testCase setShouldHaltWhenReceivesControl:NO];
        }
        if ([testCase respondsToSelector:@selector(setShouldSetShouldHaltWhenReceivesControl:)]) {
            [testCase setShouldSetShouldHaltWhenReceivesControl:NO];
        }
        Class configClass = NSClassFromString(@"XCTestConfiguration");
        if (configClass != Nil && [configClass respondsToSelector:@selector(activeTestConfiguration)]) {
            id config = [configClass activeTestConfiguration];
            if (config != nil && [config respondsToSelector:@selector(setShouldHaltWhenReceivesControl:)]) {
                [config setShouldHaltWhenReceivesControl:NO];
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
}

NSString * _Nullable papz_application_bundle_id(id application) {
    @try {
        if ([application respondsToSelector:@selector(bundleID)]) {
            id val = [application bundleID];
            if ([val isKindOfClass:[NSString class]] && ((NSString *)val).length > 0) {
                return (NSString *)val;
            }
        }
        if ([application respondsToSelector:@selector(bundleIdentifier)]) {
            id val = [application bundleIdentifier];
            if ([val isKindOfClass:[NSString class]] && ((NSString *)val).length > 0) {
                return (NSString *)val;
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return nil;
}

NSInteger papz_application_interface_orientation(id application) {
    @try {
        if ([application respondsToSelector:@selector(interfaceOrientation)]) {
            return [application interfaceOrientation];
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return 0;
}

NSInteger papz_snapshot_cached_bool_attribute(id snapshot, NSString *key) {
    @try {
        if ([snapshot respondsToSelector:@selector(additionalAttributes)]) {
            id attrs = [snapshot additionalAttributes];
            if ([attrs isKindOfClass:[NSDictionary class]]) {
                id val = [(NSDictionary *)attrs objectForKey:key];
                if ([val isKindOfClass:[NSNumber class]]) {
                    return [(NSNumber *)val boolValue] ? 1 : 0;
                }
            }
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return -1;
}

static BOOL papz_snapshot_is_prioritized_visible(id snapshot, CGRect viewport) {
    @try {
        NSInteger cachedVisible = papz_snapshot_cached_bool_attribute(snapshot, @"XC_kAXXCAttributeIsVisible");
        if (cachedVisible < 0) {
            cachedVisible = papz_snapshot_cached_bool_attribute(snapshot, @"isVisible");
        }
        if (cachedVisible == 0) {
            return NO;
        }
        if ([snapshot respondsToSelector:@selector(frame)]) {
            CGRect frame = ((CGRect (*)(id, SEL))objc_msgSend)(snapshot, @selector(frame));
            BOOL finite = isfinite(frame.origin.x) && isfinite(frame.origin.y) &&
                          isfinite(frame.size.width) && isfinite(frame.size.height);
            if (finite && frame.size.width > 0.0 && frame.size.height > 0.0) {
                if (CGRectIsEmpty(viewport)) {
                    return YES;
                }
                return CGRectIntersectsRect(viewport, frame);
            }
        }
        return cachedVisible == 1;
    } @catch (NSException *ignored) {
        (void)ignored;
        return NO;
    }
}

NSArray *papz_prioritize_visible_children(NSArray *children, CGRect viewport, NSInteger maxChildren) {
    if (children == nil || children.count <= 1) {
        return children ?: @[];
    }
    @try {
        NSUInteger limit = maxChildren > 0 ? (NSUInteger)maxChildren : children.count;
        NSMutableArray *visible = [NSMutableArray arrayWithCapacity:MIN(children.count, limit)];
        NSMutableArray *offscreen = [NSMutableArray arrayWithCapacity:MIN(children.count, limit)];

        for (id child in children) {
            if (papz_snapshot_is_prioritized_visible(child, viewport)) {
                [visible addObject:child];
                if (visible.count >= limit) {
                    return [visible copy];
                }
            } else if (visible.count + offscreen.count < limit) {
                [offscreen addObject:child];
            }
        }

        if (visible.count == 0) {
            return offscreen.count <= limit
                ? [offscreen copy]
                : [offscreen subarrayWithRange:NSMakeRange(0, limit)];
        }

        NSUInteger remaining = limit > visible.count ? (limit - visible.count) : 0;
        if (remaining > 0 && offscreen.count > 0) {
            NSUInteger take = MIN(remaining, offscreen.count);
            [visible addObjectsFromArray:[offscreen subarrayWithRange:NSMakeRange(0, take)]];
        }
        return [visible copy];
    } @catch (NSException *ignored) {
        (void)ignored;
        return children;
    }
}

// MARK: - Coordinate-Centered Two-Finger Pinch

BOOL papz_perform_two_finger_pinch(
    double cx,
    double cy,
    double scale,
    double velocity,
    NSInteger interfaceOrientation
) {
    if (!isfinite(cx) || !isfinite(cy) || !isfinite(scale) || !isfinite(velocity) || scale <= 0.0) {
        return NO;
    }

    @try {
        Class pathClass = NSClassFromString(@"XCPointerEventPath");
        Class recordClass = NSClassFromString(@"XCSynthesizedEventRecord");
        Class sessionClass = NSClassFromString(@"XCTRunnerDaemonSession");
        if (pathClass == Nil || recordClass == Nil || sessionClass == Nil) {
            return NO;
        }
        if (![sessionClass respondsToSelector:@selector(sharedSession)]) {
            return NO;
        }
        id session = [sessionClass sharedSession];
        if (session == nil || ![session respondsToSelector:@selector(daemonProxy)]) {
            return NO;
        }
        id proxy = [session daemonProxy];
        if (proxy == nil || ![proxy respondsToSelector:@selector(_XCT_synthesizeEvent:completion:)]) {
            return NO;
        }

        // Compute symmetric start/end finger offsets around (cx, cy).
        double clampedScale = fmax(0.1, fmin(scale, 10.0));
        double startRadius = clampedScale >= 1.0 ? 36.0 : 110.0;
        double endRadius = clampedScale >= 1.0
            ? fmin(startRadius * clampedScale, 180.0)
            : fmax(startRadius * clampedScale, 18.0);
        if (fabs(endRadius - startRadius) < 12.0) {
            endRadius = clampedScale >= 1.0 ? (startRadius + 24.0) : fmax(12.0, startRadius - 24.0);
        }

        double speed = fmax(fabs(velocity), 0.25);
        NSTimeInterval duration = fmax(0.15, fmin(fabs(clampedScale - 1.0) / speed, 2.0));

        CGPoint p1Start = CGPointMake(fmax(1.0, cx - startRadius), cy);
        CGPoint p2Start = CGPointMake(cx + startRadius, cy);
        CGPoint p1End = CGPointMake(fmax(1.0, cx - endRadius), cy);
        CGPoint p2End = CGPointMake(cx + endRadius, cy);

        if (![pathClass instancesRespondToSelector:@selector(initForTouchAtPoint:offset:)] ||
            ![pathClass instancesRespondToSelector:@selector(moveToPoint:atOffset:)] ||
            ![pathClass instancesRespondToSelector:@selector(liftUpAtOffset:)] ||
            ![recordClass instancesRespondToSelector:@selector(initWithName:interfaceOrientation:)] ||
            ![recordClass instancesRespondToSelector:@selector(addPointerEventPath:)]) {
            return NO;
        }

        id path1 = [[pathClass alloc] initForTouchAtPoint:p1Start offset:0.0];
        if (path1 == nil) {
            return NO;
        }
        [path1 moveToPoint:p1End atOffset:duration];
        [path1 liftUpAtOffset:duration + 0.02];

        id path2 = [[pathClass alloc] initForTouchAtPoint:p2Start offset:0.0];
        if (path2 == nil) {
            return NO;
        }
        [path2 moveToPoint:p2End atOffset:duration];
        [path2 liftUpAtOffset:duration + 0.02];

        NSInteger safeOrientation = interfaceOrientation > 0 ? interfaceOrientation : 1;
        id record = [[recordClass alloc] initWithName:@"PapzTwoFingerPinch" interfaceOrientation:safeOrientation];
        if (record == nil) {
            return NO;
        }
        [record addPointerEventPath:path1];
        [record addPointerEventPath:path2];

        __block BOOL succeeded = NO;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [proxy _XCT_synthesizeEvent:record completion:^(NSError * _Nullable error) {
            succeeded = (error == nil);
            dispatch_semaphore_signal(sem);
        }];
        dispatch_time_t waitUntil = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(sem, waitUntil);
        return (waited == 0) && succeeded;
    } @catch (NSException *ignored) {
        (void)ignored;
        return NO;
    }
}
