#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Executes `block` inside an Objective-C `@try/@catch (NSException *)` boundary so XCTest
/// exceptions cannot crash the companion runner process.
///
/// @return `nil` if `block` completed normally, or `"<ExceptionName>: <Reason>"` if an
/// `NSException` was thrown.
NSString * _Nullable papz_try_objc(void (NS_NOESCAPE ^ _Nonnull block)(void));

/// Dynamically swizzles `-[XCAXClient_iOS defaultParameters]` (if present) to inject
/// `maxDepth` and `maxChildren` caps before `testmanagerd` materializes an unbounded AX tree.
/// Safe no-op on macOS or if Apple renames internal XCTest classes in future iOS releases.
///
/// @return `YES` if the runtime hook is active, `NO` if unavailable.
BOOL papz_install_ax_snapshot_limits(NSInteger defaultMaxDepth, NSInteger defaultMaxChildren);

/// Updates the active `maxDepth` and `maxChildren` bounds injected into `XCAXClient_iOS`
/// `defaultParameters` (pass `<= 0` to leave a parameter unset).
void papz_set_ax_snapshot_limits(NSInteger maxDepth, NSInteger maxChildren);

/// Returns `YES` if `XCAXClient_iOS` snapshot parameter capping is currently installed.
BOOL papz_ax_snapshot_limits_active(void);

/// Dynamically swizzles `XCUIApplicationProcess` quiescence waits so `com.apple.WebKit.*`
/// processes return immediately instead of stalling or crashing WebContent.
///
/// @return `YES` if at least one quiescence method was guarded, `NO` otherwise.
BOOL papz_install_webkit_quiescence_guard(void);

/// Queries active foreground application bundle identifiers via runtime-guarded XCTest
/// accessibility hooks (`XCUIDevice.sharedDevice.accessibilityInterface` / `XCAXClient_iOS`
/// + `applicationProcessTracker` + `XCTRunnerDaemonSession`).
/// Returns an empty array safely if private selectors are absent on the current OS.
NSArray<NSString *> *papz_active_foreground_bundle_ids(void);

/// Resolves an iOS process identifier (PID) to its bundle identifier via runtime-guarded
/// XCTest hooks (`XCAXClient_iOS.applicationProcessTracker` and
/// `XCTRunnerDaemonSession.daemonProxy._XCT_requestBundleIDForPID:reply:`).
/// Returns `nil` safely if unavailable or if resolution times out.
NSString * _Nullable papz_bundle_id_for_pid(int pid);

/// Probes the accessibility element at screen point `(x, y)` (in logical points) via
/// runtime-guarded XCTest hooks and resolves its owning application's bundle identifier.
/// Used to disambiguate iPad Split View / Slide Over or recover foreground app identity
/// when `activeApplications` omits an active app.
NSString * _Nullable papz_foreground_bundle_id_at_point(double x, double y);

/// Dynamically disables `shouldHaltWhenReceivesControl` on `testCase` and the active
/// `XCTestConfiguration` so non-fatal test issues do not halt the companion runner.
void papz_disable_halt_on_control(id testCase);

/// Reads an application's bundle identifier via runtime-guarded selector lookup.
/// Avoids relying on non-public Swift properties on `XCUIApplication`.
NSString * _Nullable papz_application_bundle_id(id application);

/// Reads an application's `interfaceOrientation` raw value (`UIInterfaceOrientation`) via
/// runtime-guarded selector lookup. Returns `0` (`unknown`) if unavailable.
NSInteger papz_application_interface_orientation(id application);

/// Reads a cached boolean attribute from an `XCUIElementSnapshot`'s `additionalAttributes`
/// dictionary without triggering remote IPC hit-testing.
///
/// @return `1` if true, `0` if false, or `-1` if the attribute is not cached.
NSInteger papz_snapshot_cached_bool_attribute(id snapshot, NSString *key);

/// Stably prioritizes visible / viewport-intersecting `XCUIElementSnapshot` children ahead of
/// off-screen siblings before applying `maxChildren` capping (prevents long `UITableView` /
/// `UICollectionView` lists from exhausting child or node budgets on scrolled-past cells).
/// Pass `maxChildren <= 0` to prioritize without truncating.
NSArray *papz_prioritize_visible_children(NSArray *children, CGRect viewport, NSInteger maxChildren);

/// Attempts to synthesize a two-finger pinch centered at logical point `(cx, cy)` using
/// runtime-guarded `XCPointerEventPath` / `XCSynthesizedEventRecord` selectors.
///
/// @return `YES` if synthesized successfully, or `NO` so callers can fall back to public
/// `XCUIElement.pinch(withScale:velocity:)`.
BOOL papz_perform_two_finger_pinch(
    double cx,
    double cy,
    double scale,
    double velocity,
    NSInteger interfaceOrientation
);

NS_ASSUME_NONNULL_END
