package com.gtfostudios.papzhelper;

import android.os.Build;
import android.os.IBinder;
import android.os.IInterface;
import android.os.SystemClock;
import android.system.Os;

import java.lang.reflect.Method;

/**
 * Clean-room OLED physical screen power &amp; keep-active controller for Android API 26–38.
 *
 * <p>Uses {@code SurfaceControl.setDisplayPowerMode(token, 0|2)} directly, resolving physical
 * display tokens via {@code com.android.server.display.DisplayControl} loaded from
 * {@code SYSTEMSERVERCLASSPATH} + {@code android_servers} on Android 14+ (API 34+), with an
 * Honor Android 14 single-display guard and deliberately avoiding Android 15's buggy
 * {@code DisplayManagerGlobal.requestDisplayPower}.
 */
final class DisplayPower {
    static final int POWER_MODE_OFF = 0;
    static final int POWER_MODE_NORMAL = 2;

    private static final int USER_ACTIVITY_EVENT_OTHER = 0;

    private static final Object INIT_LOCK = new Object();
    private static boolean surfaceControlResolved;
    private static Class<?> surfaceControlCls;
    private static Method scSetPowerMode;
    private static Method scGetBuiltInDisplay;
    private static Method scGetPhysicalDisplayIds;
    private static Method scGetPhysicalDisplayToken;

    private static boolean displayControlResolved;
    private static Class<?> displayControlCls;
    private static Method dcGetPhysicalDisplayIds;
    private static Method dcGetPhysicalDisplayToken;

    private static boolean powerManagerResolved;
    private static IInterface powerManager;
    private static Method pmIsScreenOn;
    private static Method pmUserActivity;

    private static volatile boolean screenPoweredOff = false;

    private DisplayPower() {}

    static boolean isScreenPoweredOff() {
        return screenPoweredOff;
    }

    /**
     * Toggles physical display panel power ({@code on=false} turns off OLED backlight/panel while
     * keeping SurfaceFlinger &amp; MediaCodec streaming active at full FPS).
     */
    static boolean setDisplayPower(boolean on) {
        ensureSurfaceControl();
        if (scSetPowerMode == null) {
            return false;
        }
        int mode = on ? POWER_MODE_NORMAL : POWER_MODE_OFF;

        // Notify crash-proof watchdog BEFORE turning the OLED off so a crash/USB yank always restores it.
        if (!on) {
            CleanUp.ensureStartedAndTrackDisplayPower(true);
        }

        boolean ok = applyPowerMode(mode);
        if (ok) {
            screenPoweredOff = !on;
            if (on) {
                CleanUp.setRestoreDisplayPower(false);
            }
        } else if (!on) {
            // Failed to turn off; no restore required.
            CleanUp.setRestoreDisplayPower(false);
        }
        return ok;
    }

    /**
     * Direct low-level power application used by both {@link #setDisplayPower(boolean)} and the
     * detached {@link CleanUp} watchdog process.
     */
    static boolean applyPowerMode(int mode) {
        ensureSurfaceControl();
        if (scSetPowerMode == null) {
            return false;
        }

        boolean multiPhysical = Build.VERSION.SDK_INT >= 29;
        // Honor Android 14 devices freeze on multi-display DisplayControl tokens; keep built-in path.
        if (multiPhysical
            && Build.VERSION.SDK_INT >= 34
            && "honor".equalsIgnoreCase(Build.BRAND)
            && scGetBuiltInDisplay != null) {
            multiPhysical = false;
        }

        if (multiPhysical) {
            boolean useDisplayControl = Build.VERSION.SDK_INT >= 34 && scGetPhysicalDisplayIds == null;
            if (useDisplayControl) {
                ensureDisplayControl();
            }
            long[] physicalIds = getPhysicalDisplayIds(useDisplayControl);
            if (physicalIds != null && physicalIds.length > 0) {
                boolean allOk = true;
                for (long pid : physicalIds) {
                    IBinder token = getPhysicalDisplayToken(useDisplayControl, pid);
                    if (token == null) {
                        allOk = false;
                        continue;
                    }
                    allOk &= invokeSetPowerMode(token, mode);
                }
                return allOk;
            }
        }

        // Single built-in display fallback (API 26–28, Honor API 34, or empty physical ID list).
        IBinder token = getBuiltInDisplayToken();
        if (token == null) {
            return false;
        }
        return invokeSetPowerMode(token, mode);
    }

    /**
     * Resets Android's display idle sleep timer via {@code IPowerManager.userActivity} without
     * injecting any synthetic key or touch event into the foreground app.
     */
    static boolean keepActive(int displayId) {
        ensurePowerManager();
        if (powerManager == null || pmUserActivity == null) {
            return false;
        }
        try {
            long now = SystemClock.uptimeMillis();
            if (Build.VERSION.SDK_INT >= 31) {
                pmUserActivity.invoke(powerManager, Math.max(0, displayId), now, USER_ACTIVITY_EVENT_OTHER, 0);
            } else {
                pmUserActivity.invoke(powerManager, now, USER_ACTIVITY_EVENT_OTHER, 0);
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean isScreenOn(int displayId) {
        ensurePowerManager();
        if (powerManager == null || pmIsScreenOn == null) {
            return true;
        }
        try {
            Object res = (Build.VERSION.SDK_INT >= 34)
                ? pmIsScreenOn.invoke(powerManager, Math.max(0, displayId))
                : pmIsScreenOn.invoke(powerManager);
            return !(res instanceof Boolean) || (Boolean) res;
        } catch (Throwable ignored) {
            return true;
        }
    }

    static boolean hasDisplayControl() {
        if (Build.VERSION.SDK_INT < 34) return false;
        ensureDisplayControl();
        return dcGetPhysicalDisplayIds != null && dcGetPhysicalDisplayToken != null;
    }

    static boolean hasDisplayPowerSupport() {
        ensureSurfaceControl();
        if (scSetPowerMode == null) return false;
        if (scGetBuiltInDisplay != null || scGetPhysicalDisplayIds != null) {
            return true;
        }
        return hasDisplayControl();
    }

    static boolean hasPowerManagerSupport() {
        ensurePowerManager();
        return powerManager != null && pmUserActivity != null;
    }

    private static boolean invokeSetPowerMode(IBinder token, int mode) {
        try {
            scSetPowerMode.invoke(null, token, mode);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static long[] getPhysicalDisplayIds(boolean useDisplayControl) {
        try {
            Method m = useDisplayControl ? dcGetPhysicalDisplayIds : scGetPhysicalDisplayIds;
            if (m == null) return null;
            return (long[]) m.invoke(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static IBinder getPhysicalDisplayToken(boolean useDisplayControl, long physicalDisplayId) {
        try {
            Method m = useDisplayControl ? dcGetPhysicalDisplayToken : scGetPhysicalDisplayToken;
            if (m == null) return null;
            return (IBinder) m.invoke(null, physicalDisplayId);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static IBinder getBuiltInDisplayToken() {
        if (scGetBuiltInDisplay == null) return null;
        try {
            if (Build.VERSION.SDK_INT < 29) {
                return (IBinder) scGetBuiltInDisplay.invoke(null, 0);
            }
            return (IBinder) scGetBuiltInDisplay.invoke(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void ensureSurfaceControl() {
        synchronized (INIT_LOCK) {
            if (surfaceControlResolved) return;
            surfaceControlResolved = true;
            try {
                surfaceControlCls = Class.forName("android.view.SurfaceControl");
                try {
                    scSetPowerMode = surfaceControlCls.getMethod("setDisplayPowerMode", IBinder.class, int.class);
                } catch (Throwable ignored) {}
                try {
                    scGetBuiltInDisplay = (Build.VERSION.SDK_INT < 29)
                        ? surfaceControlCls.getMethod("getBuiltInDisplay", int.class)
                        : surfaceControlCls.getMethod("getInternalDisplayToken");
                } catch (Throwable ignored) {}
                try {
                    scGetPhysicalDisplayIds = surfaceControlCls.getMethod("getPhysicalDisplayIds");
                    scGetPhysicalDisplayToken = surfaceControlCls.getMethod("getPhysicalDisplayToken", long.class);
                } catch (Throwable ignored) {}
            } catch (Throwable ignored) {}
        }
    }

    private static void ensureDisplayControl() {
        synchronized (INIT_LOCK) {
            if (displayControlResolved) return;
            displayControlResolved = true;
            if (Build.VERSION.SDK_INT < 34) return;
            try {
                String systemServerClasspath = Os.getenv("SYSTEMSERVERCLASSPATH");
                if (systemServerClasspath == null || systemServerClasspath.isEmpty()) {
                    return;
                }
                Class<?> clfCls = Class.forName("com.android.internal.os.ClassLoaderFactory");
                Method createCl = clfCls.getDeclaredMethod(
                    "createClassLoader",
                    String.class, String.class, String.class,
                    ClassLoader.class, int.class, boolean.class, String.class
                );
                createCl.setAccessible(true);
                ClassLoader cl = (ClassLoader) createCl.invoke(
                    null,
                    systemServerClasspath,
                    null,
                    null,
                    ClassLoader.getSystemClassLoader(),
                    0,
                    true,
                    null
                );
                displayControlCls = cl.loadClass("com.android.server.display.DisplayControl");
                Method loadLib = Runtime.class.getDeclaredMethod("loadLibrary0", Class.class, String.class);
                loadLib.setAccessible(true);
                loadLib.invoke(Runtime.getRuntime(), displayControlCls, "android_servers");
                dcGetPhysicalDisplayIds = displayControlCls.getMethod("getPhysicalDisplayIds");
                dcGetPhysicalDisplayToken = displayControlCls.getMethod("getPhysicalDisplayToken", long.class);
            } catch (Throwable ignored) {
                displayControlCls = null;
                dcGetPhysicalDisplayIds = null;
                dcGetPhysicalDisplayToken = null;
            }
        }
    }

    private static void ensurePowerManager() {
        synchronized (INIT_LOCK) {
            if (powerManagerResolved) return;
            powerManagerResolved = true;
            try {
                Class<?> smCls = Class.forName("android.os.ServiceManager");
                Method getService = smCls.getMethod("getService", String.class);
                IBinder binder = (IBinder) getService.invoke(null, "power");
                if (binder == null) return;
                Class<?> stubCls = Class.forName("android.os.IPowerManager$Stub");
                Method asInterface = stubCls.getMethod("asInterface", IBinder.class);
                powerManager = (IInterface) asInterface.invoke(null, binder);
                if (powerManager == null) return;

                try {
                    pmIsScreenOn = (Build.VERSION.SDK_INT >= 34)
                        ? powerManager.getClass().getMethod("isDisplayInteractive", int.class)
                        : powerManager.getClass().getMethod("isInteractive");
                } catch (Throwable ignored) {}

                try {
                    pmUserActivity = (Build.VERSION.SDK_INT >= 31)
                        ? powerManager.getClass().getMethod("userActivity", int.class, long.class, int.class, int.class)
                        : powerManager.getClass().getMethod("userActivity", long.class, int.class, int.class);
                } catch (Throwable ignored) {}
            } catch (Throwable ignored) {
                powerManager = null;
            }
        }
    }
}
