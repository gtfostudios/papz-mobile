package com.gtfostudios.papzhelper;

import android.content.AttributionSource;
import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;
import android.os.Process;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/**
 * Clean-room {@code com.android.shell} {@link ContextWrapper} bootstrap for {@code app_process}
 * running under ADB {@code shell} UID (2000).
 *
 * <p>Provides valid package attribution ({@code com.android.shell}) and {@link AttributionSource}
 * on Android 12+ so system services such as {@code ClipboardManager} and {@code InputMethodManager}
 * work without root or an installed APK. Every reflection hook degrades safely across API 26–36.
 */
final class ShellContext extends ContextWrapper {
    static final String SHELL_PACKAGE = "com.android.shell";

    private final Object attributionSource;

    private static final class Api31Helper {
        static Object buildShellAttribution() {
            return new AttributionSource.Builder(Process.SHELL_UID)
                .setPackageName(SHELL_PACKAGE)
                .build();
        }
    }

    private ShellContext(Context base) {
        super(base);
        Object attr = null;
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                attr = Api31Helper.buildShellAttribution();
            } catch (Throwable ignored) {
                attr = null;
            }
        }
        this.attributionSource = attr;
    }

    /**
     * Initializes an {@code ActivityThread} system context and wraps it with {@code ShellContext}.
     * Returns {@code null} (never throws) if the platform blocks reflection.
     */
    static ShellContext bootstrap() {
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Object activityThread = null;

            // 1. Prefer the existing ActivityThread if already initialized.
            try {
                Method current = atClass.getDeclaredMethod("currentActivityThread");
                current.setAccessible(true);
                activityThread = current.invoke(null);
            } catch (Throwable ignored) {}

            // 2. Otherwise bootstrap via ActivityThread.systemMain().
            if (activityThread == null) {
                try {
                    Method systemMain = atClass.getDeclaredMethod("systemMain");
                    systemMain.setAccessible(true);
                    activityThread = systemMain.invoke(null);
                } catch (Throwable ignored) {}
            }

            // 3. Fallback: allocate ActivityThread directly and populate sCurrentActivityThread.
            if (activityThread == null) {
                try {
                    Constructor<?> ctor = atClass.getDeclaredConstructor();
                    ctor.setAccessible(true);
                    activityThread = ctor.newInstance();
                    try {
                        Field curField = atClass.getDeclaredField("sCurrentActivityThread");
                        curField.setAccessible(true);
                        curField.set(null, activityThread);
                    } catch (Throwable ignored) {}
                    try {
                        Field sysField = atClass.getDeclaredField("mSystemThread");
                        sysField.setAccessible(true);
                        sysField.setBoolean(activityThread, true);
                    } catch (Throwable ignored) {}
                } catch (Throwable ignored) {}
            }

            if (activityThread == null) {
                return null;
            }

            Method getSysCtx = atClass.getDeclaredMethod("getSystemContext");
            getSysCtx.setAccessible(true);
            Context base = (Context) getSysCtx.invoke(activityThread);
            if (base == null) {
                return null;
            }
            return new ShellContext(base);
        } catch (Throwable ignored) {
            return null;
        }
    }

    @Override
    public String getPackageName() {
        return SHELL_PACKAGE;
    }

    @Override
    public String getOpPackageName() {
        return SHELL_PACKAGE;
    }

    @Override
    public Context getApplicationContext() {
        return this;
    }

    @Override
    public AttributionSource getAttributionSource() {
        if (Build.VERSION.SDK_INT >= 31 && attributionSource != null) {
            return (AttributionSource) attributionSource;
        }
        return super.getAttributionSource();
    }

    @Override
    public Object getSystemService(String name) {
        Object svc = super.getSystemService(name);
        if (svc != null && ("clipboard".equals(name) || "semclipboard".equals(name))) {
            patchContextField(svc, this);
        }
        return svc;
    }

    /**
     * Patches internal {@code mContext} on system service wrappers (including Samsung's
     * {@code semclipboard}) so binder calls attribute to {@code com.android.shell}.
     */
    static void patchContextField(Object target, Context replacement) {
        Class<?> cls = target.getClass();
        while (cls != null && cls != Object.class) {
            try {
                Field f = cls.getDeclaredField("mContext");
                f.setAccessible(true);
                f.set(target, replacement);
                return;
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            } catch (Throwable ignored) {
                return;
            }
        }
    }
}
