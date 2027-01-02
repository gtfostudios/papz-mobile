package com.gtfostudios.papzhelper;

import android.app.Application;
import android.app.Instrumentation;
import android.content.AttributionSource;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import android.system.Os;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * Clean-room {@code com.android.shell} {@link ContextWrapper} bootstrap for {@code app_process}
 * running under ADB {@code shell} UID (2000).
 *
 * <p>Provides valid package attribution ({@code com.android.shell}), {@link AttributionSource}
 * (API 31+), and full {@code ActivityThread} initialization ({@code mSystemThread},
 * {@code mConfigurationController}, {@code mBoundApplication}, {@code mInitialApplication}) so
 * {@code DisplayManager}, {@code ClipboardManager}, {@code InputMethodManager}, and
 * {@code AudioPolicy} work across Android API 26–37 without root or an installed APK.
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
     * Drops UID 0 (root) down to {@code shell} (UID 2000) when launched from an {@code adb root}
     * session so {@code com.android.shell} package attribution matches caller UID across Binder IPC.
     */
    static void dropRootUidIfNeeded() {
        try {
            if (Os.getuid() == 0) {
                Os.setgid(Process.SHELL_UID);
                Os.setuid(Process.SHELL_UID);
            }
        } catch (Throwable ignored) {}
    }

    /**
     * Initializes an {@code ActivityThread} system context and wraps it with {@code ShellContext}.
     * Populates {@code mConfigurationController}, {@code mBoundApplication}, and
     * {@code mInitialApplication} cleanly for Android 17 (API 37) compatibility while degrading
     * safely on older Android releases. Returns {@code null} (never throws) on failure.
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
                } catch (Throwable ignored) {}
            }

            if (activityThread == null) {
                return null;
            }

            // 4. Mark mSystemThread = true and ensure mConfigurationController (API 31+) exists.
            try {
                Field sysField = atClass.getDeclaredField("mSystemThread");
                sysField.setAccessible(true);
                sysField.setBoolean(activityThread, true);
            } catch (Throwable ignored) {}

            ensureConfigurationController(atClass, activityThread);
            // On ONYX e-ink devices, populating mBoundApplication breaks video mirroring.
            if (!"ONYX".equalsIgnoreCase(Build.BRAND)) {
                ensureBoundApplication(atClass, activityThread);
            }

            // 5. Obtain system context and wrap with ShellContext.
            Method getSysCtx = atClass.getDeclaredMethod("getSystemContext");
            getSysCtx.setAccessible(true);
            Context base = (Context) getSysCtx.invoke(activityThread);
            if (base == null) {
                return null;
            }
            ShellContext shell = new ShellContext(base);

            // 6. Populate ActivityThread.mInitialApplication so API 37 AudioPolicy/Context checks succeed.
            ensureInitialApplication(atClass, activityThread, shell);
            return shell;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void ensureConfigurationController(Class<?> atClass, Object activityThread) {
        try {
            Field ccField = atClass.getDeclaredField("mConfigurationController");
            ccField.setAccessible(true);
            if (ccField.get(activityThread) != null) {
                return;
            }
            Class<?> ccClass = ccField.getType();
            Constructor<?> ccCtor = ccClass.getDeclaredConstructor(atClass);
            ccCtor.setAccessible(true);
            ccField.set(activityThread, ccCtor.newInstance(activityThread));
        } catch (Throwable ignored) {}
    }

    private static void ensureBoundApplication(Class<?> atClass, Object activityThread) {
        try {
            Field boundField = atClass.getDeclaredField("mBoundApplication");
            boundField.setAccessible(true);
            Object bindData = boundField.get(activityThread);
            if (bindData == null) {
                Class<?> bindDataClass = boundField.getType();
                Constructor<?> ctor = bindDataClass.getDeclaredConstructor();
                ctor.setAccessible(true);
                bindData = ctor.newInstance();
                boundField.set(activityThread, bindData);
            }

            try {
                Field procField = bindData.getClass().getDeclaredField("processName");
                procField.setAccessible(true);
                procField.set(bindData, SHELL_PACKAGE);
            } catch (Throwable ignored) {}

            Field appInfoField = bindData.getClass().getDeclaredField("appInfo");
            appInfoField.setAccessible(true);
            ApplicationInfo appInfo = (ApplicationInfo) appInfoField.get(bindData);
            if (appInfo == null) {
                appInfo = new ApplicationInfo();
                appInfoField.set(bindData, appInfo);
            }
            appInfo.packageName = SHELL_PACKAGE;
            appInfo.processName = SHELL_PACKAGE;
            appInfo.uid = Process.SHELL_UID;
            if (appInfo.targetSdkVersion == 0) {
                appInfo.targetSdkVersion = Build.VERSION.SDK_INT;
            }
        } catch (Throwable ignored) {}
    }

    @SuppressWarnings("unchecked")
    private static void ensureInitialApplication(Class<?> atClass, Object activityThread, Context shell) {
        try {
            Field initAppField = atClass.getDeclaredField("mInitialApplication");
            initAppField.setAccessible(true);
            Application app = null;
            try {
                app = Instrumentation.newApplication(Application.class, shell);
            } catch (Throwable ignored) {
                try {
                    app = new Application();
                    Method attach = Application.class.getDeclaredMethod("attach", Context.class);
                    attach.setAccessible(true);
                    attach.invoke(app, shell);
                } catch (Throwable ignored2) {
                    app = null;
                }
            }
            if (app != null) {
                initAppField.set(activityThread, app);
                try {
                    Field allAppsField = atClass.getDeclaredField("mAllApplications");
                    allAppsField.setAccessible(true);
                    Object listObj = allAppsField.get(activityThread);
                    if (listObj instanceof List) {
                        List<Object> allApps = (List<Object>) listObj;
                        if (!allApps.contains(app)) {
                            allApps.add(app);
                        }
                    }
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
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
        if (svc != null
            && ("clipboard".equals(name)
                || "semclipboard".equals(name)
                || Context.ACTIVITY_SERVICE.equals(name))) {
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
