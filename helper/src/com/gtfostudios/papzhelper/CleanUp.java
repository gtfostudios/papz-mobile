package com.gtfostudios.papzhelper;

import android.os.Looper;
import android.system.Os;

import java.io.IOException;
import java.io.OutputStream;

/**
 * Crash-proof detached watchdog process using {@link Os#setsid()} and an inherited stdin pipe.
 *
 * <p>Spawns lazily when physical display power is turned off (or other persistent device state is
 * altered). If {@code papz-helper} exits normally, is killed with {@code SIGKILL}, or loses its
 * ADB session on USB disconnect, stdin hits EOF and {@code CleanUp} immediately restores the
 * physical OLED display back to {@code POWER_MODE_NORMAL}.
 *
 * <p>Unlike ephemeral screen-mirroring daemons, {@code CleanUp} does NOT unlink
 * {@code /data/local/tmp/papz-helper.dex} because {@code papz-mobile} caches and FNV-1a verifies
 * the DEX across commands.
 */
public final class CleanUp {
    private static final String DEX_PATH = "/data/local/tmp/papz-helper.dex";
    private static final Object LOCK = new Object();

    private static Process childProcess;
    private static OutputStream childStdin;
    private static boolean pendingRestoreDisplayPower;

    private CleanUp() {}

    static void ensureStartedAndTrackDisplayPower(boolean restoreOnExit) {
        synchronized (LOCK) {
            pendingRestoreDisplayPower = restoreOnExit;
            if (childProcess == null || !isAlive(childProcess)) {
                startChildLocked();
            }
            sendFlagLocked(restoreOnExit ? 1 : 0);
        }
    }

    static void setRestoreDisplayPower(boolean restoreOnExit) {
        synchronized (LOCK) {
            pendingRestoreDisplayPower = restoreOnExit;
            if (childProcess != null && isAlive(childProcess)) {
                sendFlagLocked(restoreOnExit ? 1 : 0);
            }
        }
    }

    static void shutdownClean() {
        synchronized (LOCK) {
            if (childProcess != null && isAlive(childProcess)) {
                // Tell watchdog restore is not needed if display is already back on.
                if (!DisplayPower.isScreenPoweredOff()) {
                    sendFlagLocked(0);
                }
                try {
                    if (childStdin != null) childStdin.close();
                } catch (Throwable ignored) {}
            }
            childStdin = null;
            childProcess = null;
        }
    }

    private static void startChildLocked() {
        try {
            ProcessBuilder pb = new ProcessBuilder(
                "app_process",
                "/",
                CleanUp.class.getName()
            );
            pb.environment().put("CLASSPATH", DEX_PATH);
            pb.redirectErrorStream(true);
            childProcess = pb.start();
            childStdin = childProcess.getOutputStream();
        } catch (Throwable ignored) {
            childProcess = null;
            childStdin = null;
        }
    }

    private static void sendFlagLocked(int flag) {
        if (childStdin == null) return;
        try {
            childStdin.write(flag);
            childStdin.flush();
        } catch (Throwable ignored) {
            childStdin = null;
        }
    }

    private static boolean isAlive(Process p) {
        try {
            p.exitValue();
            return false;
        } catch (IllegalThreadStateException stillRunning) {
            return true;
        }
    }

    @SuppressWarnings("deprecation")
    public static void main(String[] args) {
        try {
            // Detach into a new session so ADB/parent signals do not kill the cleanup watcher.
            Os.setsid();
        } catch (Throwable ignored) {}

        ShellContext.dropRootUidIfNeeded();
        try {
            if (Looper.getMainLooper() == null) {
                Looper.prepareMainLooper();
            }
        } catch (Throwable ignored) {}
        ShellContext.bootstrap();

        boolean restoreDisplayPower = false;
        try {
            int msg;
            while ((msg = System.in.read()) != -1) {
                restoreDisplayPower = (msg != 0);
            }
        } catch (IOException ignored) {
            // Expected when parent dies.
        }

        if (restoreDisplayPower) {
            try {
                DisplayPower.applyPowerMode(DisplayPower.POWER_MODE_NORMAL);
            } catch (Throwable ignored) {}
        }
    }
}
