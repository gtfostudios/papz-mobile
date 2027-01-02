package com.gtfostudios.papzhelper;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Display;
import android.view.Surface;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Manages focus-isolated headless {@link VirtualDisplay} instances backed by push-based
 * {@link ImageReader} surfaces with monotonic {@code frameSeq} tracking for zero-encode
 * {@code UNCHANGED} smart-diff captures.
 *
 * <p>Uses verified Android 17 (API 37) isolation bitmask {@code 0x17dc9} (degrading newer flags
 * on older APIs) and configures {@code IWindowManager.setDisplayImePolicy(displayId, 2)} directly
 * via {@code ServiceManager.getService("window")} (never {@code WindowManagerGlobal}).
 */
final class VirtualDisplayManager {
    // Verified isolation flag bits (recommended full mask on API 34+: 0x17dc9).
    static final int FLAG_PUBLIC                     = 1 << 0;  // 0x00001
    static final int FLAG_OWN_CONTENT_ONLY           = 1 << 3;  // 0x00008
    static final int FLAG_SUPPORTS_TOUCH             = 1 << 6;  // 0x00040
    static final int FLAG_ROTATES_WITH_CONTENT       = 1 << 7;  // 0x00080
    static final int FLAG_DESTROY_CONTENT_ON_REMOVAL = 1 << 8;  // 0x00100
    static final int FLAG_SHOULD_SHOW_SYSTEM_DECOR   = 1 << 9;  // 0x00200
    static final int FLAG_TRUSTED                    = 1 << 10; // 0x00400 (API 30+)
    static final int FLAG_OWN_DISPLAY_GROUP          = 1 << 11; // 0x00800 (API 31+)
    static final int FLAG_ALWAYS_UNLOCKED            = 1 << 12; // 0x01000 (API 31+)
    static final int FLAG_TOUCH_FEEDBACK_DISABLED    = 1 << 13; // 0x02000 (API 31+)
    static final int FLAG_OWN_FOCUS                  = 1 << 14; // 0x04000 (API 33+)
    static final int FLAG_DEVICE_DISPLAY_GROUP       = 1 << 15; // 0x08000 (API 34+)
    static final int FLAG_STEAL_TOP_FOCUS_DISABLED   = 1 << 16; // 0x10000 (API 34+)
    static final int FLAG_ALLOWS_CONTENT_MODE_SWITCH = 1 << 17; // 0x20000 (API 37+ Desktop Windowing)
    static final int RECOMMENDED_ISOLATION_FLAGS     = 0x17dc9;

    // IWindowManager.DISPLAY_IME_POLICY_HIDE = 2 (prevents IME from popping onto Display 0).
    private static final int DISPLAY_IME_POLICY_HIDE = 2;
    private static final int IMAGE_READER_MAX_IMAGES = 4;

    private static final ConcurrentHashMap<Integer, ManagedDisplay> DISPLAYS = new ConcurrentHashMap<>();
    private static final Object INIT_LOCK = new Object();

    private static DisplayManager displayManager;
    private static HandlerThread readerThread;
    private static Handler readerHandler;

    static final class ManagedDisplay {
        final Object lock = new Object();
        final int displayId;
        final String name;
        final VirtualDisplay virtualDisplay;
        final AtomicLong frameSeq = new AtomicLong(0L);
        volatile int width;
        volatile int height;
        volatile int dpi;
        ImageReader imageReader;
        Image latestImage;
        boolean closed;

        ManagedDisplay(
            int displayId,
            String name,
            VirtualDisplay virtualDisplay,
            ImageReader imageReader,
            int width,
            int height,
            int dpi
        ) {
            this.displayId = displayId;
            this.name = name;
            this.virtualDisplay = virtualDisplay;
            this.imageReader = imageReader;
            this.width = width;
            this.height = height;
            this.dpi = dpi;
        }
    }

    static final class FrameBitmap {
        final long seq;
        final Bitmap bitmap;

        FrameBitmap(long seq, Bitmap bitmap) {
            this.seq = seq;
            this.bitmap = bitmap;
        }
    }

    private VirtualDisplayManager() {}

    static DisplayManager getDisplayManager(Context ctx) throws Exception {
        synchronized (INIT_LOCK) {
            if (displayManager != null) {
                return displayManager;
            }
            if (ctx == null) {
                throw new IllegalStateException("ShellContext unavailable for DisplayManager");
            }
            // Prefer hidden DisplayManager(Context) constructor verified on API 37.
            try {
                Constructor<DisplayManager> ctor = DisplayManager.class.getDeclaredConstructor(Context.class);
                ctor.setAccessible(true);
                displayManager = ctor.newInstance(ctx);
                return displayManager;
            } catch (Throwable ignored) {}

            Object svc = ctx.getSystemService(Context.DISPLAY_SERVICE);
            if (svc instanceof DisplayManager) {
                displayManager = (DisplayManager) svc;
                return displayManager;
            }
            throw new IllegalStateException("Unable to obtain DisplayManager");
        }
    }

    private static Handler ensureReaderHandler() {
        synchronized (INIT_LOCK) {
            if (readerHandler == null) {
                readerThread = new HandlerThread("papz-vd-reader");
                readerThread.setDaemon(true);
                readerThread.start();
                readerHandler = new Handler(readerThread.getLooper());
            }
            return readerHandler;
        }
    }

    static int create(Context ctx, int width, int height, int dpi, String name) throws Exception {
        return create(ctx, width, height, dpi, name, false);
    }

    static int create(
        Context ctx,
        int width,
        int height,
        int dpi,
        String name,
        boolean desktopMode
    ) throws Exception {
        int w = clamp(width, 128, 4096);
        int h = clamp(height, 128, 4096);
        int d = clamp(dpi, 72, 640);
        String label = (name == null || name.trim().isEmpty()) ? "papz-vd" : name.trim();

        DisplayManager dm = getDisplayManager(ctx);
        Handler handler = ensureReaderHandler();
        ImageReader reader = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, IMAGE_READER_MAX_IMAGES);

        VirtualDisplay vd = null;
        try {
            vd = createVirtualDisplayWithFallback(dm, label, w, h, d, reader.getSurface(), desktopMode);
            if (vd == null || vd.getDisplay() == null) {
                throw new IllegalStateException("createVirtualDisplay returned null");
            }
            int displayId = vd.getDisplay().getDisplayId();
            ManagedDisplay entry = new ManagedDisplay(displayId, label, vd, reader, w, h, d);
            attachImageListener(entry, reader, handler);
            DISPLAYS.put(displayId, entry);

            // Prevent virtual display soft keyboards from hijacking Display 0.
            setDisplayImePolicyHide(displayId);
            return displayId;
        } catch (Throwable t) {
            if (vd != null) {
                try { vd.release(); } catch (Throwable ignored) {}
            }
            try { reader.close(); } catch (Throwable ignored) {}
            if (t instanceof Exception) throw (Exception) t;
            throw new RuntimeException(t);
        }
    }

    static void resize(int displayId, int width, int height, int dpi) throws Exception {
        ManagedDisplay entry = DISPLAYS.get(displayId);
        if (entry == null) {
            throw new IllegalArgumentException("unknown managed virtual display: " + displayId);
        }
        int w = clamp(width, 128, 4096);
        int h = clamp(height, 128, 4096);
        int d = clamp(dpi, 72, 640);

        Handler handler = ensureReaderHandler();
        ImageReader newReader = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, IMAGE_READER_MAX_IMAGES);

        ImageReader oldReader;
        synchronized (entry.lock) {
            if (entry.closed) {
                newReader.close();
                throw new IllegalStateException("virtual display already closed: " + displayId);
            }
            oldReader = entry.imageReader;
            if (entry.latestImage != null) {
                try { entry.latestImage.close(); } catch (Throwable ignored) {}
                entry.latestImage = null;
            }
            entry.imageReader = newReader;
            entry.width = w;
            entry.height = h;
            entry.dpi = d;
            attachImageListener(entry, newReader, handler);
            entry.virtualDisplay.setSurface(newReader.getSurface());
            entry.virtualDisplay.resize(w, h, d);
        }
        if (oldReader != null) {
            try { oldReader.setOnImageAvailableListener(null, null); } catch (Throwable ignored) {}
            try { oldReader.close(); } catch (Throwable ignored) {}
        }
    }

    static void destroy(int displayId) {
        ManagedDisplay entry = DISPLAYS.remove(displayId);
        if (entry == null) {
            throw new IllegalArgumentException("unknown managed virtual display: " + displayId);
        }
        closeManagedDisplay(entry);
    }

    static void releaseAll() {
        List<ManagedDisplay> all = new ArrayList<>(DISPLAYS.values());
        DISPLAYS.clear();
        for (ManagedDisplay entry : all) {
            closeManagedDisplay(entry);
        }
    }

    static int activeCount() {
        return DISPLAYS.size();
    }

    static ManagedDisplay get(int displayId) {
        return DISPLAYS.get(displayId);
    }

    static String formatList() {
        List<ManagedDisplay> entries = new ArrayList<>(DISPLAYS.values());
        Collections.sort(entries, Comparator.comparingInt(a -> a.displayId));
        StringBuilder sb = new StringBuilder();
        for (ManagedDisplay entry : entries) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(entry.displayId)
                .append(' ').append(entry.width)
                .append(' ').append(entry.height)
                .append(' ').append(entry.dpi)
                .append(' ').append(entry.frameSeq.get());
        }
        return sb.toString();
    }

    static int queryRotation(Context ctx, int displayId) {
        try {
            DisplayManager dm = getDisplayManager(ctx);
            Display d = dm.getDisplay(displayId >= 0 ? displayId : Display.DEFAULT_DISPLAY);
            if (d != null) {
                return d.getRotation();
            }
        } catch (Throwable ignored) {}
        return 0;
    }

    /**
     * Resolves {@code DisplayInfo.uniqueId} via {@code DisplayManagerGlobal} for API 35+
     * {@code InputManager.addUniqueIdAssociationByPort} virtual HID routing.
     */
    static String getDisplayUniqueId(Context ctx, int displayId) {
        try {
            Class<?> dmgCls = Class.forName("android.hardware.display.DisplayManagerGlobal");
            Object dmg = dmgCls.getDeclaredMethod("getInstance").invoke(null);
            if (dmg == null) return null;
            Object info = dmgCls.getMethod("getDisplayInfo", int.class).invoke(dmg, displayId);
            if (info == null) return null;
            Object uid = info.getClass().getDeclaredField("uniqueId").get(info);
            return uid instanceof String ? (String) uid : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * Copies the latest push-delivered {@link ImageReader} frame for a managed virtual display.
     * Waits briefly (up to {@code waitMs}) if no frame has arrived yet.
     */
    static FrameBitmap copyLatestFrame(int displayId, long waitMs) {
        ManagedDisplay entry = DISPLAYS.get(displayId);
        if (entry == null) {
            return null;
        }
        long deadline = System.currentTimeMillis() + Math.max(0L, waitMs);
        while (true) {
            synchronized (entry.lock) {
                if (entry.closed) return null;
                if (entry.latestImage != null) {
                    Bitmap bmp = imageToBitmap(entry.latestImage);
                    return new FrameBitmap(entry.frameSeq.get(), bmp);
                }
            }
            if (System.currentTimeMillis() >= deadline) {
                return null;
            }
            try {
                Thread.sleep(15L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
    }

    /**
     * Smart-diff WebP capture for a managed Virtual Display:
     * returns {@code "UNCHANGED <seq>"} immediately (&lt;1 ms, zero encode) when
     * {@code ifNewerThanSeq > 0 && currentSeq <= ifNewerThanSeq}; otherwise encodes
     * {@code "OK <seq> <len>\n<webp_bytes>"}.
     */
    static byte[] captureSmartWebp(int displayId, int maxDim, int quality, long ifNewerThanSeq) throws Exception {
        ManagedDisplay entry = DISPLAYS.get(displayId);
        if (entry == null) {
            throw new IllegalArgumentException("unknown managed virtual display: " + displayId);
        }
        long currentSeq = entry.frameSeq.get();
        if (ifNewerThanSeq > 0L && currentSeq <= ifNewerThanSeq) {
            return ("UNCHANGED " + currentSeq).getBytes(StandardCharsets.UTF_8);
        }

        FrameBitmap frame = copyLatestFrame(displayId, 200L);
        if (frame == null || frame.bitmap == null) {
            if (ifNewerThanSeq > 0L) {
                return ("UNCHANGED " + entry.frameSeq.get()).getBytes(StandardCharsets.UTF_8);
            }
            throw new IllegalStateException("no rendered frame available yet on virtual display " + displayId);
        }
        try {
            byte[] webp = encodeWebp(frame.bitmap, maxDim, quality);
            return buildSmartOkFrame(frame.seq, webp);
        } finally {
            frame.bitmap.recycle();
        }
    }

    static byte[] capturePng(int displayId) throws Exception {
        FrameBitmap frame = copyLatestFrame(displayId, 200L);
        if (frame == null || frame.bitmap == null) {
            throw new IllegalStateException("no rendered frame available yet on virtual display " + displayId);
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(128 * 1024);
            frame.bitmap.compress(Bitmap.CompressFormat.PNG, 100, baos);
            return baos.toByteArray();
        } finally {
            frame.bitmap.recycle();
        }
    }

    @SuppressWarnings("deprecation")
    static byte[] encodeWebp(Bitmap raw, int maxDim, int quality) {
        Bitmap target = raw;
        try {
            int w = raw.getWidth();
            int h = raw.getHeight();
            int longest = Math.max(w, h);
            if (maxDim > 0 && longest > maxDim) {
                float scale = (float) maxDim / (float) longest;
                int newW = Math.max(1, Math.round(w * scale));
                int newH = Math.max(1, Math.round(h * scale));
                target = Bitmap.createScaledBitmap(raw, newW, newH, true);
            }
            int q = clamp(quality, 40, 100);
            Bitmap.CompressFormat fmt;
            if (Build.VERSION.SDK_INT >= 30) {
                fmt = (q >= 100) ? Bitmap.CompressFormat.WEBP_LOSSLESS : Bitmap.CompressFormat.WEBP_LOSSY;
            } else {
                fmt = Bitmap.CompressFormat.WEBP;
            }
            ByteArrayOutputStream baos = new ByteArrayOutputStream(32 * 1024);
            target.compress(fmt, q, baos);
            return baos.toByteArray();
        } finally {
            if (target != raw) {
                target.recycle();
            }
        }
    }

    static byte[] buildSmartOkFrame(long seq, byte[] webp) {
        byte[] header = ("OK " + seq + " " + webp.length + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[header.length + webp.length];
        System.arraycopy(header, 0, out, 0, header.length);
        System.arraycopy(webp, 0, out, header.length, webp.length);
        return out;
    }

    private static void attachImageListener(ManagedDisplay entry, ImageReader reader, Handler handler) {
        reader.setOnImageAvailableListener(r -> {
            synchronized (entry.lock) {
                if (entry.closed || entry.imageReader != r) {
                    try {
                        Image stale = r.acquireLatestImage();
                        if (stale != null) stale.close();
                    } catch (Throwable ignored) {}
                    return;
                }
                Image img;
                try {
                    img = r.acquireLatestImage();
                } catch (Throwable ignored) {
                    return;
                }
                if (img == null) {
                    return;
                }
                if (entry.latestImage != null) {
                    try { entry.latestImage.close(); } catch (Throwable ignored) {}
                }
                entry.latestImage = img;
                entry.frameSeq.incrementAndGet();
            }
        }, handler);
    }

    private static Bitmap imageToBitmap(Image img) {
        Image.Plane plane = img.getPlanes()[0];
        ByteBuffer buf = plane.getBuffer();
        int w = img.getWidth();
        int h = img.getHeight();
        int pixelStride = plane.getPixelStride();
        int rowStride = plane.getRowStride();
        int rowPadding = rowStride - pixelStride * w;
        buf.rewind();
        if (rowPadding <= 0) {
            Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            bmp.copyPixelsFromBuffer(buf);
            return bmp;
        }
        int paddedW = w + rowPadding / pixelStride;
        Bitmap padded = Bitmap.createBitmap(paddedW, h, Bitmap.Config.ARGB_8888);
        padded.copyPixelsFromBuffer(buf);
        Bitmap cropped = Bitmap.createBitmap(padded, 0, 0, w, h);
        padded.recycle();
        return cropped;
    }

    private static void closeManagedDisplay(ManagedDisplay entry) {
        ImageReader readerToClose;
        synchronized (entry.lock) {
            if (entry.closed) return;
            entry.closed = true;
            if (entry.latestImage != null) {
                try { entry.latestImage.close(); } catch (Throwable ignored) {}
                entry.latestImage = null;
            }
            readerToClose = entry.imageReader;
            entry.imageReader = null;
        }
        try { entry.virtualDisplay.release(); } catch (Throwable ignored) {}
        if (readerToClose != null) {
            try { readerToClose.setOnImageAvailableListener(null, null); } catch (Throwable ignored) {}
            try { readerToClose.close(); } catch (Throwable ignored) {}
        }
    }

    private static int computeIsolationFlags(boolean desktopMode) {
        int flags = FLAG_PUBLIC
            | FLAG_SUPPORTS_TOUCH
            | FLAG_ROTATES_WITH_CONTENT
            | FLAG_DESTROY_CONTENT_ON_REMOVAL;
        // Android 17-18 Desktop Windowing requires omitting OWN_CONTENT_ONLY and
        // SHOULD_SHOW_SYSTEM_DECORATIONS while setting ALLOWS_CONTENT_MODE_SWITCH (1 << 17).
        if (desktopMode) {
            if (Build.VERSION.SDK_INT >= 30) {
                flags |= FLAG_TRUSTED;
            }
            if (Build.VERSION.SDK_INT >= 31) {
                flags |= FLAG_OWN_DISPLAY_GROUP | FLAG_ALWAYS_UNLOCKED | FLAG_TOUCH_FEEDBACK_DISABLED;
            }
            if (Build.VERSION.SDK_INT >= 33) {
                flags |= FLAG_OWN_FOCUS;
            }
            if (Build.VERSION.SDK_INT >= 34) {
                flags |= FLAG_STEAL_TOP_FOCUS_DISABLED;
            }
            if (Build.VERSION.SDK_INT >= 37) {
                flags |= FLAG_ALLOWS_CONTENT_MODE_SWITCH;
            }
            return flags;
        }

        flags |= FLAG_OWN_CONTENT_ONLY;
        if (Build.VERSION.SDK_INT >= 30) {
            flags |= FLAG_TRUSTED;
        }
        if (Build.VERSION.SDK_INT >= 31) {
            flags |= FLAG_OWN_DISPLAY_GROUP | FLAG_ALWAYS_UNLOCKED | FLAG_TOUCH_FEEDBACK_DISABLED;
        }
        if (Build.VERSION.SDK_INT >= 33) {
            flags |= FLAG_OWN_FOCUS;
        }
        if (Build.VERSION.SDK_INT >= 34) {
            flags |= FLAG_STEAL_TOP_FOCUS_DISABLED;
        }
        return flags;
    }

    private static VirtualDisplay createVirtualDisplayWithFallback(
        DisplayManager dm,
        String name,
        int width,
        int height,
        int dpi,
        Surface surface,
        boolean desktopMode
    ) throws Exception {
        int full = computeIsolationFlags(desktopMode);
        int[] candidates = desktopMode
            ? new int[] {
                full,
                full & ~FLAG_ALLOWS_CONTENT_MODE_SWITCH,
                full & ~(FLAG_ALLOWS_CONTENT_MODE_SWITCH | FLAG_STEAL_TOP_FOCUS_DISABLED | FLAG_OWN_FOCUS),
                FLAG_PUBLIC | FLAG_SUPPORTS_TOUCH | FLAG_ROTATES_WITH_CONTENT
                    | FLAG_DESTROY_CONTENT_ON_REMOVAL | FLAG_TRUSTED,
                FLAG_PUBLIC | FLAG_OWN_CONTENT_ONLY
            }
            : new int[] {
                full,
                full & ~(FLAG_STEAL_TOP_FOCUS_DISABLED | FLAG_OWN_FOCUS),
                FLAG_PUBLIC | FLAG_OWN_CONTENT_ONLY | FLAG_SUPPORTS_TOUCH
                    | FLAG_ROTATES_WITH_CONTENT | FLAG_DESTROY_CONTENT_ON_REMOVAL | FLAG_TRUSTED,
                FLAG_PUBLIC | FLAG_OWN_CONTENT_ONLY
            };
        Throwable lastErr = null;
        int prevFlags = -1;
        for (int flags : candidates) {
            if (flags == prevFlags) continue;
            prevFlags = flags;
            try {
                VirtualDisplay vd = dm.createVirtualDisplay(name, width, height, dpi, surface, flags);
                if (vd != null) return vd;
            } catch (SecurityException | IllegalArgumentException e) {
                lastErr = e;
            }
        }
        if (lastErr instanceof Exception) throw (Exception) lastErr;
        throw new IllegalStateException("createVirtualDisplay failed", lastErr);
    }

    /**
     * Configures {@code IWindowManager.setDisplayImePolicy(displayId, 2)} directly via
     * {@code ServiceManager.getService("window")} -> {@code IWindowManager$Stub.asInterface},
     * falling back to {@code setShouldShowIme(displayId, false)} on API 29–30.
     * Never calls {@code WindowManagerGlobal.getWindowManagerService()} (breaks on API 37).
     */
    static void setDisplayImePolicyHide(int displayId) {
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Method getService = smCls.getMethod("getService", String.class);
            Object binder = getService.invoke(null, "window");
            if (binder == null) return;
            Class<?> stubCls = Class.forName("android.view.IWindowManager$Stub");
            Class<?> binderCls = Class.forName("android.os.IBinder");
            Method asInterface = stubCls.getMethod("asInterface", binderCls);
            Object iwm = asInterface.invoke(null, binder);
            if (iwm == null) return;
            try {
                Method setPolicy = iwm.getClass().getMethod("setDisplayImePolicy", int.class, int.class);
                setPolicy.invoke(iwm, displayId, DISPLAY_IME_POLICY_HIDE);
            } catch (NoSuchMethodException olderApi) {
                Method setShowIme = iwm.getClass().getMethod("setShouldShowIme", int.class, boolean.class);
                setShowIme.invoke(iwm, displayId, false);
            }
        } catch (Throwable ignored) {}
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }
}
