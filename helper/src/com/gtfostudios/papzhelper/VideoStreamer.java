package com.gtfostudios.papzhelper;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Point;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.hardware.display.VirtualDisplayConfig;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;
import android.system.Os;
import android.view.Display;
import android.view.Surface;

import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Hardware {@link MediaCodec} H.264 Annex-B video streaming server listening on
 * {@code localabstract:papz_mobile_video}.
 *
 * <p>Uses a single persistent {@link LocalServerSocket} across {@code VIDEO_START}/{@code VIDEO_STOP}
 * cycles because Android's {@code LocalServerSocket.close()} does not unblock a thread waiting in
 * {@code accept()}, which otherwise leaves {@code @papz_mobile_video} bound ({@code EADDRINUSE}) on
 * back-to-back recordings. {@link #shutdown()} wakes {@code accept()} cleanly on daemon exit.
 *
 * <p>Emits exact {@code PMV1} 20-byte big-endian framed packets:
 * <pre>
 *   [0..4]   ASCII "PMV1"
 *   [4]      flags: 0x04=STREAM_INFO, 0x01=CODEC_CONFIG (SPS+PPS), 0x02=KEYFRAME (IDR), 0x00=delta P
 *   [5]      codec: 1=H.264 Annex-B
 *   [6..8]   reserved u16 (0)
 *   [8..16]  pts_us u64 BE
 *   [16..20] payload_len u32 BE
 *   [20..]   payload bytes
 * </pre>
 */
final class VideoStreamer {
    static final String VIDEO_SOCKET_NAME = "papz_mobile_video";

    private static final byte FLAG_DELTA        = 0x00;
    private static final byte FLAG_CODEC_CONFIG = 0x01;
    private static final byte FLAG_KEYFRAME     = 0x02;
    private static final byte FLAG_STREAM_INFO  = 0x04;
    private static final byte CODEC_H264_ANNEXB = 0x01;
    private static final byte CODEC_HEVC_ANNEXB = 0x02;
    private static final byte CODEC_AV1         = 0x03;

    private static final String TIER_HW = "hw";
    private static final String TIER_INPROC_SW = "inproc_sw";
    private static final String TIER_IPC_SW = "ipc_sw";

    private static final int[] DOWNSIZE_WIDTH_LADDER = new int[] { 2560, 1920, 1600, 1280, 1024, 800, 640 };
    private static final int MAX_RECONFIGURE_RETRIES = 6;

    private static final Object STATE_LOCK = new Object();
    private static volatile boolean serverRunning;
    private static LocalServerSocket serverSocket;
    private static Thread acceptThread;
    private static volatile Session activeSession;

    private VideoStreamer() {}

    static boolean isRunning() {
        Session s = activeSession;
        return s != null && s.running;
    }

    static void start(Context ctx, int displayId, int maxWidth, int maxFps, int bitrateBps) throws Exception {
        start(ctx, displayId, maxWidth, maxFps, bitrateBps, "h264");
    }

    static void start(
        Context ctx,
        int displayId,
        int maxWidth,
        int maxFps,
        int bitrateBps,
        String codecReq
    ) throws Exception {
        start(ctx, displayId, maxWidth, maxFps, bitrateBps, codecReq, null);
    }

    static void start(
        Context ctx,
        int displayId,
        int maxWidth,
        int maxFps,
        int bitrateBps,
        String codecReq,
        String codecOptions
    ) throws Exception {
        synchronized (STATE_LOCK) {
            stopLocked();
            ensureServerSocketLocked();
            Session session = new Session(ctx, displayId, maxWidth, maxFps, bitrateBps, codecReq, codecOptions, null, false, 1.0f);
            session.start();
            activeSession = session;
        }
    }

    /**
     * Starts a zero-copy {@code Camera2 -> OpenGLRunner (VFLIP) -> MediaCodec} hardware video stream
     * over {@code localabstract:papz_mobile_video} ({@code PMV1}).
     */
    static void startCamera(
        Context ctx,
        String cameraSelector,
        int maxWidth,
        int maxFps,
        int bitrateBps,
        String codecReq,
        boolean torch,
        float zoom
    ) throws Exception {
        synchronized (STATE_LOCK) {
            stopLocked();
            ensureServerSocketLocked();
            Session session = new Session(
                ctx, -1, maxWidth, maxFps, bitrateBps, codecReq, null,
                cameraSelector != null ? cameraSelector : "back", torch, zoom
            );
            session.start();
            activeSession = session;
        }
    }

    /**
     * Dynamically adjusts the active hardware encoder bitrate in-flight via
     * {@link MediaCodec#PARAMETER_KEY_VIDEO_BITRATE} without restarting the stream.
     */
    static boolean setBitrate(int bitrateBps) {
        Session s = activeSession;
        return s != null && s.running && s.updateBitrate(bitrateBps);
    }

    /**
     * Enumerates available video encoders (hardware-first, 3-tier classified for Android 18
     * in-process codecs) with exact alignment, max bounds, and API 30+ low-latency capability flags.
     * Format per line: {@code mime|name|hw=1/0|align=WxH|max=WxH|low_latency=1/0|tier=hw|inproc_sw|ipc_sw}
     */
    static String listHardwareEncoders() {
        StringBuilder sb = new StringBuilder();
        try {
            MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
            String[] targetMimes = new String[] {
                MediaFormat.MIMETYPE_VIDEO_AVC,
                MediaFormat.MIMETYPE_VIDEO_HEVC,
                "video/av01",
                "video/vvc"
            };
            for (MediaCodecInfo info : list.getCodecInfos()) {
                if (!info.isEncoder()) continue;
                String name = info.getName();
                String tier = classifyCodecTier(info);
                boolean hw = TIER_HW.equals(tier);
                for (String mime : targetMimes) {
                    if (!supportsMime(info, mime)) continue;
                    int alignW = 16;
                    int alignH = 16;
                    int maxW = 1920;
                    int maxH = 1920;
                    boolean lowLat = false;
                    try {
                        MediaCodecInfo.CodecCapabilities caps = info.getCapabilitiesForType(mime);
                        if (caps != null) {
                            MediaCodecInfo.VideoCapabilities vc = caps.getVideoCapabilities();
                            if (vc != null) {
                                alignW = Math.max(2, vc.getWidthAlignment());
                                alignH = Math.max(2, vc.getHeightAlignment());
                                maxW = vc.getSupportedWidths().getUpper();
                                maxH = vc.getSupportedHeights().getUpper();
                            }
                            if (Build.VERSION.SDK_INT >= 30) {
                                lowLat = caps.isFeatureSupported(
                                    MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency
                                );
                            }
                        }
                    } catch (Throwable ignored) {}
                    if (sb.length() > 0) sb.append('\n');
                    sb.append(mime)
                        .append('|').append(name)
                        .append("|hw=").append(hw ? 1 : 0)
                        .append("|align=").append(alignW).append('x').append(alignH)
                        .append("|max=").append(maxW).append('x').append(maxH)
                        .append("|low_latency=").append(lowLat ? 1 : 0)
                        .append("|tier=").append(tier);
                }
            }
        } catch (Throwable ignored) {}
        return sb.toString();
    }

    /**
     * Returns all Android 18+ in-process sandboxed Codec 2.0 names ({@code c2.android.inproc.*})
     * present on the device (audio or video, encoders or decoders) for {@code HW_PROBE}.
     */
    static List<String> listInprocCodecs() {
        List<String> out = new ArrayList<>();
        try {
            MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
            for (MediaCodecInfo info : list.getCodecInfos()) {
                String name = info.getName();
                if (name != null && name.toLowerCase().startsWith("c2.android.inproc.")) {
                    out.add(name);
                }
            }
        } catch (Throwable ignored) {}
        return out;
    }

    static boolean probeDisplayWindowListener() {
        try {
            Class.forName("android.view.IDisplayWindowListener");
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            IBinder binder = (IBinder) smCls.getMethod("getService", String.class).invoke(null, "window");
            if (binder == null) return false;
            Class<?> stubCls = Class.forName("android.view.IWindowManager$Stub");
            Object iwm = stubCls.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (iwm == null) return false;
            Class<?> iface = Class.forName("android.view.IDisplayWindowListener");
            iwm.getClass().getMethod("registerDisplayWindowListener", iface);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void stop() {
        synchronized (STATE_LOCK) {
            stopLocked();
        }
    }

    /**
     * Permanently tears down the active session AND unbinds {@code localabstract:papz_mobile_video}
     * on daemon exit/shutdown by waking the blocked {@code LocalServerSocket.accept()} call.
     */
    static void shutdown() {
        LocalServerSocket ssToClose;
        Thread acceptToJoin;
        synchronized (STATE_LOCK) {
            stopLocked();
            serverRunning = false;
            ssToClose = serverSocket;
            serverSocket = null;
            acceptToJoin = acceptThread;
            acceptThread = null;
        }
        if (ssToClose != null) {
            // Wake Android's LocalServerSocket.accept() via a dummy self-connect before closing.
            try (LocalSocket wake = new LocalSocket()) {
                wake.connect(new LocalSocketAddress(VIDEO_SOCKET_NAME, LocalSocketAddress.Namespace.ABSTRACT));
            } catch (Throwable ignored) {}
            try { ssToClose.close(); } catch (Throwable ignored) {}
        }
        if (acceptToJoin != null) {
            acceptToJoin.interrupt();
            try { acceptToJoin.join(300L); } catch (InterruptedException ignored) {}
        }
    }

    private static void ensureServerSocketLocked() throws IOException {
        if (serverSocket != null && serverRunning) {
            return;
        }
        serverSocket = new LocalServerSocket(VIDEO_SOCKET_NAME);
        serverRunning = true;
        acceptThread = new Thread(VideoStreamer::acceptLoop, "papz-video-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    private static void acceptLoop() {
        while (serverRunning) {
            LocalSocket sock;
            try {
                LocalServerSocket ss = serverSocket;
                if (ss == null) break;
                sock = ss.accept();
            } catch (Throwable t) {
                if (!serverRunning) break;
                continue;
            }
            if (!serverRunning) {
                try { sock.close(); } catch (Throwable ignored) {}
                break;
            }
            Session s = activeSession;
            if (s == null || !s.running) {
                try { sock.close(); } catch (Throwable ignored) {}
                continue;
            }
            s.attachClient(sock);
        }
    }

    private static void stopLocked() {
        Session s = activeSession;
        activeSession = null;
        if (s != null) {
            s.stop();
        }
    }

    private static final class ClientSink {
        private final Object writeLock = new Object();
        final LocalSocket socket;
        final FileDescriptor fd;
        final OutputStream out;
        private final ByteBuffer headerBuf = ByteBuffer.allocateDirect(20);

        ClientSink(LocalSocket socket) throws IOException {
            this.socket = socket;
            this.fd = socket.getFileDescriptor();
            this.out = socket.getOutputStream();
        }

        void send(byte[] packet) throws IOException {
            synchronized (writeLock) {
                out.write(packet);
                out.flush();
            }
        }

        /**
         * Zero-copy packet emission directly from a {@link MediaCodec} output {@link ByteBuffer}
         * via {@link Os#write(FileDescriptor, ByteBuffer)} without allocating a per-frame {@code byte[]}.
         */
        void sendZeroCopy(byte flags, byte codecId, long ptsUs, ByteBuffer payloadSlice) throws IOException {
            int length = payloadSlice.remaining();
            synchronized (writeLock) {
                if (fd != null) {
                    try {
                        headerBuf.clear();
                        headerBuf.put((byte) 'P').put((byte) 'M').put((byte) 'V').put((byte) '1');
                        headerBuf.put(flags).put(codecId).put((byte) 0).put((byte) 0);
                        headerBuf.putLong(ptsUs);
                        headerBuf.putInt(length);
                        headerBuf.flip();
                        writeAllFd(fd, headerBuf);
                        if (length > 0) {
                            ByteBuffer dup = payloadSlice.slice();
                            writeAllFd(fd, dup);
                        }
                        return;
                    } catch (Throwable fdErr) {
                        throw new IOException("Os.write PMV1 failed: " + fdErr.getMessage(), fdErr);
                    }
                }
                byte[] copy = new byte[length];
                payloadSlice.slice().get(copy);
                out.write(buildPmv1Packet(flags, codecId, ptsUs, copy, 0, length));
                out.flush();
            }
        }

        private static void writeAllFd(FileDescriptor fd, ByteBuffer buf) throws Exception {
            while (buf.hasRemaining()) {
                int w = Os.write(fd, buf);
                if (w <= 0) {
                    throw new IOException("short write to video socket (0 bytes)");
                }
            }
        }

        void closeQuietly() {
            try { socket.close(); } catch (Throwable ignored) {}
        }
    }

    private static final class EncoderSelection {
        final String name;
        final String mime;
        final byte codecId;
        final String tier;
        final boolean isHardware;
        final int widthAlign;
        final int heightAlign;
        final int maxWidth;
        final int maxHeight;
        final boolean supportsLowLatency;
        final MediaCodecInfo.VideoCapabilities videoCaps;

        EncoderSelection(
            String name,
            String mime,
            byte codecId,
            String tier,
            int widthAlign,
            int heightAlign,
            int maxWidth,
            int maxHeight,
            boolean supportsLowLatency,
            MediaCodecInfo.VideoCapabilities videoCaps
        ) {
            this.name = name;
            this.mime = mime;
            this.codecId = codecId;
            this.tier = tier;
            this.isHardware = TIER_HW.equals(tier);
            this.widthAlign = widthAlign;
            this.heightAlign = heightAlign;
            this.maxWidth = maxWidth;
            this.maxHeight = maxHeight;
            this.supportsLowLatency = supportsLowLatency;
            this.videoCaps = videoCaps;
        }
    }

    /**
     * Proactive display-change monitor: uses dynamic {@code IDisplayWindowListener} Binder proxy
     * on API 34+ (working around broken {@code DisplayListener} callbacks on Android 14–18 without
     * compile-time AIDL stubs or {@code AbstractMethodError}), falling back to
     * {@code DisplayManagerGlobal.registerDisplayListener} on API 26–33.
     */
    private static final class DisplayMonitor {
        interface Listener {
            void onDisplayChanged(int displayId);
        }

        private static final String IDWL_DESCRIPTOR = "android.view.IDisplayWindowListener";
        private static final long EVENT_FLAG_DISPLAY_CHANGED = 1L << 2;

        private Object iwm;
        private Object idwlProxy;
        private Object dmg;
        private Object dmgProxy;
        private HandlerThread dmgThread;

        static DisplayMonitor register(int watchDisplayId, Listener listener) {
            DisplayMonitor mon = new DisplayMonitor();
            if (Build.VERSION.SDK_INT >= 34 && mon.tryRegisterWindowListener(watchDisplayId, listener)) {
                return mon;
            }
            mon.tryRegisterDisplayListener(watchDisplayId, listener);
            return mon;
        }

        private boolean tryRegisterWindowListener(int watchDisplayId, Listener listener) {
            try {
                Class<?> smCls = Class.forName("android.os.ServiceManager");
                IBinder binder = (IBinder) smCls.getMethod("getService", String.class).invoke(null, "window");
                if (binder == null) return false;
                Class<?> stubCls = Class.forName("android.view.IWindowManager$Stub");
                Object wm = stubCls.getMethod("asInterface", IBinder.class).invoke(null, binder);
                if (wm == null) return false;

                Class<?> iface = Class.forName(IDWL_DESCRIPTOR);
                Class<?> idwlStub = Class.forName(IDWL_DESCRIPTOR + "$Stub");
                final int txAdded = reflectTxCode(idwlStub, "TRANSACTION_onDisplayAdded", IBinder.FIRST_CALL_TRANSACTION);
                final int txConfig = reflectTxCode(idwlStub, "TRANSACTION_onDisplayConfigurationChanged", IBinder.FIRST_CALL_TRANSACTION + 1);
                final int txRemoved = reflectTxCode(idwlStub, "TRANSACTION_onDisplayRemoved", IBinder.FIRST_CALL_TRANSACTION + 2);

                final int target = Math.max(0, watchDisplayId);
                final Binder listenerBinder = new Binder() {
                    @Override
                    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
                        if (code == INTERFACE_TRANSACTION) {
                            if (reply != null) reply.writeString(IDWL_DESCRIPTOR);
                            return true;
                        }
                        if (code == txConfig || code == txRemoved || code == txAdded) {
                            try {
                                data.enforceInterface(IDWL_DESCRIPTOR);
                                int dispId = data.readInt();
                                if (dispId == target && code == txConfig) {
                                    listener.onDisplayChanged(dispId);
                                }
                            } catch (Throwable ignored) {}
                            if (reply != null) {
                                reply.writeNoException();
                            }
                            return true;
                        }
                        // Gracefully ignore any newer Android 16/17/18 AIDL transaction codes.
                        if (reply != null) {
                            reply.writeNoException();
                        }
                        return true;
                    }
                };

                Object proxy = Proxy.newProxyInstance(
                    iface.getClassLoader(),
                    new Class<?>[] { iface },
                    (p, method, args) -> {
                        String m = method.getName();
                        if ("asBinder".equals(m)) return listenerBinder;
                        if ("toString".equals(m)) return "PapzDisplayWindowListener";
                        if ("hashCode".equals(m)) return System.identityHashCode(p);
                        if ("equals".equals(m)) return p == (args != null && args.length > 0 ? args[0] : null);
                        return null;
                    }
                );

                wm.getClass().getMethod("registerDisplayWindowListener", iface).invoke(wm, proxy);
                this.iwm = wm;
                this.idwlProxy = proxy;
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }

        private void tryRegisterDisplayListener(int watchDisplayId, Listener listener) {
            try {
                Class<?> dmgCls = Class.forName("android.hardware.display.DisplayManagerGlobal");
                Object inst = dmgCls.getDeclaredMethod("getInstance").invoke(null);
                if (inst == null) return;
                Class<?> dlCls = Class.forName("android.hardware.display.DisplayManager$DisplayListener");
                final int target = Math.max(0, watchDisplayId);
                Object proxy = Proxy.newProxyInstance(
                    ClassLoader.getSystemClassLoader(),
                    new Class<?>[] { dlCls },
                    (p, method, args) -> {
                        if ("onDisplayChanged".equals(method.getName()) && args != null && args.length >= 1) {
                            int dispId = (Integer) args[0];
                            if (dispId == target) {
                                listener.onDisplayChanged(dispId);
                            }
                        } else if ("toString".equals(method.getName())) {
                            return "PapzDisplayListener";
                        }
                        return null;
                    }
                );

                HandlerThread ht = new HandlerThread("papz-display-mon");
                ht.setDaemon(true);
                ht.start();
                Handler handler = new Handler(ht.getLooper());

                try {
                    dmgCls.getMethod("registerDisplayListener", dlCls, Handler.class, long.class, String.class)
                        .invoke(inst, proxy, handler, EVENT_FLAG_DISPLAY_CHANGED, ShellContext.SHELL_PACKAGE);
                } catch (NoSuchMethodException e1) {
                    try {
                        dmgCls.getMethod("registerDisplayListener", dlCls, Handler.class, long.class)
                            .invoke(inst, proxy, handler, EVENT_FLAG_DISPLAY_CHANGED);
                    } catch (NoSuchMethodException e2) {
                        dmgCls.getMethod("registerDisplayListener", dlCls, Handler.class)
                            .invoke(inst, proxy, handler);
                    }
                }
                this.dmg = inst;
                this.dmgProxy = proxy;
                this.dmgThread = ht;
            } catch (Throwable ignored) {}
        }

        void unregister() {
            if (iwm != null && idwlProxy != null) {
                try {
                    Class<?> iface = Class.forName(IDWL_DESCRIPTOR);
                    iwm.getClass().getMethod("unregisterDisplayWindowListener", iface).invoke(iwm, idwlProxy);
                } catch (Throwable ignored) {}
                iwm = null;
                idwlProxy = null;
            }
            if (dmg != null && dmgProxy != null) {
                try {
                    Class<?> dlCls = Class.forName("android.hardware.display.DisplayManager$DisplayListener");
                    dmg.getClass().getMethod("unregisterDisplayListener", dlCls).invoke(dmg, dmgProxy);
                } catch (Throwable ignored) {}
                dmg = null;
                dmgProxy = null;
            }
            if (dmgThread != null) {
                try { dmgThread.quitSafely(); } catch (Throwable ignored) {}
                dmgThread = null;
            }
        }

        private static int reflectTxCode(Class<?> stubCls, String fieldName, int fallback) {
            try {
                Field f = stubCls.getDeclaredField(fieldName);
                f.setAccessible(true);
                return f.getInt(null);
            } catch (Throwable ignored) {
                return fallback;
            }
        }
    }

    private static final class Session {
        private final Context ctx;
        private final int targetDisplayId;
        private final int maxWidth;
        private final int maxFps;
        private final String codecReq;
        private final String codecOptions;
        private final String cameraSelector;
        private final boolean cameraTorch;
        private final float cameraZoom;
        private volatile int bitrateBps;

        private final CopyOnWriteArrayList<ClientSink> clients = new CopyOnWriteArrayList<>();
        private final AtomicBoolean pendingDisplayReset = new AtomicBoolean(false);

        private volatile boolean running;
        private volatile byte[] cachedCodecConfig;
        private EncoderSelection selectedEncoder;
        private int encWidth;
        private int encHeight;
        private int encDpi = 320;
        private int reconfigureAttempts = 0;

        private MediaCodec codec;
        private Surface inputSurface;
        private VirtualDisplay mirrorDisplay;
        private IBinder surfaceControlDisplay;
        private DisplayMonitor displayMonitor;
        private Thread encodeThread;
        private Thread pumpThread;

        Session(
            Context ctx,
            int targetDisplayId,
            int maxWidth,
            int maxFps,
            int bitrateBps,
            String codecReq,
            String codecOptions,
            String cameraSelector,
            boolean cameraTorch,
            float cameraZoom
        ) {
            this.ctx = ctx;
            this.targetDisplayId = targetDisplayId;
            this.maxWidth = clamp(maxWidth > 0 ? maxWidth : 720, 64, 2560);
            this.maxFps = clamp(maxFps > 0 ? maxFps : 30, 1, 60);
            this.bitrateBps = clamp(bitrateBps > 0 ? bitrateBps : 2_000_000, 300_000, 20_000_000);
            this.codecReq = codecReq != null ? codecReq.trim().toLowerCase() : "h264";
            this.codecOptions = codecOptions;
            this.cameraSelector = cameraSelector;
            this.cameraTorch = cameraTorch;
            this.cameraZoom = cameraZoom;
        }

        void start() throws Exception {
            try {
                // Meizu Flyme requires a prepared Looper before creating MediaCodec on non-UI threads.
                if (Looper.myLooper() == null) {
                    Looper.prepare();
                }

                // 1. Probe hardware/in-proc MediaCodec encoder and vendor alignment requirements.
                String mime;
                byte codecId;
                if ("hevc".equals(codecReq) || "h265".equals(codecReq)) {
                    mime = MediaFormat.MIMETYPE_VIDEO_HEVC;
                    codecId = CODEC_HEVC_ANNEXB;
                } else if ("av1".equals(codecReq) || "av01".equals(codecReq)) {
                    mime = "video/av01";
                    codecId = CODEC_AV1;
                } else {
                    mime = MediaFormat.MIMETYPE_VIDEO_AVC;
                    codecId = CODEC_H264_ANNEXB;
                }
                selectedEncoder = selectBestEncoder(mime, codecId);

                // 2. Resolve geometry and configure MediaCodec with lazy VideoCapabilities ladder.
                codec = configureWithDownsizeLadder();
                inputSurface = codec.createInputSurface();
                codec.start();

                // 3. Bind inputSurface to Camera2 (zero-copy GLES2) OR display mirror source.
                boolean needsManualPump = false;
                if (cameraSelector != null) {
                    CameraStreamer.startIntoSurface(
                        ctx, cameraSelector, maxWidth, maxFps, cameraTorch, cameraZoom,
                        inputSurface, encWidth, encHeight
                    );
                } else {
                    needsManualPump = attachDisplaySource();

                    // 4. Register proactive DisplayMonitor for instant rotation/fold reconfiguration.
                    displayMonitor = DisplayMonitor.register(
                        targetDisplayId >= 0 ? targetDisplayId : Display.DEFAULT_DISPLAY,
                        changedId -> {
                            if (running && pendingDisplayReset.compareAndSet(false, true)) {
                                MediaCodec c = codec;
                                if (c != null) {
                                    try { c.signalEndOfInputStream(); } catch (Throwable ignored) {}
                                }
                            }
                        }
                    );
                }

                // 5. Launch encoder (and optional managed-VD pump) threads.
                running = true;

                encodeThread = new Thread(this::encodeLoop, "papz-video-encode");
                encodeThread.setDaemon(true);
                encodeThread.start();

                if (needsManualPump) {
                    pumpThread = new Thread(this::managedDisplayPumpLoop, "papz-video-pump");
                    pumpThread.setDaemon(true);
                    pumpThread.start();
                }
            } catch (Throwable t) {
                stop();
                if (t instanceof Exception) throw (Exception) t;
                throw new RuntimeException(t);
            }
        }

        boolean updateBitrate(int newBitrateBps) {
            int clamped = clamp(newBitrateBps, 300_000, 20_000_000);
            this.bitrateBps = clamped;
            MediaCodec c = codec;
            if (c == null) return false;
            try {
                Bundle params = new Bundle();
                params.putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, clamped);
                c.setParameters(params);
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }

        private MediaCodec configureWithDownsizeLadder() throws Exception {
            Throwable lastErr = null;
            List<Integer> capCandidates = new ArrayList<>();
            capCandidates.add(maxWidth);
            for (int step : DOWNSIZE_WIDTH_LADDER) {
                if (step < maxWidth) {
                    capCandidates.add(step);
                }
            }
            if (capCandidates.get(capCandidates.size() - 1) > 480) {
                capCandidates.add(480);
            }

            int lastTriedW = -1;
            int lastTriedH = -1;
            for (int capW : capCandidates) {
                resolveGeometryForCap(capW);
                if (encWidth == lastTriedW && encHeight == lastTriedH) {
                    continue;
                }
                lastTriedW = encWidth;
                lastTriedH = encHeight;
                try {
                    return createAndConfigureCodec(
                        selectedEncoder, encWidth, encHeight, maxFps, bitrateBps, codecOptions
                    );
                } catch (Throwable t) {
                    lastErr = t;
                }
            }
            // Final fallback: generic createEncoderByType at 480px cap with minimal mandatory keys.
            resolveGeometryForCap(Math.min(maxWidth, 480));
            try {
                return createMinimalCodec(selectedEncoder.mime, encWidth, encHeight, maxFps, bitrateBps);
            } catch (Throwable t) {
                if (lastErr instanceof Exception) throw (Exception) lastErr;
                if (t instanceof Exception) throw (Exception) t;
                throw new RuntimeException(t);
            }
        }

        void attachClient(LocalSocket sock) {
            try {
                ClientSink sink = new ClientSink(sock);
                byte cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
                // 1. Immediately send STREAM_INFO (width u16 BE, height u16 BE).
                byte[] infoPayload = new byte[] {
                    (byte) ((encWidth >>> 8) & 0xFF), (byte) (encWidth & 0xFF),
                    (byte) ((encHeight >>> 8) & 0xFF), (byte) (encHeight & 0xFF),
                };
                sink.send(buildPmv1Packet(FLAG_STREAM_INFO, cid, 0L, infoPayload, 0, 4));

                // 2. Immediately send cached CODEC_CONFIG (SPS+PPS) if already emitted.
                byte[] cfg = cachedCodecConfig;
                if (cfg != null && cfg.length > 0) {
                    sink.send(buildPmv1Packet(FLAG_CODEC_CONFIG, cid, 0L, cfg, 0, cfg.length));
                }

                clients.add(sink);
                // 3. Request an immediate IDR sync frame so the new client decodes without waiting.
                requestSyncFrame();
            } catch (Throwable t) {
                try { sock.close(); } catch (Throwable ignored) {}
            }
        }

        void stop() {
            running = false;
            if (cameraSelector != null) {
                CameraStreamer.stop();
            }
            if (displayMonitor != null) {
                displayMonitor.unregister();
                displayMonitor = null;
            }
            for (ClientSink client : clients) {
                client.closeQuietly();
            }
            clients.clear();

            if (pumpThread != null) {
                pumpThread.interrupt();
                try { pumpThread.join(300L); } catch (InterruptedException ignored) {}
                pumpThread = null;
            }
            if (mirrorDisplay != null) {
                try { mirrorDisplay.release(); } catch (Throwable ignored) {}
                mirrorDisplay = null;
            }
            if (surfaceControlDisplay != null) {
                destroySurfaceControlDisplay(surfaceControlDisplay);
                surfaceControlDisplay = null;
            }
            if (codec != null) {
                try { codec.signalEndOfInputStream(); } catch (Throwable ignored) {}
            }
            if (encodeThread != null) {
                encodeThread.interrupt();
                try { encodeThread.join(500L); } catch (InterruptedException ignored) {}
                encodeThread = null;
            }
            if (codec != null) {
                try { codec.stop(); } catch (Throwable ignored) {}
                try { codec.release(); } catch (Throwable ignored) {}
                codec = null;
            }
            if (inputSurface != null) {
                try { inputSurface.release(); } catch (Throwable ignored) {}
                inputSurface = null;
            }
        }

        @SuppressWarnings("deprecation")
        private void resolveGeometryForCap(int requestedCapW) {
            int srcW = 1080;
            int srcH = 1920;
            int dpi = 320;

            if (targetDisplayId > 0) {
                VirtualDisplayManager.ManagedDisplay managed = VirtualDisplayManager.get(targetDisplayId);
                if (managed != null) {
                    srcW = managed.width;
                    srcH = managed.height;
                    dpi = managed.dpi;
                }
            }
            if (ctx != null && (targetDisplayId <= 0 || VirtualDisplayManager.get(targetDisplayId) == null)) {
                try {
                    DisplayManager dm = VirtualDisplayManager.getDisplayManager(ctx);
                    Display disp = dm.getDisplay(targetDisplayId >= 0 ? targetDisplayId : Display.DEFAULT_DISPLAY);
                    if (disp != null) {
                        Point p = new Point();
                        disp.getRealSize(p);
                        if (p.x > 0 && p.y > 0) {
                            srcW = p.x;
                            srcH = p.y;
                        }
                    }
                } catch (Throwable ignored) {}
            }

            int alignW = Math.max(16, selectedEncoder != null ? selectedEncoder.widthAlign : 16);
            int alignH = Math.max(16, selectedEncoder != null ? selectedEncoder.heightAlign : 16);

            int capW = Math.max(64, requestedCapW);
            if (selectedEncoder != null && selectedEncoder.maxWidth > 0) {
                capW = Math.min(capW, selectedEncoder.maxWidth);
            }

            int outW = srcW;
            int outH = srcH;
            if (outW > capW) {
                float scale = (float) capW / (float) outW;
                outW = capW;
                outH = Math.round(srcH * scale);
            }
            if (selectedEncoder != null && selectedEncoder.maxHeight > 0 && outH > selectedEncoder.maxHeight) {
                float scale = (float) selectedEncoder.maxHeight / (float) outH;
                outH = selectedEncoder.maxHeight;
                outW = Math.round(outW * scale);
            }

            outW = alignDown(outW, alignW, 64);
            outH = alignDown(outH, alignH, 64);

            // Lazy VideoCapabilities binary search: if the encoder explicitly rejects (outW, outH),
            // binary-search the largest aspect-preserving aligned size supported by hardware.
            MediaCodecInfo.VideoCapabilities vc = selectedEncoder != null ? selectedEncoder.videoCaps : null;
            if (vc != null && !isSizeSupportedSafe(vc, outW, outH)) {
                int lo = 64;
                int hi = outW;
                int bestW = outW;
                int bestH = outH;
                while (lo <= hi) {
                    int mid = alignDown((lo + hi) >>> 1, alignW, 64);
                    int candH = alignDown(Math.round((float) srcH * ((float) mid / (float) srcW)), alignH, 64);
                    if (isSizeSupportedSafe(vc, mid, candH)) {
                        bestW = mid;
                        bestH = candH;
                        lo = mid + alignW;
                    } else {
                        hi = mid - alignW;
                    }
                }
                outW = bestW;
                outH = bestH;
            }

            encWidth = outW;
            encHeight = outH;
            encDpi = clamp(dpi, 72, 640);
        }

        private static boolean isSizeSupportedSafe(MediaCodecInfo.VideoCapabilities vc, int w, int h) {
            try {
                return vc.isSizeSupported(w, h);
            } catch (Throwable ignored) {
                return true;
            }
        }

        private boolean attachDisplaySource() throws Exception {
            DisplayManager dm = VirtualDisplayManager.getDisplayManager(ctx);

            // Case 1: Target is a specific non-default display (e.g. helper-managed Virtual Display).
            if (targetDisplayId > 0) {
                // Try API 34+ VirtualDisplayConfig.Builder.setDisplayIdToMirror(targetDisplayId) first.
                if (Build.VERSION.SDK_INT >= 34) {
                    try {
                        VirtualDisplayConfig.Builder b = new VirtualDisplayConfig.Builder(
                            "papz-video-mirror", encWidth, encHeight, encDpi
                        );
                        b.setSurface(inputSurface);
                        b.setFlags(DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR);
                        Method setMirror = VirtualDisplayConfig.Builder.class
                            .getDeclaredMethod("setDisplayIdToMirror", int.class);
                        setMirror.setAccessible(true);
                        setMirror.invoke(b, targetDisplayId);
                        mirrorDisplay = dm.createVirtualDisplay(b.build());
                        if (mirrorDisplay != null) {
                            return false;
                        }
                    } catch (Throwable ignored) {}
                }
                // Fallback for helper-managed Virtual Displays: pump latest ImageReader frames to inputSurface.
                if (VirtualDisplayManager.get(targetDisplayId) != null) {
                    return true;
                }
                throw new IllegalStateException("unable to mirror display " + targetDisplayId);
            }

            // Case 2: Physical Display 0 — create an AUTO_MIRROR VirtualDisplay bound to inputSurface.
            int[] mirrorFlags = new int[] {
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_PUBLIC | DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR
            };
            Throwable lastErr = null;
            for (int flags : mirrorFlags) {
                try {
                    mirrorDisplay = dm.createVirtualDisplay(
                        "papz-video-mirror", encWidth, encHeight, encDpi, inputSurface, flags
                    );
                    if (mirrorDisplay != null) {
                        return false;
                    }
                } catch (Throwable t) {
                    lastErr = t;
                }
            }

            // Legacy fallback (API 26–33 where DisplayManager AUTO_MIRROR may be restricted): SurfaceControl.
            IBinder sc = createSurfaceControlMirror(inputSurface, encWidth, encHeight);
            if (sc != null) {
                surfaceControlDisplay = sc;
                return false;
            }
            if (lastErr instanceof Exception) throw (Exception) lastErr;
            throw new IllegalStateException("unable to create mirroring display for Display 0", lastErr);
        }

        private void requestSyncFrame() {
            MediaCodec c = codec;
            if (c == null) return;
            try {
                Bundle params = new Bundle();
                params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
                c.setParameters(params);
            } catch (Throwable ignored) {}
        }

        private void encodeLoop() {
            if (Looper.myLooper() == null) {
                Looper.prepare();
            }
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
            int consecutiveErrors = 0;

            while (running) {
                if (pendingDisplayReset.compareAndSet(true, false)) {
                    if (!reconfigureStream(true)) {
                        running = false;
                        break;
                    }
                    consecutiveErrors = 0;
                    cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
                    continue;
                }
                MediaCodec c = codec;
                if (c == null) break;
                int outIdx;
                try {
                    outIdx = c.dequeueOutputBuffer(info, 50_000L);
                    consecutiveErrors = 0;
                } catch (Throwable t) {
                    if (!running) break;
                    if (pendingDisplayReset.compareAndSet(true, false)) {
                        if (!reconfigureStream(true)) {
                            running = false;
                            break;
                        }
                        consecutiveErrors = 0;
                        cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
                        continue;
                    }
                    consecutiveErrors++;
                    // Foldable hinge transition or display rotation invalidated the hardware codec:
                    // rebuild cleanly instead of busy-spinning on IllegalStateException.
                    if (consecutiveErrors >= 3) {
                        if (!reconfigureStream(false)) {
                            running = false;
                            break;
                        }
                        consecutiveErrors = 0;
                        cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
                    } else {
                        try { Thread.sleep(25L); } catch (InterruptedException ie) { break; }
                    }
                    continue;
                }

                if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER) {
                    continue;
                } else if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    try {
                        byte[] csd = extractCsdFromFormat(c.getOutputFormat());
                        if (csd != null && csd.length > 0) {
                            cachedCodecConfig = csd;
                            broadcast(buildPmv1Packet(FLAG_CODEC_CONFIG, cid, 0L, csd, 0, csd.length));
                        }
                    } catch (Throwable ignored) {}
                    continue;
                } else if (outIdx < 0) {
                    continue;
                }

                try {
                    ByteBuffer buf = c.getOutputBuffer(outIdx);
                    if (buf != null && info.size > 0) {
                        buf.position(info.offset);
                        buf.limit(info.offset + info.size);

                        if ((info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                            byte[] data = new byte[info.size];
                            buf.get(data);
                            cachedCodecConfig = data;
                            broadcast(buildPmv1Packet(FLAG_CODEC_CONFIG, cid, 0L, data, 0, data.length));
                        } else {
                            byte flags = ((info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0)
                                ? FLAG_KEYFRAME
                                : FLAG_DELTA;
                            long ptsUs = Math.max(0L, info.presentationTimeUs);
                            broadcastZeroCopy(flags, cid, ptsUs, buf);
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    try { c.releaseOutputBuffer(outIdx, false); } catch (Throwable ignored) {}
                }

                if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) {
                    if (pendingDisplayReset.compareAndSet(true, false)) {
                        if (!reconfigureStream(true)) {
                            running = false;
                            break;
                        }
                        consecutiveErrors = 0;
                        cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
                        continue;
                    }
                    break;
                }
            }
        }

        /**
         * Tears down and recreates the hardware encoder + mirroring display after a proactive
         * {@link DisplayMonitor} rotation/fold notification or codec fault, emitting fresh
         * {@code STREAM_INFO} to active clients.
         */
        private boolean reconfigureStream(boolean proactiveDisplayChange) {
            if (!running) {
                return false;
            }
            if (!proactiveDisplayChange) {
                if (reconfigureAttempts >= MAX_RECONFIGURE_RETRIES) {
                    return false;
                }
                reconfigureAttempts++;
            } else {
                reconfigureAttempts = 0;
            }
            if (mirrorDisplay != null) {
                try { mirrorDisplay.release(); } catch (Throwable ignored) {}
                mirrorDisplay = null;
            }
            if (surfaceControlDisplay != null) {
                destroySurfaceControlDisplay(surfaceControlDisplay);
                surfaceControlDisplay = null;
            }
            if (codec != null) {
                try { codec.stop(); } catch (Throwable ignored) {}
                try { codec.release(); } catch (Throwable ignored) {}
                codec = null;
            }
            if (inputSurface != null) {
                try { inputSurface.release(); } catch (Throwable ignored) {}
                inputSurface = null;
            }
            try {
                if (!proactiveDisplayChange) {
                    Thread.sleep(120L);
                }
                cachedCodecConfig = null;
                codec = configureWithDownsizeLadder();
                inputSurface = codec.createInputSurface();
                codec.start();
                attachDisplaySource();
                byte cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
                byte[] infoPayload = new byte[] {
                    (byte) ((encWidth >>> 8) & 0xFF), (byte) (encWidth & 0xFF),
                    (byte) ((encHeight >>> 8) & 0xFF), (byte) (encHeight & 0xFF),
                };
                broadcast(buildPmv1Packet(FLAG_STREAM_INFO, cid, 0L, infoPayload, 0, 4));
                requestSyncFrame();
                return true;
            } catch (Throwable t) {
                return false;
            }
        }

        private void managedDisplayPumpLoop() {
            long frameIntervalMs = Math.max(16L, 1000L / Math.max(1, maxFps));
            Rect dstRect = new Rect(0, 0, encWidth, encHeight);
            while (running) {
                long tickStart = System.currentTimeMillis();
                try {
                    VirtualDisplayManager.FrameBitmap frame =
                        VirtualDisplayManager.copyLatestFrame(targetDisplayId, 0L);
                    if (frame != null && frame.bitmap != null) {
                        try {
                            Surface s = inputSurface;
                            if (s != null && s.isValid()) {
                                Canvas canvas = s.lockCanvas(null);
                                try {
                                    canvas.drawBitmap(frame.bitmap, null, dstRect, null);
                                } finally {
                                    s.unlockCanvasAndPost(canvas);
                                }
                            }
                        } finally {
                            frame.bitmap.recycle();
                        }
                    }
                } catch (Throwable ignored) {}

                long elapsed = System.currentTimeMillis() - tickStart;
                long sleepMs = frameIntervalMs - elapsed;
                if (sleepMs > 0L) {
                    try {
                        Thread.sleep(sleepMs);
                    } catch (InterruptedException e) {
                        break;
                    }
                }
            }
        }

        private void broadcast(byte[] packet) {
            if (clients.isEmpty()) return;
            for (ClientSink client : clients) {
                try {
                    client.send(packet);
                } catch (Throwable e) {
                    clients.remove(client);
                    client.closeQuietly();
                }
            }
        }

        private void broadcastZeroCopy(byte flags, byte codecId, long ptsUs, ByteBuffer payload) {
            if (clients.isEmpty()) return;
            for (ClientSink client : clients) {
                try {
                    client.sendZeroCopy(flags, codecId, ptsUs, payload);
                } catch (Throwable e) {
                    clients.remove(client);
                    client.closeQuietly();
                }
            }
        }
    }

    private static boolean supportsMime(MediaCodecInfo info, String mime) {
        for (String t : info.getSupportedTypes()) {
            if (t.equalsIgnoreCase(mime)) return true;
        }
        return false;
    }

    /**
     * Classifies a codec into 3 performance tiers for Android 18 readiness:
     * {@code hw} (dedicated DSP/VPU) &gt; {@code inproc_sw} (Android 18 {@code c2.android.inproc.*}
     * skipping {@code mediaswcodec} Binder IPC) &gt; {@code ipc_sw}.
     */
    private static String classifyCodecTier(MediaCodecInfo info) {
        String lower = info.getName().toLowerCase();
        if (lower.startsWith("c2.android.inproc.")) {
            return TIER_INPROC_SW;
        }
        if (Build.VERSION.SDK_INT >= 29) {
            if (info.isHardwareAccelerated() && !info.isSoftwareOnly()) {
                return TIER_HW;
            }
            return TIER_IPC_SW;
        }
        boolean hw = !lower.startsWith("c2.android.")
            && !lower.startsWith("omx.google.")
            && !lower.contains(".sw.");
        return hw ? TIER_HW : TIER_IPC_SW;
    }

    private static EncoderSelection selectBestEncoder(String mime, byte codecId) {
        EncoderSelection bestHw = null;
        EncoderSelection bestInproc = null;
        EncoderSelection bestSw = null;
        try {
            MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
            for (MediaCodecInfo info : list.getCodecInfos()) {
                if (!info.isEncoder() || !supportsMime(info, mime)) continue;
                String tier = classifyCodecTier(info);
                int alignW = 16;
                int alignH = 16;
                int maxW = 2160;
                int maxH = 3840;
                boolean lowLat = false;
                MediaCodecInfo.VideoCapabilities videoCaps = null;
                try {
                    MediaCodecInfo.CodecCapabilities caps = info.getCapabilitiesForType(mime);
                    if (caps != null) {
                        videoCaps = caps.getVideoCapabilities();
                        if (videoCaps != null) {
                            alignW = Math.max(16, videoCaps.getWidthAlignment());
                            alignH = Math.max(16, videoCaps.getHeightAlignment());
                            maxW = videoCaps.getSupportedWidths().getUpper();
                            maxH = videoCaps.getSupportedHeights().getUpper();
                        }
                        if (Build.VERSION.SDK_INT >= 30) {
                            lowLat = caps.isFeatureSupported(
                                MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency
                            );
                        }
                    }
                } catch (Throwable ignored) {}
                EncoderSelection cand = new EncoderSelection(
                    info.getName(), mime, codecId, tier, alignW, alignH, maxW, maxH, lowLat, videoCaps
                );
                if (TIER_HW.equals(tier)) {
                    // Prefer low-latency hardware encoders first, then first advertised vendor HW codec
                    // (e.g. c2.qti.*, c2.exynos.*, c2.mtk.*, c2.google.*).
                    if (bestHw == null || (cand.supportsLowLatency && !bestHw.supportsLowLatency)) {
                        bestHw = cand;
                    }
                } else if (TIER_INPROC_SW.equals(tier)) {
                    if (bestInproc == null) {
                        bestInproc = cand;
                    }
                } else if (bestSw == null) {
                    bestSw = cand;
                }
            }
        } catch (Throwable ignored) {}

        if (bestHw != null) return bestHw;
        if (bestInproc != null) return bestInproc;
        if (bestSw != null) return bestSw;
        return new EncoderSelection(null, mime, codecId, TIER_IPC_SW, 16, 16, 2160, 3840, false, null);
    }

    private static MediaCodec createAndConfigureCodec(
        EncoderSelection sel,
        int w,
        int h,
        int fps,
        int bitrate,
        String codecOptions
    ) throws Exception {
        MediaFormat fmt = MediaFormat.createVideoFormat(sel.mime, w, h);
        fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        fmt.setInteger(MediaFormat.KEY_COLOR_RANGE, MediaFormat.COLOR_RANGE_LIMITED);
        fmt.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
        fmt.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
        fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
        fmt.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L);
        fmt.setInteger(MediaFormat.KEY_PRIORITY, 0);
        if (Build.VERSION.SDK_INT >= 26) {
            fmt.setInteger(MediaFormat.KEY_LATENCY, 1);
        }
        if (Build.VERSION.SDK_INT >= 29) {
            fmt.setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, (float) fps);
        }
        // Low-latency operating-rate hint supported by QTI, Exynos, Tensor, and MediaTek encoders.
        fmt.setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE);
        if (Build.VERSION.SDK_INT >= 30 && sel.supportsLowLatency) {
            fmt.setInteger(MediaFormat.KEY_LOW_LATENCY, 1);
        }
        applyCodecOptions(fmt, codecOptions);

        MediaCodec codec = sel.name != null
            ? MediaCodec.createByCodecName(sel.name)
            : MediaCodec.createEncoderByType(sel.mime);
        try {
            codec.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return codec;
        } catch (Throwable firstErr) {
            // Retry on the same hardware codec with minimal mandatory keys in case the vendor
            // HAL rejects optional rate/priority/low-latency keys.
            try { codec.release(); } catch (Throwable ignored) {}
            MediaFormat minimal = MediaFormat.createVideoFormat(sel.mime, w, h);
            minimal.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            minimal.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
            minimal.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
            minimal.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
            applyCodecOptions(minimal, codecOptions);
            MediaCodec retry = sel.name != null
                ? MediaCodec.createByCodecName(sel.name)
                : MediaCodec.createEncoderByType(sel.mime);
            try {
                retry.configure(minimal, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
                return retry;
            } catch (Throwable secondErr) {
                try { retry.release(); } catch (Throwable ignored) {}
                throw (secondErr instanceof Exception) ? (Exception) secondErr : new RuntimeException(secondErr);
            }
        }
    }

    /**
     * Parses optional comma-separated {@code key[:type]=value} MediaFormat overrides
     * (e.g. {@code max-bframes=0,i-frame-interval:int=5,profile:int=8}).
     */
    private static void applyCodecOptions(MediaFormat fmt, String raw) {
        if (raw == null || raw.trim().isEmpty() || "-".equals(raw.trim())) {
            return;
        }
        for (String entry : raw.split(",")) {
            String tok = entry.trim();
            int eq = tok.indexOf('=');
            if (eq <= 0 || eq >= tok.length() - 1) continue;
            String lhs = tok.substring(0, eq).trim();
            String val = tok.substring(eq + 1).trim();
            String key = lhs;
            String type = "int";
            int colon = lhs.indexOf(':');
            if (colon > 0 && colon < lhs.length() - 1) {
                key = lhs.substring(0, colon).trim();
                type = lhs.substring(colon + 1).trim().toLowerCase();
            }
            try {
                switch (type) {
                    case "long":
                        fmt.setLong(key, Long.parseLong(val));
                        break;
                    case "float":
                        fmt.setFloat(key, Float.parseFloat(val));
                        break;
                    case "string":
                        fmt.setString(key, val);
                        break;
                    case "int":
                    default:
                        fmt.setInteger(key, Integer.parseInt(val));
                        break;
                }
            } catch (Throwable ignored) {}
        }
    }

    private static MediaCodec createMinimalCodec(
        String mime,
        int w,
        int h,
        int fps,
        int bitrate
    ) throws Exception {
        MediaFormat minimal = MediaFormat.createVideoFormat(mime, w, h);
        minimal.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        minimal.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
        minimal.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
        minimal.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
        MediaCodec codec = MediaCodec.createEncoderByType(mime);
        try {
            codec.configure(minimal, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return codec;
        } catch (Throwable t) {
            try { codec.release(); } catch (Throwable ignored) {}
            throw (t instanceof Exception) ? (Exception) t : new RuntimeException(t);
        }
    }

    private static int alignDown(int value, int alignment, int minVal) {
        int a = Math.max(2, alignment);
        int aligned = (value / a) * a;
        return Math.max(minVal, aligned);
    }

    private static byte[] extractCsdFromFormat(MediaFormat format) {
        if (format == null) return null;
        ByteBuffer csd0 = format.getByteBuffer("csd-0");
        ByteBuffer csd1 = format.getByteBuffer("csd-1");
        if (csd0 == null && csd1 == null) return null;
        ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
        appendBuffer(baos, csd0);
        appendBuffer(baos, csd1);
        return baos.size() > 0 ? baos.toByteArray() : null;
    }

    private static void appendBuffer(ByteArrayOutputStream out, ByteBuffer buf) {
        if (buf == null) return;
        ByteBuffer dup = buf.duplicate();
        dup.rewind();
        byte[] tmp = new byte[dup.remaining()];
        dup.get(tmp);
        out.write(tmp, 0, tmp.length);
    }

    static byte[] buildPmv1Packet(
        byte flags,
        byte codecId,
        long ptsUs,
        byte[] payload,
        int offset,
        int length
    ) {
        byte[] pkt = new byte[20 + length];
        pkt[0] = 'P';
        pkt[1] = 'M';
        pkt[2] = 'V';
        pkt[3] = '1';
        pkt[4] = flags;
        pkt[5] = codecId;
        pkt[6] = 0;
        pkt[7] = 0;
        pkt[8]  = (byte) ((ptsUs >>> 56) & 0xFF);
        pkt[9]  = (byte) ((ptsUs >>> 48) & 0xFF);
        pkt[10] = (byte) ((ptsUs >>> 40) & 0xFF);
        pkt[11] = (byte) ((ptsUs >>> 32) & 0xFF);
        pkt[12] = (byte) ((ptsUs >>> 24) & 0xFF);
        pkt[13] = (byte) ((ptsUs >>> 16) & 0xFF);
        pkt[14] = (byte) ((ptsUs >>> 8) & 0xFF);
        pkt[15] = (byte) (ptsUs & 0xFF);
        pkt[16] = (byte) ((length >>> 24) & 0xFF);
        pkt[17] = (byte) ((length >>> 16) & 0xFF);
        pkt[18] = (byte) ((length >>> 8) & 0xFF);
        pkt[19] = (byte) (length & 0xFF);
        if (length > 0 && payload != null) {
            System.arraycopy(payload, offset, pkt, 20, length);
        }
        return pkt;
    }

    private static IBinder createSurfaceControlMirror(Surface surface, int w, int h) {
        try {
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            Method createDisplay = sc.getMethod("createDisplay", String.class, boolean.class);
            IBinder token = (IBinder) createDisplay.invoke(null, "papz-video-mirror", false);
            if (token == null) return null;

            Method openTx = sc.getMethod("openTransaction");
            Method closeTx = sc.getMethod("closeTransaction");
            Method setSurface = sc.getMethod("setDisplaySurface", IBinder.class, Surface.class);
            Method setLayerStack = sc.getMethod("setDisplayLayerStack", IBinder.class, int.class);
            Method setProjection = sc.getMethod(
                "setDisplayProjection", IBinder.class, int.class, Rect.class, Rect.class
            );
            openTx.invoke(null);
            try {
                setSurface.invoke(null, token, surface);
                setLayerStack.invoke(null, token, 0);
                setProjection.invoke(null, token, 0, new Rect(0, 0, w, h), new Rect(0, 0, w, h));
            } finally {
                closeTx.invoke(null);
            }
            return token;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void destroySurfaceControlDisplay(IBinder token) {
        try {
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            Method destroy = sc.getMethod("destroyDisplay", IBinder.class);
            destroy.invoke(null, token);
        } catch (Throwable ignored) {}
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }
}
