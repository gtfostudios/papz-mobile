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
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.view.Display;
import android.view.Surface;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.util.concurrent.CopyOnWriteArrayList;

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

    private static final float[] DOWNSIZE_LADDER = new float[] { 1.0f, 0.75f, 0.5f };
    private static final int MAX_RECONFIGURE_RETRIES = 3;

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
        synchronized (STATE_LOCK) {
            stopLocked();
            ensureServerSocketLocked();
            Session session = new Session(ctx, displayId, maxWidth, maxFps, bitrateBps, codecReq);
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
     * Enumerates available video encoders (hardware-first) with exact alignment, max bounds,
     * and API 30+ low-latency capability flags so host auto-tuners can pick optimal settings.
     * Format per line: {@code mime|name|hw=1/0|align=WxH|max=WxH|low_latency=1/0}
     */
    static String listHardwareEncoders() {
        StringBuilder sb = new StringBuilder();
        try {
            MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
            String[] targetMimes = new String[] {
                MediaFormat.MIMETYPE_VIDEO_AVC,
                MediaFormat.MIMETYPE_VIDEO_HEVC,
                "video/av01"
            };
            for (MediaCodecInfo info : list.getCodecInfos()) {
                if (!info.isEncoder()) continue;
                String name = info.getName();
                boolean hw = isHardwareCodec(info);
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
                        .append("|low_latency=").append(lowLat ? 1 : 0);
                }
            }
        } catch (Throwable ignored) {}
        return sb.toString();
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
        final LocalSocket socket;
        final OutputStream out;

        ClientSink(LocalSocket socket) throws IOException {
            this.socket = socket;
            this.out = socket.getOutputStream();
        }

        synchronized void send(byte[] packet) throws IOException {
            out.write(packet);
            out.flush();
        }

        void closeQuietly() {
            try { socket.close(); } catch (Throwable ignored) {}
        }
    }

    private static final class EncoderSelection {
        final String name;
        final String mime;
        final byte codecId;
        final boolean isHardware;
        final int widthAlign;
        final int heightAlign;
        final int maxWidth;
        final int maxHeight;
        final boolean supportsLowLatency;

        EncoderSelection(
            String name,
            String mime,
            byte codecId,
            boolean isHardware,
            int widthAlign,
            int heightAlign,
            int maxWidth,
            int maxHeight,
            boolean supportsLowLatency
        ) {
            this.name = name;
            this.mime = mime;
            this.codecId = codecId;
            this.isHardware = isHardware;
            this.widthAlign = widthAlign;
            this.heightAlign = heightAlign;
            this.maxWidth = maxWidth;
            this.maxHeight = maxHeight;
            this.supportsLowLatency = supportsLowLatency;
        }
    }

    private static final class Session {
        private final Context ctx;
        private final int targetDisplayId;
        private final int maxWidth;
        private final int maxFps;
        private final String codecReq;
        private volatile int bitrateBps;

        private final CopyOnWriteArrayList<ClientSink> clients = new CopyOnWriteArrayList<>();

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
        private Thread encodeThread;
        private Thread pumpThread;

        Session(Context ctx, int targetDisplayId, int maxWidth, int maxFps, int bitrateBps, String codecReq) {
            this.ctx = ctx;
            this.targetDisplayId = targetDisplayId;
            this.maxWidth = clamp(maxWidth > 0 ? maxWidth : 720, 64, 2160);
            this.maxFps = clamp(maxFps > 0 ? maxFps : 30, 1, 60);
            this.bitrateBps = clamp(bitrateBps > 0 ? bitrateBps : 2_000_000, 300_000, 20_000_000);
            this.codecReq = codecReq != null ? codecReq.trim().toLowerCase() : "h264";
        }

        void start() throws Exception {
            try {
                // 1. Probe hardware MediaCodec encoder and vendor alignment requirements.
                String mime = ("hevc".equals(codecReq) || "h265".equals(codecReq))
                    ? MediaFormat.MIMETYPE_VIDEO_HEVC
                    : MediaFormat.MIMETYPE_VIDEO_AVC;
                byte codecId = MediaFormat.MIMETYPE_VIDEO_HEVC.equals(mime)
                    ? CODEC_HEVC_ANNEXB
                    : CODEC_H264_ANNEXB;
                selectedEncoder = selectBestEncoder(mime, codecId);

                // 2. Resolve display geometry and configure hardware MediaCodec with downsize-on-error ladder.
                resolveGeometry(1.0f);
                codec = configureWithDownsizeLadder();
                inputSurface = codec.createInputSurface();
                codec.start();

                // 3. Bind inputSurface to a mirroring VirtualDisplay (or fallback pump / SurfaceControl).
                boolean needsManualPump = attachDisplaySource();

                // 4. Launch encoder (and optional managed-VD pump) threads.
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
            for (float scale : DOWNSIZE_LADDER) {
                resolveGeometry(scale);
                try {
                    return createAndConfigureCodec(selectedEncoder, encWidth, encHeight, maxFps, bitrateBps);
                } catch (Throwable t) {
                    lastErr = t;
                }
            }
            // Final fallback: generic createEncoderByType at 50% scale with minimal mandatory keys.
            resolveGeometry(0.5f);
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
        private void resolveGeometry(float downsizeFactor) {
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

            int capW = Math.round(maxWidth * downsizeFactor);
            if (selectedEncoder != null && selectedEncoder.maxWidth > 0) {
                capW = Math.min(capW, selectedEncoder.maxWidth);
            }
            capW = Math.max(64, capW);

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

            // Enforce safe vendor macroblock alignment (minimum 16px for MediaTek c2.mtk.*,
            // Exynos c2.exynos.*, and QTI c2.qti.* hardware encoders; or higher if advertised).
            int alignW = Math.max(16, selectedEncoder != null ? selectedEncoder.widthAlign : 16);
            int alignH = Math.max(16, selectedEncoder != null ? selectedEncoder.heightAlign : 16);
            encWidth = alignDown(outW, alignW, 64);
            encHeight = alignDown(outH, alignH, 64);
            encDpi = clamp(dpi, 72, 640);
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
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte cid = selectedEncoder != null ? selectedEncoder.codecId : CODEC_H264_ANNEXB;
            int consecutiveErrors = 0;

            while (running) {
                MediaCodec c = codec;
                if (c == null) break;
                int outIdx;
                try {
                    outIdx = c.dequeueOutputBuffer(info, 50_000L);
                    consecutiveErrors = 0;
                } catch (Throwable t) {
                    if (!running) break;
                    consecutiveErrors++;
                    // Foldable hinge transition or display rotation invalidated the hardware codec:
                    // rebuild cleanly instead of busy-spinning on IllegalStateException.
                    if (consecutiveErrors >= 3) {
                        if (!reconfigureAfterCodecFault()) {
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
                        byte[] data = new byte[info.size];
                        buf.get(data);

                        if ((info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                            cachedCodecConfig = data;
                            broadcast(buildPmv1Packet(FLAG_CODEC_CONFIG, cid, 0L, data, 0, data.length));
                        } else {
                            byte flags = ((info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0)
                                ? FLAG_KEYFRAME
                                : FLAG_DELTA;
                            long ptsUs = Math.max(0L, info.presentationTimeUs);
                            broadcast(buildPmv1Packet(flags, cid, ptsUs, data, 0, data.length));
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    try { c.releaseOutputBuffer(outIdx, false); } catch (Throwable ignored) {}
                }

                if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) {
                    break;
                }
            }
        }

        /**
         * Tears down and recreates the hardware encoder + mirroring display after a foldable
         * fold/unfold or rotation codec fault, emitting fresh {@code STREAM_INFO} to active clients.
         */
        private boolean reconfigureAfterCodecFault() {
            if (!running || reconfigureAttempts >= MAX_RECONFIGURE_RETRIES) {
                return false;
            }
            reconfigureAttempts++;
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
                Thread.sleep(150L);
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
    }

    private static boolean supportsMime(MediaCodecInfo info, String mime) {
        for (String t : info.getSupportedTypes()) {
            if (t.equalsIgnoreCase(mime)) return true;
        }
        return false;
    }

    private static boolean isHardwareCodec(MediaCodecInfo info) {
        if (Build.VERSION.SDK_INT >= 29) {
            return info.isHardwareAccelerated() && !info.isSoftwareOnly();
        }
        String lower = info.getName().toLowerCase();
        return !lower.startsWith("c2.android.")
            && !lower.startsWith("omx.google.")
            && !lower.contains(".sw.");
    }

    private static EncoderSelection selectBestEncoder(String mime, byte codecId) {
        EncoderSelection bestHw = null;
        EncoderSelection bestSw = null;
        try {
            MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
            for (MediaCodecInfo info : list.getCodecInfos()) {
                if (!info.isEncoder() || !supportsMime(info, mime)) continue;
                boolean hw = isHardwareCodec(info);
                int alignW = 16;
                int alignH = 16;
                int maxW = 2160;
                int maxH = 3840;
                boolean lowLat = false;
                try {
                    MediaCodecInfo.CodecCapabilities caps = info.getCapabilitiesForType(mime);
                    if (caps != null) {
                        MediaCodecInfo.VideoCapabilities vc = caps.getVideoCapabilities();
                        if (vc != null) {
                            alignW = Math.max(16, vc.getWidthAlignment());
                            alignH = Math.max(16, vc.getHeightAlignment());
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
                EncoderSelection cand = new EncoderSelection(
                    info.getName(), mime, codecId, hw, alignW, alignH, maxW, maxH, lowLat
                );
                if (hw) {
                    // Prefer low-latency hardware encoders first, then first advertised vendor HW codec
                    // (e.g. c2.qti.*, c2.exynos.*, c2.mtk.*, c2.google.*).
                    if (bestHw == null || (cand.supportsLowLatency && !bestHw.supportsLowLatency)) {
                        bestHw = cand;
                    }
                } else if (bestSw == null) {
                    bestSw = cand;
                }
            }
        } catch (Throwable ignored) {}

        if (bestHw != null) return bestHw;
        if (bestSw != null) return bestSw;
        return new EncoderSelection(null, mime, codecId, false, 16, 16, 2160, 3840, false);
    }

    private static MediaCodec createAndConfigureCodec(
        EncoderSelection sel,
        int w,
        int h,
        int fps,
        int bitrate
    ) throws Exception {
        MediaFormat fmt = MediaFormat.createVideoFormat(sel.mime, w, h);
        fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        fmt.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
        fmt.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
        fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
        fmt.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L);
        if (Build.VERSION.SDK_INT >= 29) {
            fmt.setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, (float) fps);
        }
        // Low-latency operating-rate hint supported by QTI, Exynos, Tensor, and MediaTek encoders.
        fmt.setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE);
        if (Build.VERSION.SDK_INT >= 30 && sel.supportsLowLatency) {
            fmt.setInteger(MediaFormat.KEY_LOW_LATENCY, 1);
        }

        MediaCodec codec = sel.name != null
            ? MediaCodec.createByCodecName(sel.name)
            : MediaCodec.createEncoderByType(sel.mime);
        try {
            codec.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return codec;
        } catch (Throwable firstErr) {
            // Retry on the same hardware codec with minimal mandatory keys in case the vendor
            // HAL rejects optional rate/low-latency keys.
            try { codec.release(); } catch (Throwable ignored) {}
            MediaFormat minimal = MediaFormat.createVideoFormat(sel.mime, w, h);
            minimal.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            minimal.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
            minimal.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
            minimal.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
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
