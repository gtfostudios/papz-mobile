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
        synchronized (STATE_LOCK) {
            stopLocked();
            ensureServerSocketLocked();
            Session session = new Session(ctx, displayId, maxWidth, maxFps, bitrateBps);
            session.start();
            activeSession = session;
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

    private static final class Session {
        private final Context ctx;
        private final int targetDisplayId;
        private final int maxWidth;
        private final int maxFps;
        private final int bitrateBps;

        private final CopyOnWriteArrayList<ClientSink> clients = new CopyOnWriteArrayList<>();

        private volatile boolean running;
        private volatile byte[] cachedCodecConfig;
        private int encWidth;
        private int encHeight;
        private int encDpi = 320;

        private MediaCodec codec;
        private Surface inputSurface;
        private VirtualDisplay mirrorDisplay;
        private IBinder surfaceControlDisplay;
        private Thread encodeThread;
        private Thread pumpThread;

        Session(Context ctx, int targetDisplayId, int maxWidth, int maxFps, int bitrateBps) {
            this.ctx = ctx;
            this.targetDisplayId = targetDisplayId;
            this.maxWidth = clamp(maxWidth > 0 ? maxWidth : 720, 64, 2160);
            this.maxFps = clamp(maxFps > 0 ? maxFps : 30, 1, 60);
            this.bitrateBps = clamp(bitrateBps > 0 ? bitrateBps : 2_000_000, 200_000, 20_000_000);
        }

        void start() throws Exception {
            try {
                // 1. Resolve target display geometry and compute even-aligned encoder dimensions.
                resolveGeometry();

                // 2. Configure hardware H.264 MediaCodec with Surface input.
                codec = createAndConfigureCodec(encWidth, encHeight, maxFps, bitrateBps);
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

        void attachClient(LocalSocket sock) {
            try {
                ClientSink sink = new ClientSink(sock);
                // 1. Immediately send STREAM_INFO (width u16 BE, height u16 BE).
                byte[] infoPayload = new byte[] {
                    (byte) ((encWidth >>> 8) & 0xFF), (byte) (encWidth & 0xFF),
                    (byte) ((encHeight >>> 8) & 0xFF), (byte) (encHeight & 0xFF),
                };
                sink.send(buildPmv1Packet(FLAG_STREAM_INFO, CODEC_H264_ANNEXB, 0L, infoPayload, 0, 4));

                // 2. Immediately send cached CODEC_CONFIG (SPS+PPS) if already emitted.
                byte[] cfg = cachedCodecConfig;
                if (cfg != null && cfg.length > 0) {
                    sink.send(buildPmv1Packet(FLAG_CODEC_CONFIG, CODEC_H264_ANNEXB, 0L, cfg, 0, cfg.length));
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
        private void resolveGeometry() {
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

            int outW = srcW;
            int outH = srcH;
            if (outW > maxWidth) {
                float scale = (float) maxWidth / (float) outW;
                outW = maxWidth;
                outH = Math.round(srcH * scale);
            }
            // H.264 requires even dimensions.
            encWidth = Math.max(16, outW & ~1);
            encHeight = Math.max(16, outH & ~1);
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
            while (running) {
                MediaCodec c = codec;
                if (c == null) break;
                int outIdx;
                try {
                    outIdx = c.dequeueOutputBuffer(info, 50_000L);
                } catch (Throwable t) {
                    if (!running) break;
                    continue;
                }

                if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER) {
                    continue;
                } else if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    try {
                        byte[] csd = extractCsdFromFormat(c.getOutputFormat());
                        if (csd != null && csd.length > 0) {
                            cachedCodecConfig = csd;
                            broadcast(buildPmv1Packet(FLAG_CODEC_CONFIG, CODEC_H264_ANNEXB, 0L, csd, 0, csd.length));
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
                            broadcast(buildPmv1Packet(FLAG_CODEC_CONFIG, CODEC_H264_ANNEXB, 0L, data, 0, data.length));
                        } else {
                            byte flags = ((info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0)
                                ? FLAG_KEYFRAME
                                : FLAG_DELTA;
                            long ptsUs = Math.max(0L, info.presentationTimeUs);
                            broadcast(buildPmv1Packet(flags, CODEC_H264_ANNEXB, ptsUs, data, 0, data.length));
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

    private static MediaCodec createAndConfigureCodec(int w, int h, int fps, int bitrate) throws Exception {
        MediaFormat fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, w, h);
        fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        fmt.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
        fmt.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
        fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
        fmt.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L);
        if (Build.VERSION.SDK_INT >= 29) {
            fmt.setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, (float) fps);
        }

        MediaCodec codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
        try {
            codec.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return codec;
        } catch (Throwable firstErr) {
            // Retry with minimal mandatory keys in case a vendor codec rejects optional rate keys.
            try { codec.release(); } catch (Throwable ignored) {}
            MediaFormat minimal = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, w, h);
            minimal.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            minimal.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
            minimal.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
            minimal.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
            MediaCodec retry = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
            retry.configure(minimal, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return retry;
        }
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
