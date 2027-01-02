package com.gtfostudios.papzhelper;

import android.content.AttributionSource;
import android.content.Context;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.media.MediaRecorder;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Build;
import android.os.Looper;
import android.os.Parcel;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Full-duplex Android {@code AudioPolicy} audio bridge listening on persistent
 * {@code localabstract:papz_mobile_audio} under ADB {@code shell} UID (2000).
 *
 * <p>Uses a single persistent {@link LocalServerSocket} across sessions (preventing Android's
 * {@code EADDRINUSE} on back-to-back calls) and enforces a mandatory daemon watchdog timer
 * (default 30 s, hard-capped at 60 s) + {@code finally} + JVM shutdown hook so the device's
 * physical microphone and speaker routing are never left hijacked.
 *
 * <p>Wire format ({@code PMA1} 16-byte big-endian header followed by signed 16-bit LE PCM):
 * <pre>
 *   [0..4]   ASCII "PMA1" (0x50 0x4D 0x41 0x31)
 *   [4..8]   sample_rate     u32 BE (e.g. 16000 or 48000)
 *   [8..10]  channels        u16 BE (1 or 2)
 *   [10..12] bits_per_sample u16 BE (16)
 *   [12..16] reserved        u32 BE (0)
 *   [16..]   raw signed 16-bit little-endian PCM frames
 * </pre>
 */
final class AudioBridge {
    static final String AUDIO_SOCKET_NAME = "papz_mobile_audio";

    static final int DEFAULT_SAMPLE_RATE = 16_000;
    static final int DEFAULT_CHANNELS = 1;
    static final int DEFAULT_MAX_SECS = 30;
    static final int HARD_MAX_SECS = 60;

    // Verified Android 13–17 (API 33–37) AudioMixingRule & AudioMix constants.
    private static final int MIX_ROLE_PLAYERS = 0;
    private static final int MIX_ROLE_INJECTOR = resolveMixRoleInjector();
    private static final int RULE_MATCH_ATTRIBUTE_USAGE = 1;
    private static final int RULE_MATCH_ATTRIBUTE_CAPTURE_PRESET = 2;
    private static final int RULE_MATCH_UID = 4;
    private static final int ROUTE_FLAG_LOOP_BACK = 2;
    private static final int ROUTE_FLAG_LOOP_BACK_RENDER = 3;

    // Compressed PMA2 wire header constants (used when codec=opus or codec=aac).
    private static final byte PMA2_FLAG_FRAME = 0x00;
    private static final byte PMA2_FLAG_CONFIG = 0x01;
    private static final byte PMA2_CODEC_OPUS = 0x01;
    private static final byte PMA2_CODEC_AAC = 0x02;

    private static final int SOCKET_POLL_TIMEOUT_MS = 250;

    private static final Object STATE_LOCK = new Object();
    private static volatile boolean serverRunning;
    private static LocalServerSocket serverSocket;
    private static Thread acceptThread;
    private static volatile Session activeSession;

    private AudioBridge() {}

    static final class Params {
        String usage = "all";
        String preset = "all";
        String codec = "pcm";
        int bitrate = 128_000;
        int sampleRate = DEFAULT_SAMPLE_RATE;
        int channels = DEFAULT_CHANNELS;
        int uid = 0;
        int maxSecs = DEFAULT_MAX_SECS;
        boolean render = false;
    }

    private static final class Pma1Header {
        final int sampleRate;
        final int channels;
        final int bitsPerSample;

        Pma1Header(int sampleRate, int channels, int bitsPerSample) {
            this.sampleRate = sampleRate;
            this.channels = channels;
            this.bitsPerSample = bitsPerSample;
        }
    }

    static String activeMode() {
        Session s = activeSession;
        return (s != null && s.running) ? s.mode : "none";
    }

    static String statusLine() {
        Session s = activeSession;
        if (s != null && s.running) {
            return "OK active=" + s.mode + " sample_rate=" + s.sampleRate + " channels=" + s.channels;
        }
        return "OK active=none sample_rate=0 channels=0";
    }

    static void startCapture(Context ctx, String[] parts) throws Exception {
        Params p = parseParams(parts);
        startSession(ctx, "capture", p);
    }

    static void startInject(Context ctx, String[] parts) throws Exception {
        Params p = parseParams(parts);
        startSession(ctx, "inject", p);
    }

    static void startDuplex(Context ctx, String[] parts) throws Exception {
        Params p = parseParams(parts);
        startSession(ctx, "duplex", p);
    }

    static void stop() {
        synchronized (STATE_LOCK) {
            stopLocked();
        }
    }

    /**
     * Permanently tears down the active AudioPolicy session AND unbinds
     * {@code localabstract:papz_mobile_audio} on daemon exit/shutdown.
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
                wake.connect(new LocalSocketAddress(AUDIO_SOCKET_NAME, LocalSocketAddress.Namespace.ABSTRACT));
            } catch (Throwable ignored) {}
            try { ssToClose.close(); } catch (Throwable ignored) {}
        }
        if (acceptToJoin != null && acceptToJoin != Thread.currentThread()) {
            acceptToJoin.interrupt();
            try { acceptToJoin.join(300L); } catch (InterruptedException ignored) {}
        }
    }

    private static void startSession(Context ctx, String mode, Params params) throws Exception {
        if (ctx == null) {
            throw new IllegalStateException("ShellContext unavailable for AudioPolicy");
        }
        synchronized (STATE_LOCK) {
            stopLocked();
            ensureServerSocketLocked();
            Session session = new Session(ctx, mode, params);
            session.start();
            activeSession = session;
        }
    }

    private static void stopIfActive(Session target) {
        Session toStop = null;
        synchronized (STATE_LOCK) {
            if (activeSession == target) {
                activeSession = null;
                toStop = target;
            }
        }
        if (toStop != null) {
            toStop.stop();
        } else {
            target.stop();
        }
    }

    private static void stopLocked() {
        Session s = activeSession;
        activeSession = null;
        if (s != null) {
            s.stop();
        }
    }

    private static void ensureServerSocketLocked() throws IOException {
        if (serverSocket != null && serverRunning) {
            return;
        }
        serverSocket = new LocalServerSocket(AUDIO_SOCKET_NAME);
        serverRunning = true;
        acceptThread = new Thread(AudioBridge::acceptLoop, "papz-audio-accept");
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
                closeQuietly(sock);
                break;
            }
            Session s = activeSession;
            if (s == null || !s.running) {
                closeQuietly(sock);
                continue;
            }
            s.attachClient(sock);
        }
    }

    static Params parseParams(String[] parts) {
        Params p = new Params();
        if (parts == null) return p;
        for (int i = 1; i < parts.length; i++) {
            String tok = parts[i];
            if (tok == null) continue;
            tok = tok.trim();
            if (tok.isEmpty()) continue;
            int eq = tok.indexOf('=');
            if (eq <= 0 || eq >= tok.length() - 1) continue;
            String k = tok.substring(0, eq).toLowerCase(Locale.US);
            String v = tok.substring(eq + 1).trim();
            switch (k) {
                case "usage":
                    p.usage = v.toLowerCase(Locale.US);
                    break;
                case "preset":
                    p.preset = v.toLowerCase(Locale.US);
                    break;
                case "sample_rate":
                    p.sampleRate = clamp(Integer.parseInt(v), 8_000, 48_000);
                    break;
                case "channels":
                    p.channels = clamp(Integer.parseInt(v), 1, 2);
                    break;
                case "uid":
                    p.uid = Math.max(0, Integer.parseInt(v));
                    break;
                case "max_secs":
                    p.maxSecs = clamp(Integer.parseInt(v), 1, HARD_MAX_SECS);
                    break;
                case "render":
                    p.render = "1".equals(v) || "true".equalsIgnoreCase(v);
                    break;
                case "codec":
                    p.codec = v.toLowerCase(Locale.US);
                    break;
                case "bitrate":
                    p.bitrate = clamp(Integer.parseInt(v), 16_000, 512_000);
                    break;
                default:
                    break;
            }
        }
        return p;
    }

    private static final class Session {
        private final Context ctx;
        final String mode;
        final int sampleRate;
        final int channels;
        private final Params params;

        private final Object clientLock = new Object();
        private final Object watchdogLock = new Object();
        private final AtomicBoolean stopped = new AtomicBoolean(false);
        private final AtomicBoolean policyUnregistered = new AtomicBoolean(false);

        volatile boolean running;
        private Object audioPolicy;
        private AudioRecord audioRecord;
        private AudioTrack audioTrack;
        private LocalSocket activeClient;
        private Thread watchdogThread;
        private Thread captureThread;
        private Thread injectThread;

        Session(Context ctx, String mode, Params params) {
            this.ctx = ctx;
            this.mode = mode;
            this.params = params;
            this.sampleRate = params.sampleRate;
            this.channels = params.channels;
        }

        void start() throws Exception {
            boolean wantCapture = "capture".equals(mode) || "duplex".equals(mode);
            boolean wantInject = "inject".equals(mode) || "duplex".equals(mode);
            Object captureMix = null;
            Object injectMix = null;

            try {
                // Fast fallback for Android 11–12 (API 30–32) or restricted ROMs where AudioPolicy
                // shell capture is unavailable: direct AudioRecord (with Vivo AudioRecord(0L) fallback).
                if (wantCapture && !wantInject && Build.VERSION.SDK_INT >= 30 && Build.VERSION.SDK_INT < 33) {
                    policyUnregistered.set(true);
                    audioRecord = createDirectFallbackAudioRecord(ctx, sampleRate, channels);
                    running = true;
                    final long ttlMs = (long) clamp(params.maxSecs, 1, HARD_MAX_SECS) * 1000L;
                    watchdogThread = new Thread(() -> runWatchdog(ttlMs), "papz-audio-watchdog");
                    watchdogThread.setDaemon(true);
                    watchdogThread.start();
                    return;
                }

                // 1. Build AudioPolicy with requested MIX_ROLE_PLAYERS and/or MIX_ROLE_INJECTOR mixes.
                Class<?> policyBuilderCls = Class.forName("android.media.audiopolicy.AudioPolicy$Builder");
                Class<?> mixCls = Class.forName("android.media.audiopolicy.AudioMix");
                Constructor<?> pbCtor = policyBuilderCls.getConstructor(Context.class);
                Object policyBuilder = pbCtor.newInstance(ctx);
                Method addMix = policyBuilderCls.getMethod("addMix", mixCls);

                if (wantCapture) {
                    captureMix = buildCaptureMix(params.usage, sampleRate, channels, params.uid, params.render);
                    addMix.invoke(policyBuilder, captureMix);
                }
                if (wantInject) {
                    injectMix = buildInjectMix(params.preset, sampleRate, channels, params.uid);
                    addMix.invoke(policyBuilder, injectMix);
                }

                Method buildPolicy = policyBuilderCls.getMethod("build");
                audioPolicy = buildPolicy.invoke(policyBuilder);

                // 2. Register AudioPolicy with AudioManager (verified API 33–38 static + instance paths).
                int regRes = registerAudioPolicy(ctx, audioPolicy);
                if (regRes != 0) {
                    policyUnregistered.set(true);
                    if (wantCapture && !wantInject && Build.VERSION.SDK_INT >= 30) {
                        audioRecord = createDirectFallbackAudioRecord(ctx, sampleRate, channels);
                        running = true;
                        final long ttlMs = (long) clamp(params.maxSecs, 1, HARD_MAX_SECS) * 1000L;
                        watchdogThread = new Thread(() -> runWatchdog(ttlMs), "papz-audio-watchdog");
                        watchdogThread.setDaemon(true);
                        watchdogThread.start();
                        return;
                    }
                    throw new IllegalStateException(
                        "registerAudioPolicy failed (rc=" + regRes
                            + "); requires Android 13+/API 33+ and MODIFY_AUDIO_ROUTING"
                    );
                }

                // 3. Create AudioRecord sink (capture) and/or AudioTrack source (inject).
                Class<?> policyCls = Class.forName("android.media.audiopolicy.AudioPolicy");
                if (wantCapture) {
                    Method createSink = policyCls.getMethod("createAudioRecordSink", mixCls);
                    audioRecord = (AudioRecord) createSink.invoke(audioPolicy, captureMix);
                    if (audioRecord == null || audioRecord.getState() != AudioRecord.STATE_INITIALIZED) {
                        throw new IllegalStateException("createAudioRecordSink did not initialize AudioRecord");
                    }
                }
                if (wantInject) {
                    Method createSource = policyCls.getMethod("createAudioTrackSource", mixCls);
                    audioTrack = (AudioTrack) createSource.invoke(audioPolicy, injectMix);
                    if (audioTrack == null || audioTrack.getState() != AudioTrack.STATE_INITIALIZED) {
                        throw new IllegalStateException("createAudioTrackSource did not initialize AudioTrack");
                    }
                }

                // 4. Arm mandatory hard safety watchdog (default 30s, hard-capped 60s).
                running = true;
                final long ttlMs = (long) clamp(params.maxSecs, 1, HARD_MAX_SECS) * 1000L;
                watchdogThread = new Thread(() -> runWatchdog(ttlMs), "papz-audio-watchdog");
                watchdogThread.setDaemon(true);
                watchdogThread.start();
            } catch (Throwable t) {
                stop();
                if (t instanceof Exception) throw (Exception) t;
                throw new RuntimeException(t);
            }
        }

        private void runWatchdog(long ttlMs) {
            long deadlineNs = System.nanoTime() + ttlMs * 1_000_000L;
            synchronized (watchdogLock) {
                while (running) {
                    long remNs = deadlineNs - System.nanoTime();
                    if (remNs <= 0L) {
                        break;
                    }
                    long ms = remNs / 1_000_000L;
                    int ns = (int) (remNs % 1_000_000L);
                    try {
                        watchdogLock.wait(ms, ns);
                    } catch (InterruptedException e) {
                        break;
                    }
                }
            }
            if (running) {
                stopIfActive(this);
            }
        }

        void attachClient(LocalSocket sock) {
            synchronized (clientLock) {
                if (!running) {
                    closeQuietly(sock);
                    return;
                }
                if (activeClient != null) {
                    // One active audio stream client per AudioPolicy session.
                    closeQuietly(sock);
                    return;
                }
                activeClient = sock;
                try {
                    sock.setSoTimeout(SOCKET_POLL_TIMEOUT_MS);
                } catch (Throwable ignored) {}

                if ("capture".equals(mode)) {
                    captureThread = new Thread(() -> runCaptureLoop(sock, true), "papz-audio-capture");
                    captureThread.setDaemon(true);
                    captureThread.start();
                } else if ("inject".equals(mode)) {
                    injectThread = new Thread(() -> runInjectLoop(sock, true), "papz-audio-inject");
                    injectThread.setDaemon(true);
                    injectThread.start();
                } else {
                    // Duplex: writer streams server PMA1 + captured PCM; reader streams client PMA1 + inject PCM.
                    // Closing client write half ends injection cleanly while capture continues until disconnect/stop.
                    captureThread = new Thread(() -> runCaptureLoop(sock, true), "papz-audio-duplex-cap");
                    captureThread.setDaemon(true);
                    captureThread.start();

                    injectThread = new Thread(() -> runInjectLoop(sock, false), "papz-audio-duplex-inj");
                    injectThread.setDaemon(true);
                    injectThread.start();
                }
            }
        }

        private void runCaptureLoop(LocalSocket sock, boolean stopSessionOnExit) {
            AudioRecord rec = audioRecord;
            if (rec == null) return;
            if ("opus".equals(params.codec) || "aac".equals(params.codec)) {
                runEncodedCaptureLoop(sock, rec, stopSessionOnExit);
                return;
            }
            try {
                OutputStream out = sock.getOutputStream();
                // 1. Write exact 16-byte PMA1 header immediately upon client connect.
                out.write(encodePma1Header(sampleRate, channels, 16));
                out.flush();

                // 2. Stream ~20ms raw signed 16-bit LE PCM frames while session is active.
                rec.startRecording();
                int frameBytes = channels * 2;
                int chunkBytes = Math.max(frameBytes * 160, ((sampleRate / 50) * frameBytes));
                chunkBytes = (chunkBytes / frameBytes) * frameBytes;
                byte[] buf = new byte[chunkBytes];

                while (running) {
                    int n = rec.read(buf, 0, buf.length);
                    if (n > 0) {
                        out.write(buf, 0, n);
                        out.flush();
                    } else if (n < 0) {
                        break;
                    }
                }
            } catch (Throwable ignored) {
                // Client disconnected or session stopped.
            } finally {
                try { rec.stop(); } catch (Throwable ignored) {}
                if (stopSessionOnExit) {
                    stopIfActive(this);
                }
            }
        }

        /**
         * Hardware/in-proc MediaCodec Opus or AAC audio capture loop emitting {@code PMA2} packets,
         * including {@code c2.android.opus.encoder} PTS regeneration and {@code AOPUSHDR} CSD stripping.
         */
        private void runEncodedCaptureLoop(LocalSocket sock, AudioRecord rec, boolean stopSessionOnExit) {
            boolean isOpus = "opus".equals(params.codec);
            String mime = isOpus ? MediaFormat.MIMETYPE_AUDIO_OPUS : MediaFormat.MIMETYPE_AUDIO_AAC;
            byte codecId = isOpus ? PMA2_CODEC_OPUS : PMA2_CODEC_AAC;
            MediaCodec enc = null;
            try {
                if (Looper.myLooper() == null) Looper.prepare();
                OutputStream out = sock.getOutputStream();
                MediaFormat fmt = MediaFormat.createAudioFormat(mime, sampleRate, channels);
                fmt.setInteger(MediaFormat.KEY_BIT_RATE, params.bitrate);
                if (!isOpus) {
                    fmt.setInteger(MediaFormat.KEY_AAC_PROFILE, MediaCodecInfo.CodecProfileLevel.AACObjectLC);
                }
                enc = MediaCodec.createEncoderByType(mime);
                String codecName = Build.VERSION.SDK_INT >= 29 ? enc.getCanonicalName() : enc.getName();
                boolean recreatePts = "c2.android.opus.encoder".equals(codecName);
                enc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
                enc.start();
                rec.startRecording();

                int frameBytes = channels * 2;
                int chunkBytes = Math.max(frameBytes * 160, ((sampleRate / 50) * frameBytes));
                chunkBytes = (chunkBytes / frameBytes) * frameBytes;
                byte[] pcmBuf = new byte[chunkBytes];
                MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
                long prevPts = 0L;
                long sampleCount = 0L;

                while (running) {
                    int inIdx = enc.dequeueInputBuffer(20_000L);
                    if (inIdx >= 0) {
                        ByteBuffer inBuf = enc.getInputBuffer(inIdx);
                        if (inBuf != null) {
                            int cap = Math.min(inBuf.capacity(), pcmBuf.length);
                            int n = rec.read(pcmBuf, 0, cap);
                            if (n > 0) {
                                inBuf.clear();
                                inBuf.put(pcmBuf, 0, n);
                                long ptsUs = (sampleCount * 1_000_000L) / Math.max(1, sampleRate);
                                sampleCount += (n / Math.max(1, frameBytes));
                                enc.queueInputBuffer(inIdx, 0, n, ptsUs, 0);
                            }
                        }
                    }

                    int outIdx;
                    while ((outIdx = enc.dequeueOutputBuffer(info, 0L)) >= 0) {
                        try {
                            ByteBuffer outBuf = enc.getOutputBuffer(outIdx);
                            if (outBuf != null && info.size > 0) {
                                outBuf.position(info.offset);
                                outBuf.limit(info.offset + info.size);
                                boolean isCfg = (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0;
                                byte[] payload = isCfg && isOpus
                                    ? extractOpusHeadFromCsd(outBuf)
                                    : sliceToBytes(outBuf);
                                long ptsUs = info.presentationTimeUs;
                                if (!isCfg && recreatePts) {
                                    if (prevPts != 0L) {
                                        long dur = Math.max(0L, ptsUs - prevPts);
                                        ptsUs = (System.nanoTime() / 1_000L) - dur;
                                    }
                                    prevPts = info.presentationTimeUs;
                                }
                                writePma2Packet(out, isCfg ? PMA2_FLAG_CONFIG : PMA2_FLAG_FRAME, codecId, channels, ptsUs, payload);
                            }
                        } finally {
                            enc.releaseOutputBuffer(outIdx, false);
                        }
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                try { rec.stop(); } catch (Throwable ignored) {}
                if (enc != null) {
                    try { enc.stop(); } catch (Throwable ignored) {}
                    try { enc.release(); } catch (Throwable ignored) {}
                }
                if (stopSessionOnExit) {
                    stopIfActive(this);
                }
            }
        }

        private void runInjectLoop(LocalSocket sock, boolean stopSessionOnExit) {
            AudioTrack track = audioTrack;
            if (track == null) return;
            boolean trackStarted = false;
            try {
                InputStream in = sock.getInputStream();
                // 1. Read and validate client 16-byte PMA1 header (clean EOF before byte 0 is allowed in duplex).
                Pma1Header hdr = readPma1Header(in);
                if (hdr == null) {
                    return;
                }

                // 2. Start AudioTrack injector source and feed paced 20ms PCM chunks.
                track.play();
                trackStarted = true;

                int frameBytes = channels * 2;
                long bytesPerSec = (long) sampleRate * frameBytes;
                int chunkBytes = Math.max(frameBytes * 160, ((sampleRate / 50) * frameBytes));
                chunkBytes = (chunkBytes / frameBytes) * frameBytes;
                byte[] buf = new byte[chunkBytes];

                long startNs = 0L;
                long totalBytesWritten = 0L;

                while (running) {
                    int n;
                    try {
                        n = in.read(buf, 0, buf.length);
                    } catch (SocketTimeoutException timeout) {
                        continue;
                    }
                    if (n == -1) {
                        break;
                    }
                    if (n == 0) {
                        continue;
                    }
                    // Ensure whole-sample alignment before handing to AudioTrack.
                    int aligned = n;
                    int rem = aligned % frameBytes;
                    if (rem != 0) {
                        int need = frameBytes - rem;
                        if (aligned + need <= buf.length) {
                            int extra = readFullyPoll(in, buf, aligned, need);
                            if (extra < need) {
                                aligned -= rem;
                            } else {
                                aligned += extra;
                            }
                        } else {
                            aligned -= rem;
                        }
                    }
                    if (aligned <= 0) {
                        continue;
                    }

                    if (startNs == 0L) {
                        startNs = System.nanoTime();
                    }
                    int offset = 0;
                    while (offset < aligned && running) {
                        int written = track.write(buf, offset, aligned - offset, AudioTrack.WRITE_BLOCKING);
                        if (written <= 0) {
                            break;
                        }
                        offset += written;
                        totalBytesWritten += written;
                    }
                    paceIfAhead(startNs, totalBytesWritten, bytesPerSec);
                }

                // 3. On clean client EOF, flush ~60ms trailing silence and let buffered PCM drain
                //    so the last speech frames reach AudioRecord before AudioTrack stops.
                if (running && totalBytesWritten > 0L) {
                    int silenceBytes = Math.max(frameBytes * 160, (int) ((bytesPerSec * 60L) / 1000L));
                    silenceBytes = (silenceBytes / frameBytes) * frameBytes;
                    byte[] silence = new byte[silenceBytes];
                    int written = track.write(silence, 0, silence.length, AudioTrack.WRITE_BLOCKING);
                    if (written > 0) {
                        totalBytesWritten += written;
                    }
                    drainRemaining(startNs, totalBytesWritten, bytesPerSec);
                }
            } catch (Throwable ignored) {
                // Socket closed, malformed header, or session stopped.
            } finally {
                if (trackStarted) {
                    try { track.stop(); } catch (Throwable ignored) {}
                }
                if (stopSessionOnExit) {
                    stopIfActive(this);
                }
            }
        }

        private Pma1Header readPma1Header(InputStream in) throws IOException {
            byte[] h = new byte[16];
            int got = 0;
            while (got < 16 && running) {
                int n;
                try {
                    n = in.read(h, got, 16 - got);
                } catch (SocketTimeoutException timeout) {
                    continue;
                }
                if (n == -1) {
                    if (got == 0) {
                        return null;
                    }
                    throw new EOFException("truncated PMA1 header (" + got + "/16 bytes)");
                }
                got += n;
            }
            if (got < 16) {
                return null;
            }
            if (h[0] != 'P' || h[1] != 'M' || h[2] != 'A' || h[3] != '1') {
                throw new IOException("invalid PMA1 magic");
            }
            int sr = ((h[4] & 0xFF) << 24)
                | ((h[5] & 0xFF) << 16)
                | ((h[6] & 0xFF) << 8)
                | (h[7] & 0xFF);
            int ch = ((h[8] & 0xFF) << 8) | (h[9] & 0xFF);
            int bps = ((h[10] & 0xFF) << 8) | (h[11] & 0xFF);
            if (bps != 16 || ch < 1 || ch > 2 || sr < 8_000 || sr > 48_000) {
                throw new IOException("unsupported PMA1 format sr=" + sr + " ch=" + ch + " bps=" + bps);
            }
            return new Pma1Header(sr, ch, bps);
        }

        private int readFullyPoll(InputStream in, byte[] buf, int off, int len) throws IOException {
            int got = 0;
            while (got < len && running) {
                int n;
                try {
                    n = in.read(buf, off + got, len - got);
                } catch (SocketTimeoutException timeout) {
                    continue;
                }
                if (n == -1) break;
                got += n;
            }
            return got;
        }

        private void paceIfAhead(long startNs, long totalBytesWritten, long bytesPerSec) {
            if (startNs == 0L || bytesPerSec <= 0L) return;
            long expectedMs = (totalBytesWritten * 1000L) / bytesPerSec;
            long actualMs = (System.nanoTime() - startNs) / 1_000_000L;
            // Keep ~40ms ahead in the AudioTrack buffer to prevent underruns while capping bursts.
            long aheadMs = expectedMs - actualMs;
            if (aheadMs > 60L && running) {
                sleepInterruptible(aheadMs - 40L);
            }
        }

        private void drainRemaining(long startNs, long totalBytesWritten, long bytesPerSec) {
            if (startNs == 0L || bytesPerSec <= 0L) return;
            long expectedMs = (totalBytesWritten * 1000L) / bytesPerSec;
            while (running) {
                long actualMs = (System.nanoTime() - startNs) / 1_000_000L;
                long remMs = expectedMs - actualMs;
                if (remMs <= 0L) break;
                sleepInterruptible(Math.min(remMs, 50L));
            }
        }

        private void sleepInterruptible(long ms) {
            if (ms <= 0L) return;
            try {
                Thread.sleep(ms);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        void stop() {
            if (!stopped.compareAndSet(false, true)) {
                unregisterPolicyOnce();
                return;
            }
            running = false;

            // 1. Wake safety watchdog promptly.
            synchronized (watchdogLock) {
                watchdogLock.notifyAll();
            }

            // 2. Close active client socket so blocked reads/writes unblock immediately.
            LocalSocket sock;
            synchronized (clientLock) {
                sock = activeClient;
                activeClient = null;
            }
            if (sock != null) {
                try { sock.shutdownInput(); } catch (Throwable ignored) {}
                try { sock.shutdownOutput(); } catch (Throwable ignored) {}
                closeQuietly(sock);
            }

            // 3. Stop AudioRecord/AudioTrack to interrupt any native blocking calls.
            AudioRecord rec = audioRecord;
            if (rec != null) {
                try { rec.stop(); } catch (Throwable ignored) {}
            }
            AudioTrack trk = audioTrack;
            if (trk != null) {
                try { trk.pause(); } catch (Throwable ignored) {}
                try { trk.flush(); } catch (Throwable ignored) {}
                try { trk.stop(); } catch (Throwable ignored) {}
            }

            // 4. Join worker threads (never join current thread to prevent self-deadlock).
            joinThread(captureThread, 400L);
            joinThread(injectThread, 400L);
            joinThread(watchdogThread, 200L);
            captureThread = null;
            injectThread = null;
            watchdogThread = null;

            // 5. Release AudioRecord/AudioTrack native resources.
            audioRecord = null;
            if (rec != null) {
                try { rec.release(); } catch (Throwable ignored) {}
            }
            audioTrack = null;
            if (trk != null) {
                try { trk.release(); } catch (Throwable ignored) {}
            }

            // 6. ALWAYS unregister AudioPolicy so mic/speaker routing is restored immediately.
            unregisterPolicyOnce();
        }

        private void unregisterPolicyOnce() {
            Object policy = audioPolicy;
            if (policy != null && policyUnregistered.compareAndSet(false, true)) {
                unregisterAudioPolicy(ctx, policy);
            }
        }
    }

    static byte[] encodePma1Header(int sampleRate, int channels, int bitsPerSample) {
        byte[] h = new byte[16];
        h[0] = 'P';
        h[1] = 'M';
        h[2] = 'A';
        h[3] = '1';
        h[4] = (byte) ((sampleRate >>> 24) & 0xFF);
        h[5] = (byte) ((sampleRate >>> 16) & 0xFF);
        h[6] = (byte) ((sampleRate >>> 8) & 0xFF);
        h[7] = (byte) (sampleRate & 0xFF);
        h[8] = (byte) ((channels >>> 8) & 0xFF);
        h[9] = (byte) (channels & 0xFF);
        h[10] = (byte) ((bitsPerSample >>> 8) & 0xFF);
        h[11] = (byte) (bitsPerSample & 0xFF);
        // bytes 12..15 reserved = 0
        return h;
    }

    private static Object buildCaptureMix(
        String usage,
        int sampleRate,
        int channels,
        int uid,
        boolean render
    ) throws Exception {
        Class<?> ruleBuilderCls = Class.forName("android.media.audiopolicy.AudioMixingRule$Builder");
        Object rb = ruleBuilderCls.getConstructor().newInstance();

        tryInvoke(ruleBuilderCls, rb, "setTargetMixRole", new Class<?>[] { int.class }, MIX_ROLE_PLAYERS);

        Method addMixRule = ruleBuilderCls.getMethod("addMixRule", int.class, Object.class);
        boolean allowVoiceComm = false;
        int[] usages;
        switch (usage) {
            case "media":
                usages = new int[] { AudioAttributes.USAGE_MEDIA };
                break;
            case "a11y":
            case "accessibility":
                usages = new int[] { AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY };
                break;
            case "voice":
            case "voice_comm":
            case "voice_communication":
                if (Build.VERSION.SDK_INT < 34) {
                    throw new IllegalStateException(
                        "USAGE_VOICE_COMMUNICATION capture requires Android 14+ (API 34+); current API="
                            + Build.VERSION.SDK_INT
                    );
                }
                usages = new int[] { AudioAttributes.USAGE_VOICE_COMMUNICATION };
                allowVoiceComm = true;
                break;
            case "all":
            default:
                // API 33 (Android 13) rejects USAGE_VOICE_COMMUNICATION without API 34+ permission.
                if (Build.VERSION.SDK_INT >= 34) {
                    usages = new int[] {
                        AudioAttributes.USAGE_MEDIA,
                        AudioAttributes.USAGE_GAME,
                        AudioAttributes.USAGE_UNKNOWN,
                        AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY,
                        AudioAttributes.USAGE_ASSISTANT,
                        AudioAttributes.USAGE_ASSISTANCE_SONIFICATION,
                        AudioAttributes.USAGE_ASSISTANCE_NAVIGATION_GUIDANCE,
                        AudioAttributes.USAGE_NOTIFICATION,
                        AudioAttributes.USAGE_NOTIFICATION_RINGTONE,
                        AudioAttributes.USAGE_NOTIFICATION_EVENT,
                        AudioAttributes.USAGE_ALARM,
                        AudioAttributes.USAGE_VOICE_COMMUNICATION
                    };
                    allowVoiceComm = true;
                } else {
                    usages = new int[] {
                        AudioAttributes.USAGE_MEDIA,
                        AudioAttributes.USAGE_GAME,
                        AudioAttributes.USAGE_UNKNOWN,
                        AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY,
                        AudioAttributes.USAGE_ASSISTANT,
                        AudioAttributes.USAGE_ASSISTANCE_SONIFICATION,
                        AudioAttributes.USAGE_ASSISTANCE_NAVIGATION_GUIDANCE,
                        AudioAttributes.USAGE_NOTIFICATION,
                        AudioAttributes.USAGE_NOTIFICATION_RINGTONE,
                        AudioAttributes.USAGE_NOTIFICATION_EVENT,
                        AudioAttributes.USAGE_ALARM
                    };
                }
                break;
        }
        for (int u : usages) {
            AudioAttributes attrs = new AudioAttributes.Builder().setUsage(u).build();
            addMixRule.invoke(rb, RULE_MATCH_ATTRIBUTE_USAGE, attrs);
        }
        if (allowVoiceComm && Build.VERSION.SDK_INT >= 34) {
            tryInvoke(
                ruleBuilderCls,
                rb,
                "voiceCommunicationCaptureAllowed",
                new Class<?>[] { boolean.class },
                Boolean.TRUE
            );
        }
        if (uid > 0) {
            addMixRule.invoke(rb, RULE_MATCH_UID, Integer.valueOf(uid));
        }

        Object mixingRule = ruleBuilderCls.getMethod("build").invoke(rb);

        // MIX_ROLE_PLAYERS intercepts playback streams -> AudioFormat uses CHANNEL_OUT_*.
        int chMask = (channels == 2) ? AudioFormat.CHANNEL_OUT_STEREO : AudioFormat.CHANNEL_OUT_MONO;
        AudioFormat fmt = new AudioFormat.Builder()
            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
            .setSampleRate(sampleRate)
            .setChannelMask(chMask)
            .build();

        return buildAudioMix(mixingRule, fmt, render ? ROUTE_FLAG_LOOP_BACK_RENDER : ROUTE_FLAG_LOOP_BACK);
    }

    private static Object buildInjectMix(
        String preset,
        int sampleRate,
        int channels,
        int uid
    ) throws Exception {
        Class<?> ruleBuilderCls = Class.forName("android.media.audiopolicy.AudioMixingRule$Builder");
        Object rb = ruleBuilderCls.getConstructor().newInstance();

        // Mandatory on API 33–37: singular MIX_ROLE_INJECTOR (= 1).
        Method setRole = ruleBuilderCls.getMethod("setTargetMixRole", int.class);
        setRole.invoke(rb, MIX_ROLE_INJECTOR);

        Method addMixRule = ruleBuilderCls.getMethod("addMixRule", int.class, Object.class);
        int[] presets;
        switch (preset) {
            case "mic":
                presets = new int[] { MediaRecorder.AudioSource.MIC };
                break;
            case "voice_rec":
            case "voice_recognition":
                presets = new int[] { MediaRecorder.AudioSource.VOICE_RECOGNITION };
                break;
            case "voice_comm":
            case "voice_communication":
                presets = new int[] { MediaRecorder.AudioSource.VOICE_COMMUNICATION };
                break;
            case "all":
            default:
                presets = new int[] {
                    MediaRecorder.AudioSource.MIC,
                    MediaRecorder.AudioSource.VOICE_RECOGNITION,
                    MediaRecorder.AudioSource.VOICE_COMMUNICATION
                };
                break;
        }

        Method setInternalCapturePreset = AudioAttributes.Builder.class
            .getDeclaredMethod("setInternalCapturePreset", int.class);
        setInternalCapturePreset.setAccessible(true);

        for (int p : presets) {
            AudioAttributes.Builder ab = new AudioAttributes.Builder();
            setInternalCapturePreset.invoke(ab, p);
            addMixRule.invoke(rb, RULE_MATCH_ATTRIBUTE_CAPTURE_PRESET, ab.build());
        }
        if (uid > 0) {
            addMixRule.invoke(rb, RULE_MATCH_UID, Integer.valueOf(uid));
        }

        Object mixingRule = ruleBuilderCls.getMethod("build").invoke(rb);

        // MIX_ROLE_INJECTOR feeds recording streams -> AudioFormat uses CHANNEL_IN_*.
        int chMask = (channels == 2) ? AudioFormat.CHANNEL_IN_STEREO : AudioFormat.CHANNEL_IN_MONO;
        AudioFormat fmt = new AudioFormat.Builder()
            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
            .setSampleRate(sampleRate)
            .setChannelMask(chMask)
            .build();

        return buildAudioMix(mixingRule, fmt, ROUTE_FLAG_LOOP_BACK);
    }

    private static Object buildAudioMix(Object mixingRule, AudioFormat fmt, int routeFlags) throws Exception {
        Class<?> ruleCls = Class.forName("android.media.audiopolicy.AudioMixingRule");
        Class<?> mixBuilderCls = Class.forName("android.media.audiopolicy.AudioMix$Builder");
        Constructor<?> mbCtor = mixBuilderCls.getConstructor(ruleCls);
        Object mb = mbCtor.newInstance(mixingRule);
        mixBuilderCls.getMethod("setFormat", AudioFormat.class).invoke(mb, fmt);
        mixBuilderCls.getMethod("setRouteFlags", int.class).invoke(mb, routeFlags);
        return mixBuilderCls.getMethod("build").invoke(mb);
    }

    private static int registerAudioPolicy(Context ctx, Object policy) throws Exception {
        Class<?> policyCls = Class.forName("android.media.audiopolicy.AudioPolicy");
        // Prefer static hidden registerAudioPolicyStatic verified on Android 17 (API 37).
        try {
            Method regStatic = AudioManager.class.getDeclaredMethod("registerAudioPolicyStatic", policyCls);
            regStatic.setAccessible(true);
            Object res = regStatic.invoke(null, policy);
            if (res instanceof Integer) {
                return (Integer) res;
            }
        } catch (NoSuchMethodException ignored) {}

        AudioManager am = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
        if (am == null) {
            throw new IllegalStateException("AudioManager unavailable");
        }
        Method regInst = AudioManager.class.getDeclaredMethod("registerAudioPolicy", policyCls);
        regInst.setAccessible(true);
        Object res = regInst.invoke(am, policy);
        return (res instanceof Integer) ? (Integer) res : -1;
    }

    private static void unregisterAudioPolicy(Context ctx, Object policy) {
        try {
            Class<?> policyCls = Class.forName("android.media.audiopolicy.AudioPolicy");
            try {
                Method unregStatic = AudioManager.class
                    .getDeclaredMethod("unregisterAudioPolicyAsyncStatic", policyCls);
                unregStatic.setAccessible(true);
                unregStatic.invoke(null, policy);
                return;
            } catch (Throwable ignored) {}

            if (ctx != null) {
                AudioManager am = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
                if (am != null) {
                    try {
                        Method unregAsync = AudioManager.class
                            .getDeclaredMethod("unregisterAudioPolicyAsync", policyCls);
                        unregAsync.setAccessible(true);
                        unregAsync.invoke(am, policy);
                        return;
                    } catch (Throwable ignored) {}
                    try {
                        Method unregSync = AudioManager.class
                            .getDeclaredMethod("unregisterAudioPolicy", policyCls);
                        unregSync.setAccessible(true);
                        unregSync.invoke(am, policy);
                    } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
    }

    private static int resolveMixRoleInjector() {
        try {
            Class<?> ruleCls = Class.forName("android.media.audiopolicy.AudioMixingRule");
            Field f = ruleCls.getDeclaredField("MIX_ROLE_INJECTOR");
            f.setAccessible(true);
            return f.getInt(null);
        } catch (Throwable ignored) {
            return 1;
        }
    }

    private static void tryInvoke(Class<?> cls, Object target, String name, Class<?>[] paramTypes, Object... args) {
        try {
            Method m = cls.getMethod(name, paramTypes);
            m.invoke(target, args);
        } catch (Throwable ignored) {}
    }

    private static void joinThread(Thread t, long timeoutMs) {
        if (t == null || t == Thread.currentThread()) return;
        t.interrupt();
        try {
            t.join(timeoutMs);
        } catch (InterruptedException ignored) {}
    }

    private static void closeQuietly(LocalSocket sock) {
        if (sock == null) return;
        try { sock.close(); } catch (Throwable ignored) {}
    }

    /**
     * Strips Android MediaCodec's {@code AOPUSHDR} 16-byte wrapper to expose clean raw
     * {@code OpusHead} bytes for WebCodecs {@code AudioDecoder} and ISO-BMFF {@code dOps} muxing.
     */
    private static byte[] extractOpusHeadFromCsd(ByteBuffer buf) {
        ByteBuffer dup = buf.duplicate().order(ByteOrder.nativeOrder());
        if (dup.remaining() >= 16) {
            byte[] tag = new byte[8];
            dup.get(tag);
            if (Arrays.equals(tag, new byte[] { 'A', 'O', 'P', 'U', 'S', 'H', 'D', 'R' })) {
                long len = dup.getLong();
                if (len > 0 && len <= dup.remaining() && len < 4096) {
                    byte[] head = new byte[(int) len];
                    dup.get(head);
                    return head;
                }
            }
        }
        return sliceToBytes(buf);
    }

    private static byte[] sliceToBytes(ByteBuffer buf) {
        ByteBuffer dup = buf.duplicate();
        byte[] out = new byte[dup.remaining()];
        dup.get(out);
        return out;
    }

    private static void writePma2Packet(
        OutputStream out,
        byte flags,
        byte codecId,
        int channels,
        long ptsUs,
        byte[] payload
    ) throws IOException {
        byte[] hdr = new byte[20];
        hdr[0] = 'P';
        hdr[1] = 'M';
        hdr[2] = 'A';
        hdr[3] = '2';
        hdr[4] = flags;
        hdr[5] = codecId;
        hdr[6] = (byte) (channels & 0xFF);
        hdr[7] = 0;
        hdr[8]  = (byte) ((ptsUs >>> 56) & 0xFF);
        hdr[9]  = (byte) ((ptsUs >>> 48) & 0xFF);
        hdr[10] = (byte) ((ptsUs >>> 40) & 0xFF);
        hdr[11] = (byte) ((ptsUs >>> 32) & 0xFF);
        hdr[12] = (byte) ((ptsUs >>> 24) & 0xFF);
        hdr[13] = (byte) ((ptsUs >>> 16) & 0xFF);
        hdr[14] = (byte) ((ptsUs >>> 8) & 0xFF);
        hdr[15] = (byte) (ptsUs & 0xFF);
        int len = payload.length;
        hdr[16] = (byte) ((len >>> 24) & 0xFF);
        hdr[17] = (byte) ((len >>> 16) & 0xFF);
        hdr[18] = (byte) ((len >>> 8) & 0xFF);
        hdr[19] = (byte) (len & 0xFF);
        out.write(hdr);
        if (len > 0) {
            out.write(payload);
        }
        out.flush();
    }

    /**
     * Fallback {@link AudioRecord} capture for Android 11–12 (API 30–32) using {@code REMOTE_SUBMIX}
     * (source=8), with automatic Vivo/OEM {@code AudioRecord(0L)} constructor bypass if the ROM's
     * modified public {@code AudioRecord.Builder} throws on {@code ShellContext}.
     */
    @SuppressWarnings("MissingPermission")
    private static AudioRecord createDirectFallbackAudioRecord(
        Context ctx,
        int sampleRate,
        int channels
    ) throws Exception {
        int chMask = (channels == 2) ? AudioFormat.CHANNEL_IN_STEREO : AudioFormat.CHANNEL_IN_MONO;
        int minBuf = AudioRecord.getMinBufferSize(sampleRate, chMask, AudioFormat.ENCODING_PCM_16BIT);
        int bufBytes = Math.max(4096, minBuf * 4);
        int source = MediaRecorder.AudioSource.REMOTE_SUBMIX;

        try {
            AudioFormat fmt = new AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(chMask)
                .build();
            AudioRecord.Builder b = new AudioRecord.Builder()
                .setAudioSource(source)
                .setAudioFormat(fmt)
                .setBufferSizeInBytes(bufBytes);
            if (Build.VERSION.SDK_INT >= 31 && ctx != null) {
                b.setContext(ctx);
            }
            AudioRecord rec = b.build();
            if (rec.getState() == AudioRecord.STATE_INITIALIZED) {
                return rec;
            }
            rec.release();
        } catch (Throwable ignored) {}

        // Vivo / third-party ROM fallback: bypass modified AudioRecord constructor via AudioRecord(0L).
        return createVivoAudioRecordFallback(ctx, source, sampleRate, chMask, channels, bufBytes);
    }

    private static AudioRecord createVivoAudioRecordFallback(
        Context ctx,
        int source,
        int sampleRate,
        int chMask,
        int channels,
        int bufBytes
    ) throws Exception {
        Constructor<AudioRecord> ctor = AudioRecord.class.getDeclaredConstructor(long.class);
        ctor.setAccessible(true);
        AudioRecord rec = ctor.newInstance(0L);

        Field stateField = AudioRecord.class.getDeclaredField("mRecordingState");
        stateField.setAccessible(true);
        stateField.setInt(rec, AudioRecord.RECORDSTATE_STOPPED);

        Looper looper = Looper.myLooper();
        if (looper == null) looper = Looper.getMainLooper();
        Field looperField = AudioRecord.class.getDeclaredField("mInitializationLooper");
        looperField.setAccessible(true);
        looperField.set(rec, looper);

        AudioAttributes.Builder ab = new AudioAttributes.Builder();
        Method setPreset = AudioAttributes.Builder.class.getDeclaredMethod("setInternalCapturePreset", int.class);
        setPreset.setAccessible(true);
        setPreset.invoke(ab, source);
        AudioAttributes attrs = ab.build();

        Field attrField = AudioRecord.class.getDeclaredField("mAudioAttributes");
        attrField.setAccessible(true);
        attrField.set(rec, attrs);

        Method paramCheck = AudioRecord.class.getDeclaredMethod("audioParamCheck", int.class, int.class, int.class);
        paramCheck.setAccessible(true);
        paramCheck.invoke(rec, source, sampleRate, AudioFormat.ENCODING_PCM_16BIT);

        Field chCountField = AudioRecord.class.getDeclaredField("mChannelCount");
        chCountField.setAccessible(true);
        chCountField.setInt(rec, channels);

        Field chMaskField = AudioRecord.class.getDeclaredField("mChannelMask");
        chMaskField.setAccessible(true);
        chMaskField.setInt(rec, chMask);

        Method bufCheck = AudioRecord.class.getDeclaredMethod("audioBuffSizeCheck", int.class);
        bufCheck.setAccessible(true);
        bufCheck.invoke(rec, bufBytes);

        int[] srArr = new int[] { sampleRate };
        int[] sessArr = new int[] { AudioManager.AUDIO_SESSION_ID_GENERATE };
        int initRc;
        if (Build.VERSION.SDK_INT < 31) {
            Method nativeSetup = AudioRecord.class.getDeclaredMethod(
                "native_setup",
                Object.class, Object.class, int[].class, int.class, int.class, int.class,
                int.class, int[].class, String.class, long.class
            );
            nativeSetup.setAccessible(true);
            initRc = (Integer) nativeSetup.invoke(
                rec, new WeakReference<>(rec), attrs, srArr, chMask, 0,
                AudioFormat.ENCODING_PCM_16BIT, bufBytes, sessArr, ShellContext.SHELL_PACKAGE, 0L
            );
        } else {
            AttributionSource attrSrc = ctx.getAttributionSource();
            Method scopedMethod = AttributionSource.class.getDeclaredMethod("asScopedParcelState");
            scopedMethod.setAccessible(true);
            try (AutoCloseable scoped = (AutoCloseable) scopedMethod.invoke(attrSrc)) {
                Parcel p = (Parcel) scoped.getClass().getDeclaredMethod("getParcel").invoke(scoped);
                Method nativeSetup = AudioRecord.class.getDeclaredMethod(
                    "native_setup",
                    Object.class, Object.class, int[].class, int.class, int.class, int.class,
                    int.class, int[].class, Parcel.class, long.class, int.class
                );
                nativeSetup.setAccessible(true);
                initRc = (Integer) nativeSetup.invoke(
                    rec, new WeakReference<>(rec), attrs, srArr, chMask, 0,
                    AudioFormat.ENCODING_PCM_16BIT, bufBytes, sessArr, p, 0L, 0
                );
            }
        }
        if (initRc != AudioRecord.SUCCESS) {
            throw new IllegalStateException("Vivo AudioRecord(0L) native_setup failed rc=" + initRc);
        }
        Field mState = AudioRecord.class.getDeclaredField("mState");
        mState.setAccessible(true);
        mState.setInt(rec, AudioRecord.STATE_INITIALIZED);
        return rec;
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }
}
