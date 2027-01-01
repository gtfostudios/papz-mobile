package com.gtfostudios.papzhelper;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.media.AudioFormat;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.speech.RecognitionListener;
import android.speech.RecognitionService;
import android.speech.RecognitionSupport;
import android.speech.RecognitionSupportCallback;
import android.speech.RecognizerIntent;
import android.speech.SpeechRecognizer;
import android.speech.tts.TextToSpeech;
import android.speech.tts.UtteranceProgressListener;
import android.speech.tts.Voice;
import android.system.Os;
import android.system.OsConstants;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 100% Public-SDK Android on-device TTS and STT bridge for {@code papz-helper.dex} running
 * under {@code app_process} ({@code com.android.shell}, uid 2000).
 *
 * <p>Avoids {@code Settings.Secure} / {@code ContentResolver} lookups (which throw
 * {@code SecurityException} in {@code app_process} due to missing {@code ProcessRecord}) by
 * discovering engines via {@link PackageManager#queryIntentServices} and passing explicit
 * package / {@link ComponentName} handles to {@link TextToSpeech} and {@link SpeechRecognizer}.
 */
final class NativeSpeechBridge {
    private static final String PREFERRED_TTS_PKG = "com.google.android.tts";
    private static final String PREFERRED_STT_PKG = "com.google.android.as";
    private static final String FALLBACK_STT_PKG = "com.google.android.tts";

    private static final int MAX_TTS_TEXT_CHARS = 4000;
    static final int MAX_STT_PCM_BYTES = 8 * 1024 * 1024;
    private static final int PIPE_WRITE_CHUNK_BYTES = 4096;
    private static final int TRAILING_SILENCE_MS = 400;

    private static final long TTS_INIT_TIMEOUT_SECS = 10L;
    private static final long TTS_SYNTH_TIMEOUT_SECS = 15L;
    private static final long STT_SUPPORT_TIMEOUT_SECS = 5L;
    private static final long STT_TRANSCRIBE_TIMEOUT_SECS = 15L;

    private static final Object TTS_LOCK = new Object();
    private static final Object STT_LOCK = new Object();
    private static final AtomicLong UTTERANCE_SEQ = new AtomicLong(1L);

    private static TextToSpeech cachedTts;
    private static String cachedTtsEngine;

    private NativeSpeechBridge() {}

    /**
     * Releases cached TTS engine resources cleanly on daemon exit.
     */
    static void shutdown() {
        synchronized (TTS_LOCK) {
            if (cachedTts != null) {
                try {
                    cachedTts.shutdown();
                } catch (Throwable ignored) {}
                cachedTts = null;
                cachedTtsEngine = null;
            }
        }
    }

    // -------------------------------------------------------------------------
    // On-Device TTS (Cached Engine + Zero-Disk memfd_create WAV Synthesis)
    // -------------------------------------------------------------------------

    /**
     * Lists offline TTS voices, optionally filtered by case-insensitive locale prefix.
     *
     * <p>Reply format:
     * <pre>
     *   OK &lt;engine_pkg&gt;
     *   name|locale|quality|latency
     * </pre>
     */
    static String listTtsVoices(Context ctx, String langPrefix) throws Exception {
        if (ctx == null) {
            throw new IllegalStateException("ShellContext unavailable for native TTS");
        }
        String normFilter = normalizeOptionalLangPrefix(langPrefix);
        synchronized (TTS_LOCK) {
            TextToSpeech tts = ensureTtsLocked(ctx);
            String engine = cachedTtsEngine;
            Set<Voice> voices = tts.getVoices();
            List<Voice> filtered = new ArrayList<>();
            if (voices != null) {
                for (Voice v : voices) {
                    if (v == null || v.isNetworkConnectionRequired()) continue;
                    String tag = formatLocaleTag(v.getLocale());
                    if (!normFilter.isEmpty() && !matchesLangPrefix(tag, normFilter)) {
                        continue;
                    }
                    filtered.add(v);
                }
            }
            Collections.sort(filtered, new Comparator<Voice>() {
                @Override
                public int compare(Voice a, Voice b) {
                    int q = Integer.compare(b.getQuality(), a.getQuality());
                    if (q != 0) return q;
                    int l = Integer.compare(a.getLatency(), b.getLatency());
                    if (l != 0) return l;
                    String na = a.getName() != null ? a.getName() : "";
                    String nb = b.getName() != null ? b.getName() : "";
                    return na.compareTo(nb);
                }
            });

            StringBuilder sb = new StringBuilder(256 + filtered.size() * 48);
            sb.append("OK ").append(engine).append('\n');
            for (Voice v : filtered) {
                String name = sanitizePipeField(v.getName());
                String loc = sanitizePipeField(formatLocaleTag(v.getLocale()));
                sb.append(name).append('|')
                    .append(loc).append('|')
                    .append(v.getQuality()).append('|')
                    .append(v.getLatency()).append('\n');
            }
            return sb.toString();
        }
    }

    /**
     * Synthesizes UTF-8 text to a complete WAV byte payload using zero-disk {@code memfd_create}
     * (API 30+) with automatic temp-file fallback on API 26-29.
     *
     * <p>Reply payload: {@code OK <engine_pkg> <sample_rate> <channels> <elapsed_ms> <byte_len>\n<wav_bytes>}
     */
    static byte[] synthesizeTtsWav(
        Context ctx,
        String langArg,
        String voiceArg,
        int rateX100,
        int pitchX100,
        String textBase64
    ) throws Exception {
        if (ctx == null) {
            throw new IllegalStateException("ShellContext unavailable for native TTS");
        }
        if (textBase64 == null || textBase64.isEmpty()) {
            throw new IllegalArgumentException("TTS_SYNTH text must not be empty");
        }
        String text = new String(Base64.decode(textBase64, Base64.DEFAULT), StandardCharsets.UTF_8);
        if (text.trim().isEmpty()) {
            throw new IllegalArgumentException("TTS_SYNTH decoded text must not be empty");
        }
        if (text.length() > MAX_TTS_TEXT_CHARS) {
            throw new IllegalArgumentException(
                "TTS_SYNTH text exceeds max length of " + MAX_TTS_TEXT_CHARS + " chars (got " + text.length() + ")"
            );
        }

        String lang = (langArg == null || langArg.isEmpty() || "-".equals(langArg))
            ? "en-US"
            : langArg.replace('_', '-');
        String requestedVoice = (voiceArg == null || voiceArg.isEmpty() || "-".equals(voiceArg))
            ? null
            : voiceArg;
        float rate = clampFloat(rateX100 / 100.0f, 0.25f, 4.0f);
        float pitch = clampFloat(pitchX100 / 100.0f, 0.25f, 4.0f);

        synchronized (TTS_LOCK) {
            long startNs = System.nanoTime();
            TextToSpeech tts = ensureTtsLocked(ctx);
            String engine = cachedTtsEngine;

            // 1. Select requested voice or highest-quality offline voice matching lang.
            selectVoiceLocked(tts, lang, requestedVoice);
            tts.setSpeechRate(rate);
            tts.setPitch(pitch);

            // 2. Synthesize to in-memory memfd (API 30+) or temp file fallback.
            String utteranceId = "papz-tts-" + UTTERANCE_SEQ.getAndIncrement();
            byte[] wavBytes = synthesizeToWavBytesLocked(ctx, tts, text, utteranceId);

            // 3. Parse sample rate & channels from WAV RIFF/fmt header.
            int[] wavFmt = parseWavHeader(wavBytes);
            int sampleRate = wavFmt[0];
            int channels = wavFmt[1];
            long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);

            String header = "OK " + engine + " " + sampleRate + " " + channels + " "
                + elapsedMs + " " + wavBytes.length + "\n";
            byte[] hdrBytes = header.getBytes(StandardCharsets.UTF_8);
            byte[] out = new byte[hdrBytes.length + wavBytes.length];
            System.arraycopy(hdrBytes, 0, out, 0, hdrBytes.length);
            System.arraycopy(wavBytes, 0, out, hdrBytes.length, wavBytes.length);
            return out;
        }
    }

    private static TextToSpeech ensureTtsLocked(Context ctx) throws Exception {
        if (cachedTts != null) {
            return cachedTts;
        }
        String enginePkg = discoverTtsEngine(ctx);
        CountDownLatch initLatch = new CountDownLatch(1);
        AtomicInteger initStatus = new AtomicInteger(TextToSpeech.ERROR);

        TextToSpeech tts = new TextToSpeech(ctx, status -> {
            initStatus.set(status);
            initLatch.countDown();
        }, enginePkg);

        boolean finished = initLatch.await(TTS_INIT_TIMEOUT_SECS, TimeUnit.SECONDS);
        if (!finished || initStatus.get() != TextToSpeech.SUCCESS) {
            try { tts.shutdown(); } catch (Throwable ignored) {}
            throw new IllegalStateException(
                "TextToSpeech init failed for engine " + enginePkg
                    + (finished ? " (status=" + initStatus.get() + ")" : " (timeout after " + TTS_INIT_TIMEOUT_SECS + "s)")
            );
        }
        cachedTts = tts;
        cachedTtsEngine = enginePkg;
        return tts;
    }

    private static String discoverTtsEngine(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        Intent query = new Intent(TextToSpeech.Engine.INTENT_ACTION_TTS_SERVICE);
        List<ResolveInfo> services = pm.queryIntentServices(query, 0);
        if (services == null || services.isEmpty()) {
            throw new IllegalStateException("no Android TTS_SERVICE engine found via PackageManager");
        }
        String selected = null;
        for (ResolveInfo ri : services) {
            if (ri == null || ri.serviceInfo == null || ri.serviceInfo.packageName == null) continue;
            if (selected == null) {
                selected = ri.serviceInfo.packageName;
            }
            if (PREFERRED_TTS_PKG.equals(ri.serviceInfo.packageName)) {
                return PREFERRED_TTS_PKG;
            }
        }
        if (selected == null) {
            throw new IllegalStateException("no valid TTS_SERVICE package found");
        }
        return selected;
    }

    private static void selectVoiceLocked(TextToSpeech tts, String lang, String requestedVoice) {
        Set<Voice> voices = tts.getVoices();
        if (requestedVoice != null) {
            Voice exact = null;
            if (voices != null) {
                for (Voice v : voices) {
                    if (v != null && requestedVoice.equals(v.getName())) {
                        exact = v;
                        break;
                    }
                }
            }
            if (exact == null) {
                throw new IllegalArgumentException("requested TTS voice not found: " + requestedVoice);
            }
            int rc = tts.setVoice(exact);
            if (rc != TextToSpeech.SUCCESS) {
                throw new IllegalStateException("TextToSpeech.setVoice failed for " + requestedVoice + " (rc=" + rc + ")");
            }
            return;
        }

        // Select best offline voice matching lang: exact locale tag match first, then language prefix.
        Voice bestExact = null;
        Voice bestPrefix = null;
        String targetLower = lang.toLowerCase(Locale.ROOT);
        if (voices != null) {
            for (Voice v : voices) {
                if (v == null || v.isNetworkConnectionRequired()) continue;
                String tag = formatLocaleTag(v.getLocale()).toLowerCase(Locale.ROOT);
                if (tag.equals(targetLower)) {
                    bestExact = pickBetterVoice(bestExact, v);
                } else if (matchesLangPrefix(tag, targetLower)) {
                    bestPrefix = pickBetterVoice(bestPrefix, v);
                }
            }
        }
        Voice chosen = bestExact != null ? bestExact : bestPrefix;
        if (chosen != null) {
            tts.setVoice(chosen);
        } else {
            tts.setLanguage(Locale.forLanguageTag(lang));
        }
    }

    private static Voice pickBetterVoice(Voice current, Voice candidate) {
        if (current == null) return candidate;
        int q = Integer.compare(candidate.getQuality(), current.getQuality());
        if (q != 0) return q > 0 ? candidate : current;
        int l = Integer.compare(candidate.getLatency(), current.getLatency());
        if (l != 0) return l < 0 ? candidate : current;
        boolean candLocal = candidate.getName() != null && candidate.getName().contains("local");
        boolean curLocal = current.getName() != null && current.getName().contains("local");
        if (candLocal != curLocal) return candLocal ? candidate : current;
        String na = candidate.getName() != null ? candidate.getName() : "";
        String nb = current.getName() != null ? current.getName() : "";
        return na.compareTo(nb) < 0 ? candidate : current;
    }

    private static byte[] synthesizeToWavBytesLocked(
        Context ctx,
        TextToSpeech tts,
        String text,
        String utteranceId
    ) throws Exception {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                return Api30TtsHelper.synthesizeWithMemfd(tts, text, utteranceId);
            } catch (LinkageError | UnsupportedOperationException ignored) {
                // Fall through to temp-file synthesis on older/restricted kernels.
            }
        }
        return synthesizeWithTempFile(ctx, tts, text, utteranceId);
    }

    /**
     * API 30+ zero-disk WAV synthesis using seekable {@code Os.memfd_create} + {@code synthesizeToFile(PFD)}.
     */
    private static final class Api30TtsHelper {
        static byte[] synthesizeWithMemfd(TextToSpeech tts, String text, String utteranceId) throws Exception {
            FileDescriptor rawFd = Os.memfd_create("papz-tts-wav", 0);
            ParcelFileDescriptor pfd = null;
            try {
                pfd = ParcelFileDescriptor.dup(rawFd);
            } finally {
                try { Os.close(rawFd); } catch (Throwable ignored) {}
            }

            try {
                CountDownLatch doneLatch = new CountDownLatch(1);
                AtomicInteger errorCode = new AtomicInteger(0);
                AtomicReference<Boolean> failed = new AtomicReference<>(Boolean.FALSE);

                tts.setOnUtteranceProgressListener(buildProgressListener(utteranceId, doneLatch, failed, errorCode));
                int rc = tts.synthesizeToFile(text, new Bundle(), pfd, utteranceId);
                if (rc != TextToSpeech.SUCCESS) {
                    throw new IllegalStateException("synthesizeToFile(PFD) enqueue failed (rc=" + rc + ")");
                }
                waitForSynthesis(doneLatch, failed, errorCode);

                // Seek back to start after TextToSpeechService patches RIFF/WAVE header sizes.
                Os.lseek(pfd.getFileDescriptor(), 0, OsConstants.SEEK_SET);
                return readAllBytes(pfd.getFileDescriptor());
            } finally {
                tts.setOnUtteranceProgressListener(null);
                if (pfd != null) {
                    try { pfd.close(); } catch (Throwable ignored) {}
                }
            }
        }
    }

    private static byte[] synthesizeWithTempFile(
        Context ctx,
        TextToSpeech tts,
        String text,
        String utteranceId
    ) throws Exception {
        File tmpDir = new File("/data/local/tmp");
        if (!tmpDir.isDirectory() || !tmpDir.canWrite()) {
            tmpDir = ctx.getCacheDir();
        }
        File tmpFile = File.createTempFile("papz-tts-", ".wav", tmpDir);
        try {
            CountDownLatch doneLatch = new CountDownLatch(1);
            AtomicInteger errorCode = new AtomicInteger(0);
            AtomicReference<Boolean> failed = new AtomicReference<>(Boolean.FALSE);

            tts.setOnUtteranceProgressListener(buildProgressListener(utteranceId, doneLatch, failed, errorCode));
            int rc = tts.synthesizeToFile(text, new Bundle(), tmpFile, utteranceId);
            if (rc != TextToSpeech.SUCCESS) {
                throw new IllegalStateException("synthesizeToFile(File) enqueue failed (rc=" + rc + ")");
            }
            waitForSynthesis(doneLatch, failed, errorCode);

            try (FileInputStream fis = new FileInputStream(tmpFile)) {
                return readAllStream(fis);
            }
        } finally {
            tts.setOnUtteranceProgressListener(null);
            //noinspection ResultOfMethodCallIgnored
            tmpFile.delete();
        }
    }

    private static UtteranceProgressListener buildProgressListener(
        final String targetId,
        final CountDownLatch doneLatch,
        final AtomicReference<Boolean> failed,
        final AtomicInteger errorCode
    ) {
        return new UtteranceProgressListener() {
            @Override
            public void onStart(String utteranceId) {}

            @Override
            public void onDone(String utteranceId) {
                if (targetId.equals(utteranceId)) {
                    doneLatch.countDown();
                }
            }

            @Override
            @SuppressWarnings("deprecation")
            public void onError(String utteranceId) {
                if (targetId.equals(utteranceId)) {
                    failed.set(Boolean.TRUE);
                    errorCode.set(TextToSpeech.ERROR);
                    doneLatch.countDown();
                }
            }

            @Override
            public void onError(String utteranceId, int code) {
                if (targetId.equals(utteranceId)) {
                    failed.set(Boolean.TRUE);
                    errorCode.set(code);
                    doneLatch.countDown();
                }
            }
        };
    }

    private static void waitForSynthesis(
        CountDownLatch doneLatch,
        AtomicReference<Boolean> failed,
        AtomicInteger errorCode
    ) throws Exception {
        boolean finished = doneLatch.await(TTS_SYNTH_TIMEOUT_SECS, TimeUnit.SECONDS);
        if (!finished) {
            throw new IllegalStateException("TTS synthesis timed out after " + TTS_SYNTH_TIMEOUT_SECS + "s");
        }
        if (Boolean.TRUE.equals(failed.get())) {
            throw new IllegalStateException("TTS synthesis failed (errorCode=" + errorCode.get() + ")");
        }
    }

    /**
     * Parses RIFF/WAVE header and locates the {@code fmt } chunk for {@code [sampleRate, channels]}.
     */
    private static int[] parseWavHeader(byte[] wav) {
        if (wav == null || wav.length < 44
            || wav[0] != 'R' || wav[1] != 'I' || wav[2] != 'F' || wav[3] != 'F'
            || wav[8] != 'W' || wav[9] != 'A' || wav[10] != 'V' || wav[11] != 'E') {
            throw new IllegalStateException("TTS produced invalid WAV payload (" + (wav == null ? 0 : wav.length) + " bytes)");
        }
        int pos = 12;
        while (pos + 8 <= wav.length) {
            int chunkSize = readLe32(wav, pos + 4);
            if (chunkSize < 0) break;
            if (wav[pos] == 'f' && wav[pos + 1] == 'm' && wav[pos + 2] == 't' && wav[pos + 3] == ' ') {
                if (pos + 8 + 16 > wav.length || chunkSize < 16) {
                    throw new IllegalStateException("WAV fmt chunk truncated");
                }
                int channels = readLe16(wav, pos + 10);
                int sampleRate = readLe32(wav, pos + 12);
                return new int[] { sampleRate, channels };
            }
            int next = pos + 8 + chunkSize + (chunkSize & 1);
            if (next <= pos) break;
            pos = next;
        }
        throw new IllegalStateException("WAV payload missing fmt chunk");
    }

    private static int readLe16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int readLe32(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    // -------------------------------------------------------------------------
    // On-Device STT (Public SDK RecognitionService + Pipe + EXTRA_SEGMENTED_SESSION)
    // -------------------------------------------------------------------------

    /**
     * Queries installed and supported on-device speech recognition languages (API 33+).
     *
     * <p>Reply format: {@code OK engine=<pkg>/<cls> installed=<comma_separated_langs> supported_count=<n>}
     */
    static String querySttLanguages(Context ctx) throws Exception {
        if (ctx == null) {
            throw new IllegalStateException("ShellContext unavailable for native STT");
        }
        synchronized (STT_LOCK) {
            ComponentName component = discoverRecognitionService(ctx);
            String engineStr = component.getPackageName() + "/" + component.getClassName();
            if (Build.VERSION.SDK_INT < 33) {
                return "OK engine=" + engineStr + " installed= supported_count=0";
            }
            return Api33SttHelper.checkSupport(ctx, component, engineStr);
        }
    }

    /**
     * Result container for {@link #transcribeSttPcm} so callers can distinguish clean transcripts
     * from engine-reported recognition errors.
     */
    static final class SttResponse {
        final boolean ok;
        final String line;

        SttResponse(boolean ok, String line) {
            this.ok = ok;
            this.line = line;
        }
    }

    /**
     * Transcribes 16-bit LE mono PCM audio on-device via {@link SpeechRecognizer} +
     * {@code EXTRA_AUDIO_SOURCE} pipe + {@code EXTRA_SEGMENTED_SESSION}.
     *
     * <p>Success reply: {@code OK <pkg> <elapsed_ms> <base64_utf8_transcript>\n}
     * <p>Error reply: {@code ERR <msg>\n}
     */
    static SttResponse transcribeSttPcm(
        Context ctx,
        String langArg,
        int sampleRate,
        byte[] pcmBytes
    ) throws Exception {
        if (ctx == null) {
            return new SttResponse(false, "ERR ShellContext unavailable for native STT\n");
        }
        if (Build.VERSION.SDK_INT < 33) {
            return new SttResponse(
                false,
                "ERR native STT EXTRA_AUDIO_SOURCE requires Android 13+ (API 33), current API=" + Build.VERSION.SDK_INT + "\n"
            );
        }
        if (pcmBytes == null || pcmBytes.length == 0) {
            return new SttResponse(false, "ERR STT_TRANSCRIBE PCM payload is empty\n");
        }
        if (pcmBytes.length > MAX_STT_PCM_BYTES) {
            return new SttResponse(false, "ERR STT_TRANSCRIBE PCM exceeds 8 MiB cap\n");
        }
        if (sampleRate < 8000 || sampleRate > 48000) {
            return new SttResponse(false, "ERR STT_TRANSCRIBE sample_rate out of range (8000..48000)\n");
        }

        String lang = (langArg == null || langArg.isEmpty() || "-".equals(langArg))
            ? "en-US"
            : langArg.replace('_', '-');

        synchronized (STT_LOCK) {
            ComponentName component = discoverRecognitionService(ctx);
            return Api33SttHelper.transcribe(ctx, component, lang, sampleRate, pcmBytes);
        }
    }

    private static ComponentName discoverRecognitionService(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        Intent query = new Intent(RecognitionService.SERVICE_INTERFACE);
        List<ResolveInfo> services = pm.queryIntentServices(query, 0);
        if (services == null || services.isEmpty()) {
            throw new IllegalStateException("no Android RecognitionService found via PackageManager");
        }

        ComponentName fallbackTts = null;
        ComponentName first = null;
        for (ResolveInfo ri : services) {
            if (ri == null || ri.serviceInfo == null) continue;
            String pkg = ri.serviceInfo.packageName;
            String cls = ri.serviceInfo.name;
            if (pkg == null || cls == null) continue;
            ComponentName cn = new ComponentName(pkg, cls);
            if (PREFERRED_STT_PKG.equals(pkg)) {
                return cn;
            }
            if (fallbackTts == null && FALLBACK_STT_PKG.equals(pkg)) {
                fallbackTts = cn;
            }
            if (first == null) {
                first = cn;
            }
        }
        if (fallbackTts != null) return fallbackTts;
        if (first != null) return first;
        throw new IllegalStateException("no valid RecognitionService component found");
    }

    /**
     * API 33+ {@link SpeechRecognizer} operations isolated so API 26-32 ART verifier never loads
     * {@link RecognitionSupport} / {@link RecognitionSupportCallback} classes prematurely.
     */
    private static final class Api33SttHelper {
        static String checkSupport(Context ctx, ComponentName component, String engineStr) throws Exception {
            // Retry once on transient cold ERROR_CANNOT_CHECK_SUPPORT (14) seen on GoogleTTSRecognitionService.
            int attempts = 2;
            Exception lastErr = null;
            for (int attempt = 0; attempt < attempts; attempt++) {
                SpeechRecognizer sr = callOnMainSync(() -> SpeechRecognizer.createSpeechRecognizer(ctx, component));
                if (sr == null) {
                    throw new IllegalStateException("createSpeechRecognizer returned null for " + engineStr);
                }
                try {
                    CountDownLatch latch = new CountDownLatch(1);
                    AtomicReference<RecognitionSupport> supportRef = new AtomicReference<>();
                    AtomicInteger errRef = new AtomicInteger(0);

                    Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
                    intent.putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true);

                    runOnMainSync(() -> sr.checkRecognitionSupport(intent, Runnable::run, new RecognitionSupportCallback() {
                        @Override
                        public void onSupportResult(RecognitionSupport recognitionSupport) {
                            supportRef.set(recognitionSupport);
                            latch.countDown();
                        }

                        @Override
                        public void onError(int error) {
                            errRef.set(error);
                            latch.countDown();
                        }
                    }));

                    boolean finished = latch.await(STT_SUPPORT_TIMEOUT_SECS, TimeUnit.SECONDS);
                    if (!finished) {
                        lastErr = new IllegalStateException("checkRecognitionSupport timed out after " + STT_SUPPORT_TIMEOUT_SECS + "s");
                        break;
                    }
                    RecognitionSupport sup = supportRef.get();
                    if (sup != null) {
                        List<String> installed = sup.getInstalledOnDeviceLanguages();
                        List<String> supported = sup.getSupportedOnDeviceLanguages();
                        StringBuilder joined = new StringBuilder();
                        if (installed != null) {
                            for (String lang : installed) {
                                if (lang == null || lang.trim().isEmpty()) continue;
                                if (joined.length() > 0) joined.append(',');
                                joined.append(lang.trim().replace(' ', '_'));
                            }
                        }
                        int supportedCount = supported != null ? supported.size() : 0;
                        return "OK engine=" + engineStr + " installed=" + joined + " supported_count=" + supportedCount;
                    }
                    int err = errRef.get();
                    lastErr = new IllegalStateException(
                        "checkRecognitionSupport failed (error=" + err + " " + sttErrorName(err) + ")"
                    );
                    if (err != SpeechRecognizer.ERROR_CANNOT_CHECK_SUPPORT || attempt + 1 >= attempts) {
                        break;
                    }
                } finally {
                    destroyRecognizerSafely(sr);
                }
            }
            throw lastErr != null ? lastErr : new IllegalStateException("checkRecognitionSupport failed");
        }

        static SttResponse transcribe(
            Context ctx,
            ComponentName component,
            String lang,
            int sampleRate,
            byte[] pcmBytes
        ) throws Exception {
            long startNs = System.nanoTime();
            ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
            ParcelFileDescriptor readPfd = pipe[0];
            ParcelFileDescriptor writePfd = pipe[1];
            SpeechRecognizer sr = null;
            Thread writerThread = null;

            try {
                // 1. Create SpeechRecognizer on Main Looper (checkIsCalledFromMainThread invariant).
                sr = callOnMainSync(() -> SpeechRecognizer.createSpeechRecognizer(ctx, component));
                if (sr == null) {
                    return new SttResponse(false, "ERR createSpeechRecognizer returned null\n");
                }

                // 2. Collect segmented results (primary on Android 13-17), with single-shot & partial fallbacks.
                final List<String> segments = Collections.synchronizedList(new ArrayList<>());
                final AtomicReference<String> singleShotResult = new AtomicReference<>("");
                final AtomicReference<String> lastPartial = new AtomicReference<>("");
                final AtomicInteger errorCode = new AtomicInteger(0);
                final CountDownLatch doneLatch = new CountDownLatch(1);

                final RecognitionListener listener = new RecognitionListener() {
                    @Override
                    public void onReadyForSpeech(Bundle params) {}

                    @Override
                    public void onBeginningOfSpeech() {}

                    @Override
                    public void onRmsChanged(float rmsdB) {}

                    @Override
                    public void onBufferReceived(byte[] buffer) {}

                    @Override
                    public void onEndOfSpeech() {}

                    @Override
                    public void onError(int error) {
                        errorCode.compareAndSet(0, error);
                        doneLatch.countDown();
                    }

                    @Override
                    public void onResults(Bundle results) {
                        String top = extractTopTranscript(results);
                        if (!top.isEmpty()) {
                            singleShotResult.set(top);
                        }
                        doneLatch.countDown();
                    }

                    @Override
                    public void onPartialResults(Bundle partialResults) {
                        String top = extractTopTranscript(partialResults);
                        if (!top.isEmpty()) {
                            lastPartial.set(top);
                        }
                    }

                    @Override
                    public void onSegmentResults(Bundle segmentResults) {
                        String top = extractTopTranscript(segmentResults);
                        if (!top.isEmpty()) {
                            segments.add(top);
                        }
                    }

                    @Override
                    public void onEndOfSegmentedSession() {
                        doneLatch.countDown();
                    }

                    @Override
                    public void onEvent(int eventType, Bundle params) {}
                };

                // 3. Build on-device EXTRA_AUDIO_SOURCE + EXTRA_SEGMENTED_SESSION RecognizerIntent.
                Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
                intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
                intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, lang);
                intent.putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true);
                intent.putExtra(RecognizerIntent.EXTRA_AUDIO_SOURCE, readPfd);
                intent.putExtra(RecognizerIntent.EXTRA_AUDIO_SOURCE_CHANNEL_COUNT, 1);
                intent.putExtra(RecognizerIntent.EXTRA_AUDIO_SOURCE_ENCODING, AudioFormat.ENCODING_PCM_16BIT);
                intent.putExtra(RecognizerIntent.EXTRA_AUDIO_SOURCE_SAMPLING_RATE, sampleRate);
                intent.putExtra(RecognizerIntent.EXTRA_SEGMENTED_SESSION, RecognizerIntent.EXTRA_AUDIO_SOURCE);
                intent.putExtra(RecognizerIntent.EXTRA_ENABLE_FORMATTING, RecognizerIntent.FORMATTING_OPTIMIZE_QUALITY);
                intent.putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true);

                final SpeechRecognizer recognizer = sr;
                runOnMainSync(() -> {
                    recognizer.setRecognitionListener(listener);
                    recognizer.startListening(intent);
                });

                // 4. Stream PCM + 400 ms trailing zero silence in 4096-byte chunks on a writer thread, then EOF.
                final ParcelFileDescriptor pipeWriter = writePfd;
                writePfd = null; // Ownership transferred to AutoCloseOutputStream in writerThread.
                int silenceBytes = ((sampleRate * 2 * TRAILING_SILENCE_MS) / 1000) & ~1;
                writerThread = new Thread(() -> {
                    try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(pipeWriter)) {
                        int off = 0;
                        while (off < pcmBytes.length) {
                            int n = Math.min(PIPE_WRITE_CHUNK_BYTES, pcmBytes.length - off);
                            os.write(pcmBytes, off, n);
                            off += n;
                        }
                        byte[] zeros = new byte[Math.min(PIPE_WRITE_CHUNK_BYTES, Math.max(2, silenceBytes))];
                        int rem = silenceBytes;
                        while (rem > 0) {
                            int n = Math.min(zeros.length, rem);
                            os.write(zeros, 0, n);
                            rem -= n;
                        }
                        os.flush();
                    } catch (IOException ignored) {
                        // Recognizer may close read end early after finishing or on error.
                    }
                }, "papz-stt-pipe-writer");
                writerThread.setDaemon(true);
                writerThread.start();

                // 5. Wait up to 15 seconds for segmented completion, single-shot result, or error.
                boolean completed = doneLatch.await(STT_TRANSCRIBE_TIMEOUT_SECS, TimeUnit.SECONDS);

                String transcript = assembleTranscript(segments, singleShotResult.get(), lastPartial.get());
                long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);

                if (transcript.isEmpty()) {
                    if (!completed) {
                        return new SttResponse(
                            false,
                            "ERR STT transcription timed out after " + STT_TRANSCRIBE_TIMEOUT_SECS + "s\n"
                        );
                    }
                    int err = errorCode.get();
                    if (err != 0) {
                        return new SttResponse(
                            false,
                            "ERR SpeechRecognizer error " + err + " (" + sttErrorName(err) + ")\n"
                        );
                    }
                }

                String b64 = transcript.isEmpty()
                    ? ""
                    : Base64.encodeToString(transcript.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
                return new SttResponse(
                    true,
                    "OK " + component.getPackageName() + " " + elapsedMs + " " + b64 + "\n"
                );
            } finally {
                // Close read end first so writer thread unblocks immediately if recognizer stalled.
                if (readPfd != null) {
                    try { readPfd.close(); } catch (Throwable ignored) {}
                }
                if (writePfd != null) {
                    try { writePfd.close(); } catch (Throwable ignored) {}
                }
                if (writerThread != null) {
                    try { writerThread.join(500L); } catch (InterruptedException ignored) {}
                }
                destroyRecognizerSafely(sr);
            }
        }
    }

    private static void destroyRecognizerSafely(SpeechRecognizer sr) {
        if (sr == null) return;
        try {
            runOnMainSync(() -> {
                try { sr.cancel(); } catch (Throwable ignored) {}
                try { sr.destroy(); } catch (Throwable ignored) {}
            });
        } catch (Throwable ignored) {}
    }

    private static String extractTopTranscript(Bundle bundle) {
        if (bundle == null) return "";
        ArrayList<String> matches = bundle.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION);
        if (matches == null || matches.isEmpty()) return "";
        String first = matches.get(0);
        return first != null ? first.trim() : "";
    }

    private static String assembleTranscript(List<String> segments, String singleShot, String partial) {
        synchronized (segments) {
            if (!segments.isEmpty()) {
                StringBuilder sb = new StringBuilder();
                for (String s : segments) {
                    if (s == null || s.isEmpty()) continue;
                    if (sb.length() > 0) sb.append(' ');
                    sb.append(s);
                }
                if (sb.length() > 0) return sb.toString();
            }
        }
        if (singleShot != null && !singleShot.isEmpty()) return singleShot;
        if (partial != null && !partial.isEmpty()) return partial;
        return "";
    }

    private static String sttErrorName(int error) {
        switch (error) {
            case SpeechRecognizer.ERROR_NETWORK_TIMEOUT: return "ERROR_NETWORK_TIMEOUT";
            case SpeechRecognizer.ERROR_NETWORK: return "ERROR_NETWORK";
            case SpeechRecognizer.ERROR_AUDIO: return "ERROR_AUDIO";
            case SpeechRecognizer.ERROR_SERVER: return "ERROR_SERVER";
            case SpeechRecognizer.ERROR_CLIENT: return "ERROR_CLIENT";
            case SpeechRecognizer.ERROR_SPEECH_TIMEOUT: return "ERROR_SPEECH_TIMEOUT";
            case SpeechRecognizer.ERROR_NO_MATCH: return "ERROR_NO_MATCH";
            case SpeechRecognizer.ERROR_RECOGNIZER_BUSY: return "ERROR_RECOGNIZER_BUSY";
            case SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS: return "ERROR_INSUFFICIENT_PERMISSIONS";
            case 10: return "ERROR_TOO_MANY_REQUESTS";
            case 11: return "ERROR_SERVER_DISCONNECTED";
            case 12: return "ERROR_LANGUAGE_NOT_SUPPORTED";
            case 13: return "ERROR_LANGUAGE_UNAVAILABLE";
            case 14: return "ERROR_CANNOT_CHECK_SUPPORT";
            case 15: return "ERROR_CANNOT_LISTEN_TO_DOWNLOAD_EVENTS";
            default: return "ERROR_" + error;
        }
    }

    // -------------------------------------------------------------------------
    // Main Looper Dispatch & Byte/String Helpers
    // -------------------------------------------------------------------------

    private static void runOnMainSync(Runnable task) throws Exception {
        callOnMainSync(() -> {
            task.run();
            return null;
        });
    }

    private static <T> T callOnMainSync(Callable<T> task) throws Exception {
        Looper mainLooper = Looper.getMainLooper();
        if (mainLooper == null) {
            throw new IllegalStateException("Main Looper is not prepared");
        }
        if (Looper.myLooper() == mainLooper) {
            return task.call();
        }
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<T> resultRef = new AtomicReference<>();
        AtomicReference<Throwable> errRef = new AtomicReference<>();
        Handler handler = new Handler(mainLooper);
        boolean posted = handler.post(() -> {
            try {
                resultRef.set(task.call());
            } catch (Throwable t) {
                errRef.set(t);
            } finally {
                latch.countDown();
            }
        });
        if (!posted) {
            throw new IllegalStateException("failed to post task to Main Looper (shutting down)");
        }
        if (!latch.await(5, TimeUnit.SECONDS)) {
            throw new IllegalStateException("timed out waiting for Main Looper task");
        }
        Throwable err = errRef.get();
        if (err != null) {
            if (err instanceof Exception) throw (Exception) err;
            throw new RuntimeException(err);
        }
        return resultRef.get();
    }

    private static byte[] readAllBytes(FileDescriptor fd) throws IOException {
        FileInputStream fis = new FileInputStream(fd);
        return readAllStream(fis);
    }

    private static byte[] readAllStream(FileInputStream fis) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(64 * 1024);
        byte[] buf = new byte[8192];
        int n;
        while ((n = fis.read(buf)) != -1) {
            baos.write(buf, 0, n);
        }
        return baos.toByteArray();
    }

    private static String normalizeOptionalLangPrefix(String raw) {
        if (raw == null) return "";
        String t = raw.trim();
        if (t.isEmpty() || "-".equals(t)) return "";
        return t.replace('_', '-').toLowerCase(Locale.ROOT);
    }

    private static boolean matchesLangPrefix(String localeTag, String lowerPrefix) {
        String lowerTag = localeTag.toLowerCase(Locale.ROOT);
        if (lowerTag.equals(lowerPrefix)) return true;
        return lowerTag.startsWith(lowerPrefix + "-") || lowerTag.startsWith(lowerPrefix);
    }

    private static String formatLocaleTag(Locale locale) {
        if (locale == null) return "";
        return locale.toLanguageTag();
    }

    private static String sanitizePipeField(String s) {
        if (s == null) return "";
        return s.replace('|', '_').replace('\n', ' ').replace('\r', ' ');
    }

    private static float clampFloat(float v, float min, float max) {
        if (Float.isNaN(v)) return 1.0f;
        return Math.max(min, Math.min(max, v));
    }
}
