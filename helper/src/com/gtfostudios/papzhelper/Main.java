package com.gtfostudios.papzhelper;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.ActivityOptions;
import android.app.Notification;
import android.app.UiAutomation;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Point;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.media.MediaScannerConnection;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Build;
import android.os.Bundle;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.system.Os;
import android.util.Base64;
import android.util.SparseArray;
import android.view.Display;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityRecord;
import android.view.accessibility.AccessibilityWindowInfo;
import android.view.inputmethod.InputMethodManager;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Tiny on-device {@code app_process} helper running under ADB {@code shell} UID on
 * {@code localabstract:papz_mobile_helper}.
 *
 * <p>Zero APK install required, zero network ports opened (abstract UNIX socket accessible only
 * over ADB). Serves concurrent clients via a bounded 8-thread pool.
 *
 * <p>Protocol (line request -> 1-byte status + 4-byte BE length + payload):
 * <pre>
 *   Request:  "&lt;CMD&gt; [args...]\n"
 *   Response: 1 byte status (0=OK, 1=ERR) + 4-byte big-endian payload length + payload bytes.
 * </pre>
 */
public final class Main {
    private static final String SOCKET_NAME = "papz_mobile_helper";
    private static final String DEX_PATH = "/data/local/tmp/papz-helper.dex";
    private static final String VERSION = "0.8.0";
    private static final String PROTOCOL_BANNER = "PONG papz-helper v" + VERSION;
    private static final int INJECT_WAIT_FOR_FINISH = 2;
    private static final int WORKER_THREADS = 16;
    private static final int EVENT_RING_CAPACITY = 64;
    private static final int MAX_XML_DEPTH = 64;

    // Lock order: inputLockFor(displayId) -> CLIPBOARD_LOCK.
    // Never acquire a display input lock while holding CLIPBOARD_LOCK.
    private static final ConcurrentHashMap<Integer, Object> DISPLAY_INPUT_LOCKS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Integer, Long> LIVE_TOUCH_DOWN_MS = new ConcurrentHashMap<>();
    private static final Object CLIPBOARD_LOCK = new Object();
    private static final Object EVENT_RING_LOCK = new Object();

    private static final ArrayDeque<EventItem> EVENT_RING = new ArrayDeque<>(EVENT_RING_CAPACITY);
    private static final AtomicLong DISPLAY0_CAPTURE_SEQ = new AtomicLong(0L);
    private static final Object DISPLAY0_HASH_LOCK = new Object();
    private static long lastDisplay0Hash = 0L;
    private static long lastDisplay0Seq = 0L;
    private static final AtomicBoolean SHUTDOWN_DONE = new AtomicBoolean(false);
    private static long eventSeq = 0L;

    private static volatile boolean running = true;
    private static LocalServerSocket serverSocket;
    private static ExecutorService workerPool;
    private static HandlerThread uiAutoThread;

    private static ShellContext shellContext;
    private static ClipboardManager clipboardManager;
    private static Object inputManagerObj;
    private static Method injectInputEventMethod;
    private static Method setDisplayIdMethod;
    private static Method setActionButtonMethod;
    private static Method eventGetDisplayIdMethod;
    private static Method windowGetDisplayIdMethod;
    private static UiAutomation uiAutomation;
    private static String uiAutomationErr = "";
    private static boolean eventListenerRegistered = false;
    private static boolean uhidAvailable = false;
    private static boolean displayPowerAvailable = false;
    private static volatile boolean injectEventsDenied = false;
    private static String dexHash = "";

    private static Object inputLockFor(int displayId) {
        int normalized = displayId < 0 ? Display.DEFAULT_DISPLAY : displayId;
        return DISPLAY_INPUT_LOCKS.computeIfAbsent(normalized, ignored -> new Object());
    }

    private static final class EventItem {
        final long seq;
        final long timestampMs;
        final int displayId;
        final String eventType;
        final String pkg;
        final String text;

        EventItem(long seq, long timestampMs, int displayId, String eventType, String pkg, String text) {
            this.seq = seq;
            this.timestampMs = timestampMs;
            this.displayId = displayId;
            this.eventType = eventType;
            this.pkg = pkg;
            this.text = text;
        }
    }

    public static void main(String[] args) {
        try {
            // Drop UID 0 -> 2000 (shell) when launched under adb root so Binder package attribution matches.
            ShellContext.dropRootUidIfNeeded();
            if (Looper.getMainLooper() == null) {
                Looper.prepareMainLooper();
            }
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                if (DisplayPower.isScreenPoweredOff()) {
                    DisplayPower.setDisplayPower(true);
                }
                UhidManager.closeAll(shellContext);
                NativeSpeechBridge.shutdown();
                AudioBridge.shutdown();
                VideoStreamer.shutdown();
                VirtualDisplayManager.releaseAll();
                CleanUp.shutdownClean();
            }, "papz-cleanup-hook"));
            dexHash = computeFileFnv1a64Hex(DEX_PATH);
            initShellContext();
            initInputManager();
            initUiAutomation();
            uhidAvailable = UhidManager.probeAvailable();
            displayPowerAvailable = DisplayPower.hasDisplayPowerSupport();

            AtomicInteger threadIdx = new AtomicInteger(1);
            workerPool = Executors.newFixedThreadPool(WORKER_THREADS, new ThreadFactory() {
                @Override
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "papz-worker-" + threadIdx.getAndIncrement());
                    t.setDaemon(true);
                    return t;
                }
            });

            serverSocket = new LocalServerSocket(SOCKET_NAME);
            System.out.println("PAPZ_HELPER_READY version=" + VERSION
                + " api=" + Build.VERSION.SDK_INT
                + " input=" + (injectInputEventMethod != null)
                + " uiauto=" + (uiAutomation != null)
                + " shell_ctx=" + (shellContext != null)
                + " clipboard=" + (clipboardManager != null)
                + " events=" + eventListenerRegistered
                + " dex_hash=" + dexHash);
            System.out.flush();

            // Run LocalServerSocket accept loop on a dedicated non-daemon thread so the main
            // thread runs Looper.loop() for SpeechRecognizer & TextToSpeech Main-Looper callbacks.
            Thread acceptThread = new Thread(Main::runAcceptLoop, "papz-accept");
            acceptThread.setDaemon(false);
            acceptThread.start();

            Looper.loop();
            try {
                acceptThread.join(1_000L);
            } catch (InterruptedException ignored) {}
        } catch (Throwable t) {
            System.err.println("PAPZ_HELPER_FATAL: " + t);
            t.printStackTrace(System.err);
            System.exit(1);
        } finally {
            shutdownResources();
        }
    }

    private static void runAcceptLoop() {
        try {
            while (running) {
                LocalSocket client;
                try {
                    client = serverSocket.accept();
                } catch (Throwable t) {
                    if (!running) break;
                    continue;
                }
                final LocalSocket accepted = client;
                try {
                    workerPool.execute(() -> {
                        try {
                            handleClient(accepted);
                        } catch (Throwable ignored) {
                            // Keep daemon alive across malformed single client frames.
                        } finally {
                            try { accepted.close(); } catch (Throwable ignored) {}
                        }
                    });
                } catch (Throwable rejected) {
                    try { accepted.close(); } catch (Throwable ignored) {}
                }
            }
        } finally {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                try { mainLooper.quitSafely(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void shutdownResources() {
        running = false;
        if (!SHUTDOWN_DONE.compareAndSet(false, true)) {
            return;
        }
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (Throwable ignored) {}
        }
        if (DisplayPower.isScreenPoweredOff()) {
            DisplayPower.setDisplayPower(true);
        }
        UhidManager.closeAll(shellContext);
        NativeSpeechBridge.shutdown();
        AudioBridge.shutdown();
        VideoStreamer.shutdown();
        VirtualDisplayManager.releaseAll();
        CleanUp.shutdownClean();
        if (workerPool != null) {
            try { workerPool.shutdownNow(); } catch (Throwable ignored) {}
        }
        if (uiAutomation != null) {
            try {
                Method disc = UiAutomation.class.getDeclaredMethod("disconnect");
                disc.setAccessible(true);
                disc.invoke(uiAutomation);
            } catch (Throwable ignored) {}
        }
        if (uiAutoThread != null) {
            try { uiAutoThread.quitSafely(); } catch (Throwable ignored) {}
        }
        Looper mainLooper = Looper.getMainLooper();
        if (mainLooper != null) {
            try { mainLooper.quitSafely(); } catch (Throwable ignored) {}
        }
    }

    private static void initShellContext() {
        shellContext = ShellContext.bootstrap();
        if (shellContext == null) return;
        try {
            Object cm = shellContext.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm instanceof ClipboardManager) {
                clipboardManager = (ClipboardManager) cm;
                // Register live OnPrimaryClipChangedListener on Main Looper for zero-polling clipboard sync.
                try {
                    clipboardManager.addPrimaryClipChangedListener(() -> {
                        try {
                            String txt = getClipboardText();
                            if (txt != null && !txt.isEmpty()) {
                                long now = System.currentTimeMillis();
                                synchronized (EVENT_RING_LOCK) {
                                    long seq = ++eventSeq;
                                    if (EVENT_RING.size() >= EVENT_RING_CAPACITY) {
                                        EVENT_RING.removeFirst();
                                    }
                                    EVENT_RING.addLast(new EventItem(seq, now, 0, "clipboard", "android", txt));
                                }
                            }
                        } catch (Throwable ignored) {}
                    });
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {
            clipboardManager = null;
        }
        // Best-effort Samsung One UI semclipboard mContext patch so clipboard calls never fail.
        try {
            shellContext.getSystemService("semclipboard");
        } catch (Throwable ignored) {}
    }

    private static void initInputManager() {
        try {
            setDisplayIdMethod = InputEvent.class.getMethod("setDisplayId", int.class);
        } catch (Throwable ignored) {
            try {
                setDisplayIdMethod = InputEvent.class.getDeclaredMethod("setDisplayId", int.class);
                setDisplayIdMethod.setAccessible(true);
            } catch (Throwable ignored2) {
                setDisplayIdMethod = null;
            }
        }
        try {
            setActionButtonMethod = MotionEvent.class.getMethod("setActionButton", int.class);
        } catch (Throwable ignored) {
            setActionButtonMethod = null;
        }
        String[] candidates = {
            "android.hardware.input.InputManagerGlobal",
            "android.hardware.input.InputManager"
        };
        for (String clsName : candidates) {
            try {
                Class<?> cls = Class.forName(clsName);
                Method getInst = cls.getMethod("getInstance");
                Object inst = getInst.invoke(null);
                if (inst == null) continue;
                Method inject = cls.getMethod("injectInputEvent", InputEvent.class, int.class);
                inputManagerObj = inst;
                injectInputEventMethod = inject;
                return;
            } catch (Throwable ignored) {}
        }
    }

    private static void initUiAutomation() {
        try {
            uiAutoThread = new HandlerThread("papz-uiauto");
            uiAutoThread.start();
            Class<?> connCls = Class.forName("android.app.UiAutomationConnection");
            Class<?> iConnCls = Class.forName("android.app.IUiAutomationConnection");
            Object conn = connCls.getDeclaredConstructor().newInstance();

            UiAutomation ua = null;
            for (Constructor<?> c : UiAutomation.class.getDeclaredConstructors()) {
                Class<?>[] p = c.getParameterTypes();
                if (p.length == 2 && p[0] == Looper.class && iConnCls.isAssignableFrom(p[1])) {
                    c.setAccessible(true);
                    ua = (UiAutomation) c.newInstance(uiAutoThread.getLooper(), conn);
                    break;
                }
            }
            if (ua == null) {
                uiAutomationErr = "no matching UiAutomation constructor";
                return;
            }
            // Prefer connect(int flags) with FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES (1), else connect().
            try {
                Method connectFlags = UiAutomation.class.getDeclaredMethod("connect", int.class);
                connectFlags.setAccessible(true);
                connectFlags.invoke(ua, 1);
            } catch (NoSuchMethodException e) {
                Method connect0 = UiAutomation.class.getDeclaredMethod("connect");
                connect0.setAccessible(true);
                connect0.invoke(ua);
            }
            uiAutomation = ua;

            // Mandatory on API 37: enable FLAG_RETRIEVE_INTERACTIVE_WINDOWS (0x40) so
            // getWindowsOnAllDisplays() exposes both Display 0 and focus-isolated Virtual Displays.
            try {
                AccessibilityServiceInfo info = ua.getServiceInfo();
                if (info != null) {
                    info.flags |= AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
                    ua.setServiceInfo(info);
                }
            } catch (Throwable ignored) {}

            // Resolve display-ID reflection accessors once before registering the event listener.
            initEventDisplayMethods();

            // Hook ephemeral Toast/status and window transition listener for zero-polling watchers.
            try {
                uiAutomation.setOnAccessibilityEventListener(Main::onAccessibilityEvent);
                eventListenerRegistered = true;
            } catch (Throwable ignored) {
                eventListenerRegistered = false;
            }
        } catch (Throwable t) {
            uiAutomationErr = t.getClass().getSimpleName() + ": " + t.getMessage();
            uiAutomation = null;
        }
    }

    private static void initEventDisplayMethods() {
        try {
            eventGetDisplayIdMethod = AccessibilityEvent.class.getMethod("getDisplayId");
        } catch (Throwable ignored) {
            try {
                eventGetDisplayIdMethod = AccessibilityRecord.class.getDeclaredMethod("getDisplayId");
                eventGetDisplayIdMethod.setAccessible(true);
            } catch (Throwable ignored2) {
                eventGetDisplayIdMethod = null;
            }
        }
        try {
            windowGetDisplayIdMethod = AccessibilityWindowInfo.class.getMethod("getDisplayId");
        } catch (Throwable ignored) {
            windowGetDisplayIdMethod = null;
        }
    }

    private static int extractEventDisplayId(AccessibilityEvent event) {
        if (event == null) return Display.INVALID_DISPLAY;
        if (eventGetDisplayIdMethod != null) {
            try {
                Object val = eventGetDisplayIdMethod.invoke(event);
                if (val instanceof Integer) {
                    int id = (Integer) val;
                    if (id >= 0) return id;
                }
            } catch (Throwable ignored) {}
        }
        if (windowGetDisplayIdMethod != null) {
            AccessibilityNodeInfo source = null;
            AccessibilityWindowInfo win = null;
            try {
                source = event.getSource();
                if (source != null) {
                    win = source.getWindow();
                    if (win != null) {
                        Object val = windowGetDisplayIdMethod.invoke(win);
                        if (val instanceof Integer) {
                            int id = (Integer) val;
                            if (id >= 0) return id;
                        }
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                safeRecycleWindow(win);
                safeRecycle(source);
            }
        }
        return Display.INVALID_DISPLAY;
    }

    @SuppressWarnings("deprecation")
    private static void onAccessibilityEvent(AccessibilityEvent event) {
        if (event == null) return;
        int type = event.getEventType();
        if (type != AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED
            && type != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
            && type != AccessibilityEvent.TYPE_ANNOUNCEMENT) {
            return;
        }
        String pkg = event.getPackageName() != null ? event.getPackageName().toString() : "";
        String text = extractEventText(event, type);
        int displayId = extractEventDisplayId(event);
        String eventType;
        if (type == AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED) {
            eventType = (event.getParcelableData() instanceof Notification) ? "notification" : "toast";
        } else if (type == AccessibilityEvent.TYPE_ANNOUNCEMENT) {
            eventType = "announcement";
        } else {
            eventType = "window_state_changed";
        }
        long now = System.currentTimeMillis();
        synchronized (EVENT_RING_LOCK) {
            long seq = ++eventSeq;
            if (EVENT_RING.size() >= EVENT_RING_CAPACITY) {
                EVENT_RING.removeFirst();
            }
            EVENT_RING.addLast(new EventItem(seq, now, displayId, eventType, pkg, text));
        }
    }

    private static String extractEventText(AccessibilityEvent event, int type) {
        StringBuilder sb = new StringBuilder();
        List<CharSequence> texts = event.getText();
        if (texts != null) {
            for (CharSequence cs : texts) {
                if (cs == null) continue;
                String s = cs.toString().trim();
                if (s.isEmpty()) continue;
                if (sb.length() > 0) sb.append(' ');
                sb.append(s);
            }
        }
        if (sb.length() == 0 && event.getContentDescription() != null) {
            sb.append(event.getContentDescription().toString().trim());
        }
        if (sb.length() == 0
            && type == AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED
            && event.getParcelableData() instanceof Notification) {
            Notification n = (Notification) event.getParcelableData();
            Bundle extras = n.extras;
            if (extras != null) {
                CharSequence title = extras.getCharSequence(Notification.EXTRA_TITLE);
                CharSequence body = extras.getCharSequence(Notification.EXTRA_TEXT);
                if (title != null && title.length() > 0) sb.append(title.toString().trim());
                if (body != null && body.length() > 0) {
                    if (sb.length() > 0) sb.append(": ");
                    sb.append(body.toString().trim());
                }
            }
        }
        if (sb.length() == 0
            && type == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
            && event.getClassName() != null) {
            sb.append(event.getClassName().toString());
        }
        return sb.toString();
    }

    private static void handleClient(LocalSocket client) throws Exception {
        // Keep-alive loop: allows persistent Rust clients to pipeline/reuse one ADB localabstract
        // stream at 1 RTT per command while remaining 100% compatible with single-shot clients.
        client.setSoTimeout(30_000);
        InputStream rawIn = new BufferedInputStream(client.getInputStream());
        DataOutputStream out = new DataOutputStream(client.getOutputStream());

        while (running) {
            String line;
            try {
                line = readLine(rawIn);
            } catch (java.net.SocketTimeoutException idle) {
                break;
            }
            if (line == null) break;
            if (line.trim().isEmpty()) continue;
            if (!dispatchCommand(client, rawIn, out, line)) {
                break;
            }
        }
    }

    private static boolean dispatchCommand(
        LocalSocket client,
        InputStream rawIn,
        DataOutputStream out,
        String line
    ) throws Exception {
        // Preserve empty middle tokens (e.g. "TYPE  1" for clear-only) while trimming outer whitespace.
        String[] parts = line.trim().split(" ", 16);
        String cmd = parts[0].toUpperCase();

        try {
            switch (cmd) {
                case "PING": {
                    String json = "{\"ok\":true"
                        + ",\"banner\":\"" + escapeJson(PROTOCOL_BANNER) + "\""
                        + ",\"version\":\"" + VERSION + "\""
                        + ",\"api\":" + Build.VERSION.SDK_INT
                        + ",\"input\":" + (injectInputEventMethod != null)
                        + ",\"uiauto\":" + (uiAutomation != null)
                        + ",\"shell_ctx\":" + (shellContext != null)
                        + ",\"clipboard\":" + (clipboardManager != null)
                        + ",\"events\":" + eventListenerRegistered
                        + ",\"vdisplays\":" + VirtualDisplayManager.activeCount()
                        + ",\"video_streaming\":" + VideoStreamer.isRunning()
                        + ",\"audio_active\":\"" + escapeJson(AudioBridge.activeMode()) + "\""
                        + ",\"uhid\":" + uhidAvailable
                        + ",\"uhid_devices\":" + UhidManager.activeCount()
                        + ",\"display_power\":" + displayPowerAvailable
                        + ",\"screen_powered_off\":" + DisplayPower.isScreenPoweredOff()
                        + ",\"inject_events_denied\":" + injectEventsDenied
                        + ",\"dex_hash\":\"" + escapeJson(dexHash) + "\""
                        + ",\"uiauto_err\":\"" + escapeJson(uiAutomationErr) + "\"}";
                    writeResponse(out, true, json.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "HW_PROBE": {
                    String report = buildHwProbeJson();
                    writeResponse(out, true, report.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "SET_DISPLAY_POWER": {
                    boolean on = parts.length < 2
                        || ("1".equals(parts[1]) || "true".equalsIgnoreCase(parts[1]) || "on".equalsIgnoreCase(parts[1]));
                    boolean ok = DisplayPower.setDisplayPower(on);
                    writeResponse(out, ok, (ok ? "OK" : "display_power_unavailable").getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "KEEP_ACTIVE": {
                    int dispId = parts.length >= 2 ? Integer.parseInt(parts[1]) : 0;
                    boolean ok = DisplayPower.keepActive(dispId);
                    writeResponse(out, ok, (ok ? "OK" : "power_manager_unavailable").getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_PROBE": {
                    boolean avail = UhidManager.probeAvailable();
                    uhidAvailable = avail;
                    writeResponse(out, true, ("OK available=" + (avail ? 1 : 0) + " devices=" + UhidManager.activeCount()).getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_OPEN": {
                    int id = Integer.parseInt(parts[1]);
                    String kind = parts.length >= 3 ? parts[2] : "touch";
                    int dispId = parts.length >= 4 ? Integer.parseInt(parts[3]) : -1;
                    UhidManager.openPreset(shellContext, id, kind, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_INPUT": {
                    int id = Integer.parseInt(parts[1]);
                    byte[] report = Base64.decode(parts[2], Base64.DEFAULT);
                    UhidManager.writeReport(id, report);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_TOUCH": {
                    int id = Integer.parseInt(parts[1]);
                    String action = parts[2].toLowerCase();
                    if ("tap".equals(action)) {
                        int nx = Integer.parseInt(parts[3]);
                        int ny = Integer.parseInt(parts[4]);
                        long dur = parts.length >= 6 ? Long.parseLong(parts[5]) : 25L;
                        UhidManager.sendTouchTap(id, nx, ny, dur);
                    } else if ("swipe".equals(action)) {
                        int x1 = Integer.parseInt(parts[3]);
                        int y1 = Integer.parseInt(parts[4]);
                        int x2 = Integer.parseInt(parts[5]);
                        int y2 = Integer.parseInt(parts[6]);
                        long dur = parts.length >= 8 ? Long.parseLong(parts[7]) : 300L;
                        UhidManager.sendTouchSwipe(id, x1, y1, x2, y2, dur);
                    } else if ("down".equals(action) || "move".equals(action)) {
                        int nx = Integer.parseInt(parts[3]);
                        int ny = Integer.parseInt(parts[4]);
                        UhidManager.sendTouchFrame(id, true, nx, ny);
                    } else if ("up".equals(action)) {
                        int nx = parts.length >= 4 ? Integer.parseInt(parts[3]) : 0;
                        int ny = parts.length >= 5 ? Integer.parseInt(parts[4]) : 0;
                        UhidManager.sendTouchFrame(id, false, nx, ny);
                    } else {
                        throw new IllegalArgumentException("unsupported UHID_TOUCH action: " + action);
                    }
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_KEY": {
                    int id = Integer.parseInt(parts[1]);
                    int usage = Integer.parseInt(parts[2]);
                    int mods = parts.length >= 4 ? Integer.parseInt(parts[3]) : 0;
                    UhidManager.sendBootKey(id, usage, mods);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_MOUSE": {
                    int id = Integer.parseInt(parts[1]);
                    int buttons = Integer.parseInt(parts[2]);
                    int dx = Integer.parseInt(parts[3]);
                    int dy = Integer.parseInt(parts[4]);
                    int wheel = parts.length >= 6 ? Integer.parseInt(parts[5]) : 0;
                    UhidManager.sendMouseReport(id, buttons, dx, dy, wheel);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_LEDS": {
                    int id = Integer.parseInt(parts[1]);
                    int mask = UhidManager.getLedMask(id);
                    writeResponse(out, true, ("OK " + mask).getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "UHID_CLOSE": {
                    int id = Integer.parseInt(parts[1]);
                    UhidManager.close(shellContext, id);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "MOUSE_CLICK": {
                    float x = Float.parseFloat(parts[1]);
                    float y = Float.parseFloat(parts[2]);
                    int button = parts.length >= 4 ? Integer.parseInt(parts[3]) : MotionEvent.BUTTON_PRIMARY;
                    int dispId = parts.length >= 5 ? Integer.parseInt(parts[4]) : -1;
                    injectMouseClick(x, y, button, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "START_APP": {
                    String pkg = parts[1];
                    String act = (parts.length >= 3 && !"-".equals(parts[2])) ? parts[2] : null;
                    int dispId = parts.length >= 4 ? Integer.parseInt(parts[3]) : -1;
                    int rc = startAppInProcess(pkg, act, dispId);
                    writeResponse(out, true, ("OK rc=" + rc).getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "IS_SCREEN_ON": {
                    int dispId = parts.length >= 2 ? Integer.parseInt(parts[1]) : 0;
                    boolean on = DisplayPower.isScreenOn(dispId);
                    writeResponse(out, true, ("OK " + (on ? 1 : 0)).getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DISPLAY_INFO": {
                    int dispId = parts.length >= 2 ? Integer.parseInt(parts[1]) : 0;
                    String info = queryDisplayInfoLine(dispId);
                    writeResponse(out, true, info.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "FORCE_STOP": {
                    String pkg = parts[1];
                    forceStopInProcess(pkg);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "PKG_UID": {
                    String pkg = parts[1];
                    int uid = resolvePackageUidInProcess(pkg);
                    writeResponse(out, true, ("OK " + uid).getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TOUCH_EVENT": {
                    String action = parts[1].toLowerCase();
                    float x = Float.parseFloat(parts[2]);
                    float y = Float.parseFloat(parts[3]);
                    int dispId = parts.length >= 5 ? Integer.parseInt(parts[4]) : -1;
                    injectLiveTouchEvent(action, x, y, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "SCAN_FILE": {
                    String path = line.trim().substring("SCAN_FILE".length()).trim();
                    if (path.isEmpty()) {
                        throw new IllegalArgumentException("usage: SCAN_FILE <remote_path>");
                    }
                    if (shellContext != null) {
                        MediaScannerConnection.scanFile(shellContext, new String[] { path }, null, null);
                    }
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CAMERA_LIST": {
                    String cams = CameraStreamer.listCameras(shellContext);
                    writeResponse(out, true, cams.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CAMERA_START": {
                    String sel = parts.length >= 2 ? parts[1] : "back";
                    int maxW = parts.length >= 3 ? Integer.parseInt(parts[2]) : 1280;
                    int maxFps = parts.length >= 4 ? Integer.parseInt(parts[3]) : 30;
                    int bitrate = parts.length >= 5 ? Integer.parseInt(parts[4]) : 4_000_000;
                    String codecReq = parts.length >= 6 ? parts[5] : "h264";
                    boolean torch = parts.length >= 7 && ("1".equals(parts[6]) || "true".equalsIgnoreCase(parts[6]));
                    float zoom = parts.length >= 8 ? Float.parseFloat(parts[7]) : 1.0f;
                    VideoStreamer.startCamera(shellContext, sel, maxW, maxFps, bitrate, codecReq, torch, zoom);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CAMERA_TORCH": {
                    boolean on = parts.length >= 2
                        && ("1".equals(parts[1]) || "true".equalsIgnoreCase(parts[1]) || "on".equalsIgnoreCase(parts[1]));
                    boolean ok = CameraStreamer.setTorch(shellContext, on);
                    writeResponse(out, ok, (ok ? "OK" : "torch_unavailable").getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CAMERA_ZOOM": {
                    float zoom = parts.length >= 2 ? Float.parseFloat(parts[1]) : 1.0f;
                    boolean ok = CameraStreamer.setZoom(zoom);
                    writeResponse(out, ok, (ok ? "OK" : "zoom_unavailable").getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CAMERA_STOP": {
                    VideoStreamer.stop();
                    CameraStreamer.stop();
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "AUDIO_CAPTURE_START": {
                    AudioBridge.startCapture(shellContext, parts);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "AUDIO_INJECT_START": {
                    AudioBridge.startInject(shellContext, parts);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "AUDIO_DUPLEX_START": {
                    AudioBridge.startDuplex(shellContext, parts);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "AUDIO_STOP": {
                    AudioBridge.stop();
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "AUDIO_STATUS": {
                    writeResponse(out, true, AudioBridge.statusLine().getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TTS_VOICES": {
                    String langPrefix = parts.length >= 2 ? parts[1] : "";
                    String listing = NativeSpeechBridge.listTtsVoices(shellContext, langPrefix);
                    writeResponse(out, true, listing.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TTS_SYNTH": {
                    if (parts.length < 6) {
                        throw new IllegalArgumentException(
                            "usage: TTS_SYNTH <lang> <voice_or_-> <rate_x100> <pitch_x100> <base64_utf8_text>"
                        );
                    }
                    String lang = parts[1];
                    String voice = parts[2];
                    int rateX100 = Integer.parseInt(parts[3]);
                    int pitchX100 = Integer.parseInt(parts[4]);
                    String textB64 = parts[5];
                    byte[] payload = NativeSpeechBridge.synthesizeTtsWav(
                        shellContext, lang, voice, rateX100, pitchX100, textB64
                    );
                    writeResponse(out, true, payload);
                    break;
                }
                case "STT_LANGUAGES": {
                    String info = NativeSpeechBridge.querySttLanguages(shellContext);
                    writeResponse(out, true, info.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "STT_TRANSCRIBE": {
                    if (parts.length < 4) {
                        throw new IllegalArgumentException(
                            "usage: STT_TRANSCRIBE <lang> <sample_rate> <byte_len>"
                        );
                    }
                    String lang = parts[1];
                    int sampleRate = Integer.parseInt(parts[2]);
                    int byteLen = Integer.parseInt(parts[3]);
                    if (byteLen <= 0 || byteLen > NativeSpeechBridge.MAX_STT_PCM_BYTES) {
                        throw new IllegalArgumentException(
                            "STT_TRANSCRIBE byte_len out of range (1.." + NativeSpeechBridge.MAX_STT_PCM_BYTES + "): " + byteLen
                        );
                    }
                    client.setSoTimeout(20_000);
                    byte[] pcm = readExact(rawIn, byteLen);
                    NativeSpeechBridge.SttResponse res = NativeSpeechBridge.transcribeSttPcm(
                        shellContext, lang, sampleRate, pcm
                    );
                    writeResponse(out, res.ok, res.line.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DISPLAY_CREATE": {
                    int w = Integer.parseInt(parts[1]);
                    int h = Integer.parseInt(parts[2]);
                    int dpi = Integer.parseInt(parts[3]);
                    String name = parts.length >= 5 ? parts[4] : "papz-vd";
                    boolean desktopMode = parts.length >= 6
                        && ("1".equals(parts[5]) || "true".equalsIgnoreCase(parts[5]));
                    int id = VirtualDisplayManager.create(shellContext, w, h, dpi, name, desktopMode);
                    writeResponse(out, true, ("OK " + id).getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DISPLAY_RESIZE": {
                    int id = Integer.parseInt(parts[1]);
                    int w = Integer.parseInt(parts[2]);
                    int h = Integer.parseInt(parts[3]);
                    int dpi = Integer.parseInt(parts[4]);
                    VirtualDisplayManager.resize(id, w, h, dpi);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DISPLAY_DESTROY": {
                    int id = Integer.parseInt(parts[1]);
                    VirtualDisplayManager.destroy(id);
                    if (id > Display.DEFAULT_DISPLAY) {
                        DISPLAY_INPUT_LOCKS.remove(id);
                    }
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DISPLAY_LIST": {
                    String listing = VirtualDisplayManager.formatList();
                    writeResponse(out, true, listing.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "VIDEO_START": {
                    int dispId = parts.length >= 2 ? Integer.parseInt(parts[1]) : -1;
                    int maxW = parts.length >= 3 ? Integer.parseInt(parts[2]) : 720;
                    int maxFps = parts.length >= 4 ? Integer.parseInt(parts[3]) : 30;
                    int bitrate = parts.length >= 5 ? Integer.parseInt(parts[4]) : 2_000_000;
                    String codecReq = parts.length >= 6 ? parts[5] : "h264";
                    String codecOpts = parts.length >= 7 ? parts[6] : null;
                    VideoStreamer.start(shellContext, dispId, maxW, maxFps, bitrate, codecReq, codecOpts);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "VIDEO_BITRATE": {
                    int bitrate = parts.length >= 2 ? Integer.parseInt(parts[1]) : 2_000_000;
                    boolean ok = VideoStreamer.setBitrate(bitrate);
                    writeResponse(out, ok, (ok ? "OK" : "not_running").getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "ENCODERS": {
                    String list = VideoStreamer.listHardwareEncoders();
                    writeResponse(out, true, list.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "VIDEO_STOP": {
                    VideoStreamer.stop();
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TAP": {
                    float x = Float.parseFloat(parts[1]);
                    float y = Float.parseFloat(parts[2]);
                    long dur = 25L;
                    int dispId = -1;
                    if (parts.length == 4) {
                        if (parts[3].startsWith("d:")) {
                            dispId = Integer.parseInt(parts[3].substring(2));
                        } else {
                            dur = Long.parseLong(parts[3]);
                        }
                    } else if (parts.length >= 5) {
                        dur = Long.parseLong(parts[3]);
                        dispId = Integer.parseInt(parts[4]);
                    }
                    injectTap(x, y, dur, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DOUBLE_TAP": {
                    float x = Float.parseFloat(parts[1]);
                    float y = Float.parseFloat(parts[2]);
                    int dispId = parts.length >= 4 ? Integer.parseInt(parts[3]) : -1;
                    injectDoubleTap(x, y, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "SWIPE": {
                    float x1 = Float.parseFloat(parts[1]);
                    float y1 = Float.parseFloat(parts[2]);
                    float x2 = Float.parseFloat(parts[3]);
                    float y2 = Float.parseFloat(parts[4]);
                    long dur = parts.length >= 6 ? Long.parseLong(parts[5]) : 300L;
                    int dispId = parts.length >= 7 ? Integer.parseInt(parts[6]) : -1;
                    injectSwipe(x1, y1, x2, y2, dur, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "DRAG": {
                    float x1 = Float.parseFloat(parts[1]);
                    float y1 = Float.parseFloat(parts[2]);
                    float x2 = Float.parseFloat(parts[3]);
                    float y2 = Float.parseFloat(parts[4]);
                    long dur = parts.length >= 6 ? Long.parseLong(parts[5]) : 600L;
                    int dispId = parts.length >= 7 ? Integer.parseInt(parts[6]) : -1;
                    injectDrag(x1, y1, x2, y2, dur, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "PINCH": {
                    float cx = Float.parseFloat(parts[1]);
                    float cy = Float.parseFloat(parts[2]);
                    float startDist = Float.parseFloat(parts[3]);
                    float endDist = Float.parseFloat(parts[4]);
                    long dur = parts.length >= 6 ? Long.parseLong(parts[5]) : 350L;
                    int dispId = parts.length >= 7 ? Integer.parseInt(parts[6]) : -1;
                    injectPinch(cx, cy, startDist, endDist, dur, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "KEY": {
                    int keyCode = Integer.parseInt(parts[1]);
                    int dispId = parts.length >= 3 ? Integer.parseInt(parts[2]) : -1;
                    int metaState = parts.length >= 4 ? Integer.parseInt(parts[3]) : 0;
                    synchronized (inputLockFor(dispId)) {
                        injectKey(keyCode, metaState, dispId);
                    }
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TYPE": {
                    String b64 = parts.length >= 2 ? parts[1] : "";
                    String text = b64.isEmpty()
                        ? ""
                        : new String(Base64.decode(b64, Base64.DEFAULT), StandardCharsets.UTF_8);
                    boolean clear = parts.length >= 3
                        && ("1".equals(parts[2]) || "true".equalsIgnoreCase(parts[2]));
                    int dispId = parts.length >= 4 ? Integer.parseInt(parts[3]) : -1;
                    injectUnicodeText(text, clear, dispId);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CLIPBOARD_GET": {
                    String clip = getClipboardText();
                    String reply = (clip == null || clip.isEmpty())
                        ? "OK "
                        : "OK " + Base64.encodeToString(clip.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
                    writeResponse(out, true, reply.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "CLIPBOARD_SET": {
                    String text = "";
                    if (parts.length >= 2 && !parts[1].isEmpty()) {
                        byte[] decoded = Base64.decode(parts[1], Base64.DEFAULT);
                        text = new String(decoded, StandardCharsets.UTF_8);
                    }
                    setClipboardText(text);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "HIDE_KEYBOARD": {
                    hideKeyboard();
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "EVENTS_GET": {
                    long sinceSeq = parts.length >= 2 ? Long.parseLong(parts[1]) : 0L;
                    int displayFilter = parts.length >= 3 ? Integer.parseInt(parts[2]) : -1;
                    String reply = formatEventsSince(sinceSeq, displayFilter);
                    writeResponse(out, true, reply.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "SCREENCAP": {
                    int dispId = parts.length >= 2 ? Integer.parseInt(parts[1]) : -1;
                    byte[] png = (dispId > 0 && VirtualDisplayManager.get(dispId) != null)
                        ? VirtualDisplayManager.capturePng(dispId)
                        : captureFastPng();
                    writeResponse(out, true, png);
                    break;
                }
                case "SCREENCAP_WEBP": {
                    int maxDim = parts.length >= 2 ? Integer.parseInt(parts[1]) : 720;
                    int quality = parts.length >= 3 ? Integer.parseInt(parts[2]) : 80;
                    if (parts.length >= 4) {
                        // Smart-diff mode: SCREENCAP_WEBP <max_dim> <quality> <display_id> [if_newer_than_seq]
                        int dispId = Integer.parseInt(parts[3]);
                        long ifNewer = parts.length >= 5 ? Long.parseLong(parts[4]) : 0L;
                        byte[] smartPayload = captureSmartWebp(maxDim, quality, dispId, ifNewer);
                        writeResponse(out, true, smartPayload);
                    } else {
                        // Legacy v0.2.0 mode: [4B BE width][4B BE height][RIFF...WEBP]
                        byte[] payload = captureFastWebp(maxDim, quality);
                        writeResponse(out, true, payload);
                    }
                    break;
                }
                case "UI_XML": {
                    int displayFilter = parts.length >= 2 ? Integer.parseInt(parts[1]) : -1;
                    String xml = dumpMultiWindowUiXml(displayFilter);
                    writeResponse(out, true, xml.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "QUIT": {
                    writeResponse(out, true, "BYE".getBytes(StandardCharsets.UTF_8));
                    running = false;
                    // Close server socket and exit cleanly after reply flushes.
                    new Thread(() -> {
                        try { Thread.sleep(30L); } catch (InterruptedException ignored) {}
                        shutdownResources();
                        System.exit(0);
                    }, "papz-shutdown").start();
                    return false;
                }
                default:
                    writeResponse(out, false, ("unknown cmd: " + cmd).getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable t) {
            String msg = t.getClass().getSimpleName() + ": " + (t.getMessage() == null ? "" : t.getMessage());
            writeResponse(out, false, msg.getBytes(StandardCharsets.UTF_8));
        }
        return true;
    }

    private static final int INJECT_ASYNC = 0;

    private static void injectEvent(InputEvent ev, int displayId) throws Exception {
        injectEventMode(ev, displayId, INJECT_WAIT_FOR_FINISH);
    }

    private static void injectEventAsync(InputEvent ev, int displayId) throws Exception {
        injectEventMode(ev, displayId, INJECT_ASYNC);
    }

    private static void injectEventMode(InputEvent ev, int displayId, int mode) throws Exception {
        if (injectInputEventMethod == null) {
            throw new IllegalStateException("InputManager unavailable");
        }
        if (displayId >= 0 && setDisplayIdMethod != null) {
            try {
                setDisplayIdMethod.invoke(ev, displayId);
            } catch (Throwable ignored) {}
        }
        try {
            injectInputEventMethod.invoke(inputManagerObj, ev, mode);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause instanceof SecurityException) {
                String msg = cause.getMessage() != null ? cause.getMessage() : "";
                if (msg.contains("INJECT_EVENTS")) {
                    injectEventsDenied = true;
                    throw new SecurityException(
                        "INJECT_EVENTS_DENIED: " + msg
                            + " (enable USB debugging Security Settings or use --input-mode uhid)",
                        cause
                    );
                }
            }
            if (cause instanceof Exception) throw (Exception) cause;
            throw ite;
        }
    }

    /**
     * Injects a mouse click with API 23+ {@code ACTION_BUTTON_PRESS}/{@code ACTION_BUTTON_RELEASE}
     * and {@code setActionButton()} so Chrome/WebView and desktop-mode apps receive button clicks.
     */
    private static void injectMouseClick(float x, float y, int button, int displayId) throws Exception {
        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[1];
        props[0] = new MotionEvent.PointerProperties();
        props[0].id = 0;
        props[0].toolType = MotionEvent.TOOL_TYPE_MOUSE;

        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[1];
        coords[0] = new MotionEvent.PointerCoords();
        coords[0].x = x;
        coords[0].y = y;
        coords[0].pressure = 1.0f;
        coords[0].size = 1.0f;

        synchronized (inputLockFor(displayId)) {
            long downTime = SystemClock.uptimeMillis();
            MotionEvent down = MotionEvent.obtain(
                downTime, downTime, MotionEvent.ACTION_DOWN, 1, props, coords,
                0, button, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_MOUSE, 0);
            injectEvent(down, displayId);
            down.recycle();

            if (Build.VERSION.SDK_INT >= 23 && setActionButtonMethod != null) {
                MotionEvent press = MotionEvent.obtain(
                    downTime, downTime, MotionEvent.ACTION_BUTTON_PRESS, 1, props, coords,
                    0, button, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_MOUSE, 0);
                try { setActionButtonMethod.invoke(press, button); } catch (Throwable ignored) {}
                injectEvent(press, displayId);
                press.recycle();

                long upTime = SystemClock.uptimeMillis();
                MotionEvent rel = MotionEvent.obtain(
                    downTime, upTime, MotionEvent.ACTION_BUTTON_RELEASE, 1, props, coords,
                    0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_MOUSE, 0);
                try { setActionButtonMethod.invoke(rel, button); } catch (Throwable ignored) {}
                injectEvent(rel, displayId);
                rel.recycle();
            }

            long upTime = SystemClock.uptimeMillis();
            MotionEvent up = MotionEvent.obtain(
                downTime, upTime, MotionEvent.ACTION_UP, 1, props, coords,
                0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_MOUSE, 0);
            injectEvent(up, displayId);
            up.recycle();
        }
    }

    /**
     * Queries {@code width height dpi rotation} directly from {@code DisplayManager} in &lt;1 ms.
     */
    @SuppressWarnings("deprecation")
    private static String queryDisplayInfoLine(int displayId) {
        if (displayId > 0) {
            VirtualDisplayManager.ManagedDisplay managed = VirtualDisplayManager.get(displayId);
            if (managed != null) {
                int rot = VirtualDisplayManager.queryRotation(shellContext, displayId);
                return "OK " + managed.width + " " + managed.height + " " + managed.dpi + " " + rot;
            }
        }
        int w = 1080;
        int h = 1920;
        int dpi = 420;
        int rot = 0;
        if (shellContext != null) {
            try {
                DisplayManager dm = VirtualDisplayManager.getDisplayManager(shellContext);
                Display d = dm.getDisplay(displayId >= 0 ? displayId : Display.DEFAULT_DISPLAY);
                if (d != null) {
                    Point p = new Point();
                    d.getRealSize(p);
                    if (p.x > 0 && p.y > 0) {
                        w = p.x;
                        h = p.y;
                    }
                    android.util.DisplayMetrics dmMetrics = new android.util.DisplayMetrics();
                    d.getRealMetrics(dmMetrics);
                    if (dmMetrics.densityDpi > 0) {
                        dpi = dmMetrics.densityDpi;
                    }
                    rot = d.getRotation();
                }
            } catch (Throwable ignored) {}
        }
        return "OK " + w + " " + h + " " + dpi + " " + rot;
    }

    /**
     * Force-stops a package directly in-process via {@code IActivityManager.forceStopPackage}.
     */
    private static void forceStopInProcess(String pkg) throws Exception {
        Class<?> amnCls = Class.forName("android.app.ActivityManagerNative");
        Object am = amnCls.getDeclaredMethod("getDefault").invoke(null);
        Method stop = am.getClass().getMethod("forceStopPackage", String.class, int.class);
        stop.invoke(am, pkg, -2); // UserHandle.USER_CURRENT
    }

    /**
     * Resolves a package's numeric UID directly via {@code PackageManager.getPackageUid} in &lt;1 ms.
     */
    @SuppressWarnings("deprecation")
    private static int resolvePackageUidInProcess(String pkg) throws Exception {
        if (shellContext == null) {
            throw new IllegalStateException("ShellContext unavailable");
        }
        return shellContext.getPackageManager().getPackageUid(pkg, 0);
    }

    /**
     * Real-time single-frame touch injection ({@code down}/{@code move}/{@code up}) for 60-120 Hz
     * live pointer tracking over a persistent keep-alive helper socket.
     */
    private static void injectLiveTouchEvent(String action, float x, float y, int displayId) throws Exception {
        int normDisp = displayId < 0 ? Display.DEFAULT_DISPLAY : displayId;
        synchronized (inputLockFor(normDisp)) {
            if (injectEventsDenied && uhidAvailable) {
                UhidManager.ensureAutoTouchOpen(shellContext, displayId);
                int[] dims = queryDisplayDimensions(displayId);
                int nx = Math.round((x / Math.max(1f, dims[0])) * 32767f);
                int ny = Math.round((y / Math.max(1f, dims[1])) * 32767f);
                boolean isDown = "down".equals(action) || "move".equals(action);
                UhidManager.sendTouchFrame(UhidManager.AUTO_TOUCH_ID, isDown, nx, ny);
                return;
            }
            long now = SystemClock.uptimeMillis();
            int motionAction;
            long downTime;
            if ("down".equals(action)) {
                motionAction = MotionEvent.ACTION_DOWN;
                downTime = now;
                LIVE_TOUCH_DOWN_MS.put(normDisp, downTime);
            } else if ("move".equals(action)) {
                motionAction = MotionEvent.ACTION_MOVE;
                Long prev = LIVE_TOUCH_DOWN_MS.get(normDisp);
                downTime = prev != null ? prev : now;
            } else if ("up".equals(action) || "cancel".equals(action)) {
                motionAction = "cancel".equals(action) ? MotionEvent.ACTION_CANCEL : MotionEvent.ACTION_UP;
                Long prev = LIVE_TOUCH_DOWN_MS.remove(normDisp);
                downTime = prev != null ? prev : now;
            } else {
                throw new IllegalArgumentException("unknown TOUCH_EVENT action: " + action);
            }
            MotionEvent ev = MotionEvent.obtain(downTime, now, motionAction, x, y, 0);
            ev.setSource(InputDevice.SOURCE_TOUCHSCREEN);
            try {
                // Async injection matches scrcpy and avoids InputDispatcher stalls at 60-120 Hz.
                injectEventAsync(ev, displayId);
            } finally {
                ev.recycle();
            }
        }
    }

    /**
     * Launches an app directly in-process via {@code IActivityManager.startActivityAsUser} with
     * optional {@code ActivityOptions.setLaunchDisplayId}, avoiding {@code am start} subprocess fork.
     */
    private static int startAppInProcess(String pkg, String activity, int displayId) throws Exception {
        Intent intent = new Intent(Intent.ACTION_MAIN);
        intent.addCategory(Intent.CATEGORY_LAUNCHER);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (activity != null && !activity.isEmpty()) {
            String fullAct = activity.startsWith(".") ? (pkg + activity) : activity;
            intent.setComponent(new ComponentName(pkg, fullAct));
        } else {
            intent.setPackage(pkg);
            if (shellContext != null) {
                Intent launch = shellContext.getPackageManager().getLaunchIntentForPackage(pkg);
                if (launch != null) {
                    intent = launch;
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                }
            }
        }

        Bundle opts = null;
        if (displayId >= 0 && Build.VERSION.SDK_INT >= 26) {
            ActivityOptions ao = ActivityOptions.makeBasic();
            ao.setLaunchDisplayId(displayId);
            opts = ao.toBundle();
        }

        Class<?> amnCls = Class.forName("android.app.ActivityManagerNative");
        Object am = amnCls.getDeclaredMethod("getDefault").invoke(null);
        Class<?> iAppThreadCls = Class.forName("android.app.IApplicationThread");
        Class<?> profilerInfoCls = Class.forName("android.app.ProfilerInfo");
        Method startAct = am.getClass().getMethod(
            "startActivityAsUser",
            iAppThreadCls, String.class, Intent.class, String.class,
            IBinder.class, String.class, int.class, int.class,
            profilerInfoCls, Bundle.class, int.class
        );
        Object res = startAct.invoke(
            am,
            null,
            ShellContext.SHELL_PACKAGE,
            intent,
            null,
            null,
            null,
            0,
            0,
            null,
            opts,
            -2 // UserHandle.USER_CURRENT
        );
        return (res instanceof Integer) ? (Integer) res : 0;
    }

    /**
     * Builds the structured hardware diagnostic payload for {@code papz-mobile doctor --hw-report},
     * verifying Android 13–18 Beta reflection hooks, 3-tier codecs, `/dev/uhid`, and OLED power.
     */
    private static String buildHwProbeJson() {
        String socMfr = "";
        String socModel = "";
        if (Build.VERSION.SDK_INT >= 31) {
            try { socMfr = Build.SOC_MANUFACTURER != null ? Build.SOC_MANUFACTURER : ""; } catch (Throwable ignored) {}
            try { socModel = Build.SOC_MODEL != null ? Build.SOC_MODEL : ""; } catch (Throwable ignored) {}
        }
        String securityPatch = "";
        try { securityPatch = Build.VERSION.SECURITY_PATCH != null ? Build.VERSION.SECURITY_PATCH : ""; } catch (Throwable ignored) {}
        String abi = (Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0) ? Build.SUPPORTED_ABIS[0] : "";

        boolean uhid = UhidManager.probeAvailable();
        uhidAvailable = uhid;
        boolean dispPower = DisplayPower.hasDisplayPowerSupport();
        displayPowerAvailable = dispPower;
        boolean dispCtrl = DisplayPower.hasDisplayControl();
        boolean pwrMgr = DisplayPower.hasPowerManagerSupport();
        boolean dispWinMon = VideoStreamer.probeDisplayWindowListener();
        int uid = -1;
        try { uid = Os.getuid(); } catch (Throwable ignored) {}

        List<String> inproc = VideoStreamer.listInprocCodecs();
        StringBuilder inprocJson = new StringBuilder("[");
        for (int i = 0; i < inproc.size(); i++) {
            if (i > 0) inprocJson.append(',');
            inprocJson.append('"').append(escapeJson(inproc.get(i))).append('"');
        }
        inprocJson.append(']');

        String encodersRaw = VideoStreamer.listHardwareEncoders();
        StringBuilder encJson = new StringBuilder("[");
        boolean firstEnc = true;
        for (String line : encodersRaw.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            if (!firstEnc) encJson.append(',');
            firstEnc = false;
            encJson.append('"').append(escapeJson(trimmed)).append('"');
        }
        encJson.append(']');

        return "{\"ok\":true"
            + ",\"helper_version\":\"" + VERSION + "\""
            + ",\"brand\":\"" + escapeJson(Build.BRAND) + "\""
            + ",\"manufacturer\":\"" + escapeJson(Build.MANUFACTURER) + "\""
            + ",\"model\":\"" + escapeJson(Build.MODEL) + "\""
            + ",\"device\":\"" + escapeJson(Build.DEVICE) + "\""
            + ",\"hardware\":\"" + escapeJson(Build.HARDWARE) + "\""
            + ",\"board\":\"" + escapeJson(Build.BOARD) + "\""
            + ",\"soc_manufacturer\":\"" + escapeJson(socMfr) + "\""
            + ",\"soc_model\":\"" + escapeJson(socModel) + "\""
            + ",\"abi\":\"" + escapeJson(abi) + "\""
            + ",\"api\":" + Build.VERSION.SDK_INT
            + ",\"release\":\"" + escapeJson(Build.VERSION.RELEASE) + "\""
            + ",\"codename\":\"" + escapeJson(Build.VERSION.CODENAME) + "\""
            + ",\"security_patch\":\"" + escapeJson(securityPatch) + "\""
            + ",\"uid\":" + uid
            + ",\"shell_ctx\":" + (shellContext != null)
            + ",\"input\":" + (injectInputEventMethod != null)
            + ",\"uiauto\":" + (uiAutomation != null)
            + ",\"uhid_available\":" + uhid
            + ",\"display_power_available\":" + dispPower
            + ",\"display_control_available\":" + dispCtrl
            + ",\"power_manager_available\":" + pwrMgr
            + ",\"display_window_listener_available\":" + dispWinMon
            + ",\"desktop_mode_flag_supported\":" + (Build.VERSION.SDK_INT >= 37)
            + ",\"audio_voice_comm_supported\":" + (Build.VERSION.SDK_INT >= 34)
            + ",\"android18_lockfree_mq_safe\":true"
            + ",\"inproc_codecs\":" + inprocJson
            + ",\"encoders\":" + encJson
            + "}";
    }

    private static void injectKey(int keyCode, int metaState, int displayId) throws Exception {
        long now = SystemClock.uptimeMillis();
        KeyEvent down = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0, metaState,
            KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        KeyEvent up = new KeyEvent(now, now + 10L, KeyEvent.ACTION_UP, keyCode, 0, metaState,
            KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD);
        // Async FIFO injection avoids blocking on SystemUI animations (e.g. volume HUD).
        injectEventAsync(down, displayId);
        injectEventAsync(up, displayId);
    }

    private static void injectTap(float x, float y, long durationMs, int displayId) throws Exception {
        synchronized (inputLockFor(displayId)) {
            if (injectEventsDenied && uhidAvailable) {
                injectTapViaAutoUhid(x, y, durationMs, displayId);
                return;
            }
            try {
                injectTapUnlocked(x, y, durationMs, displayId);
            } catch (SecurityException se) {
                if (injectEventsDenied && uhidAvailable) {
                    injectTapViaAutoUhid(x, y, durationMs, displayId);
                    return;
                }
                throw se;
            }
        }
    }

    @SuppressWarnings("deprecation")
    private static int[] queryDisplayDimensions(int displayId) {
        if (displayId > 0) {
            VirtualDisplayManager.ManagedDisplay managed = VirtualDisplayManager.get(displayId);
            if (managed != null) {
                return new int[] { managed.width, managed.height };
            }
        }
        if (shellContext != null) {
            try {
                DisplayManager dm = VirtualDisplayManager.getDisplayManager(shellContext);
                Display d = dm.getDisplay(displayId >= 0 ? displayId : Display.DEFAULT_DISPLAY);
                if (d != null) {
                    Point p = new Point();
                    d.getRealSize(p);
                    if (p.x > 0 && p.y > 0) {
                        return new int[] { p.x, p.y };
                    }
                }
            } catch (Throwable ignored) {}
        }
        return new int[] { 1080, 1920 };
    }

    private static void injectTapViaAutoUhid(float x, float y, long durationMs, int displayId) throws Exception {
        UhidManager.ensureAutoTouchOpen(shellContext, displayId);
        int[] dims = queryDisplayDimensions(displayId);
        int nx = Math.round((x / Math.max(1f, dims[0])) * 32767f);
        int ny = Math.round((y / Math.max(1f, dims[1])) * 32767f);
        UhidManager.sendTouchTap(UhidManager.AUTO_TOUCH_ID, nx, ny, durationMs);
    }

    private static void injectTapUnlocked(float x, float y, long durationMs, int displayId) throws Exception {
        long down = SystemClock.uptimeMillis();
        MotionEvent evDown = MotionEvent.obtain(down, down, MotionEvent.ACTION_DOWN, x, y, 0);
        evDown.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        injectEventAsync(evDown, displayId);
        evDown.recycle();

        if (durationMs > 25L) {
            Thread.sleep(Math.min(durationMs, 10_000L));
        }
        long up = SystemClock.uptimeMillis();
        MotionEvent evUp = MotionEvent.obtain(down, up, MotionEvent.ACTION_UP, x, y, 0);
        evUp.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        injectEvent(evUp, displayId);
        evUp.recycle();
    }

    private static void injectDoubleTap(float x, float y, int displayId) throws Exception {
        synchronized (inputLockFor(displayId)) {
            injectTapUnlocked(x, y, 20L, displayId);
            Thread.sleep(60L);
            injectTapUnlocked(x, y, 20L, displayId);
        }
    }

    private static void injectSwipe(float x1, float y1, float x2, float y2, long durationMs, int displayId) throws Exception {
        long dur = Math.max(50L, Math.min(durationMs, 5_000L));
        int steps = (int) Math.max(4, Math.min(30, dur / 16));
        synchronized (inputLockFor(displayId)) {
            if (injectEventsDenied && uhidAvailable) {
                injectSwipeViaAutoUhid(x1, y1, x2, y2, dur, displayId);
                return;
            }
            try {
                long down = SystemClock.uptimeMillis();
                MotionEvent evDown = MotionEvent.obtain(down, down, MotionEvent.ACTION_DOWN, x1, y1, 0);
                evDown.setSource(InputDevice.SOURCE_TOUCHSCREEN);
                injectEvent(evDown, displayId);
                evDown.recycle();

                for (int i = 1; i <= steps; i++) {
                    float t = (float) i / (float) steps;
                    float cx = x1 + (x2 - x1) * t;
                    float cy = y1 + (y2 - y1) * t;
                    Thread.sleep(dur / steps);
                    long now = SystemClock.uptimeMillis();
                    MotionEvent move = MotionEvent.obtain(down, now, MotionEvent.ACTION_MOVE, cx, cy, 0);
                    move.setSource(InputDevice.SOURCE_TOUCHSCREEN);
                    injectEvent(move, displayId);
                    move.recycle();
                }
                long up = SystemClock.uptimeMillis();
                MotionEvent evUp = MotionEvent.obtain(down, up, MotionEvent.ACTION_UP, x2, y2, 0);
                evUp.setSource(InputDevice.SOURCE_TOUCHSCREEN);
                injectEvent(evUp, displayId);
                evUp.recycle();
            } catch (SecurityException se) {
                if (injectEventsDenied && uhidAvailable) {
                    injectSwipeViaAutoUhid(x1, y1, x2, y2, dur, displayId);
                    return;
                }
                throw se;
            }
        }
    }

    private static void injectSwipeViaAutoUhid(
        float x1,
        float y1,
        float x2,
        float y2,
        long durationMs,
        int displayId
    ) throws Exception {
        UhidManager.ensureAutoTouchOpen(shellContext, displayId);
        int[] dims = queryDisplayDimensions(displayId);
        float w = Math.max(1f, dims[0]);
        float h = Math.max(1f, dims[1]);
        UhidManager.sendTouchSwipe(
            UhidManager.AUTO_TOUCH_ID,
            Math.round((x1 / w) * 32767f),
            Math.round((y1 / h) * 32767f),
            Math.round((x2 / w) * 32767f),
            Math.round((y2 / h) * 32767f),
            durationMs
        );
    }

    private static void injectDrag(float x1, float y1, float x2, float y2, long durationMs, int displayId) throws Exception {
        long dur = Math.max(100L, Math.min(durationMs, 10_000L));
        int steps = (int) Math.max(6, Math.min(60, dur / 16));
        synchronized (inputLockFor(displayId)) {
            long down = SystemClock.uptimeMillis();
            MotionEvent evDown = MotionEvent.obtain(down, down, MotionEvent.ACTION_DOWN, x1, y1, 0);
            evDown.setSource(InputDevice.SOURCE_TOUCHSCREEN);
            injectEvent(evDown, displayId);
            evDown.recycle();

            // Hold 300ms so Android long-press / drag recognizers engage before moving.
            Thread.sleep(150L);
            MotionEvent hold1 = MotionEvent.obtain(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE, x1, y1, 0);
            hold1.setSource(InputDevice.SOURCE_TOUCHSCREEN);
            injectEvent(hold1, displayId);
            hold1.recycle();
            Thread.sleep(150L);

            for (int i = 1; i <= steps; i++) {
                float t = (float) i / (float) steps;
                float cx = x1 + (x2 - x1) * t;
                float cy = y1 + (y2 - y1) * t;
                Thread.sleep(dur / steps);
                long now = SystemClock.uptimeMillis();
                MotionEvent move = MotionEvent.obtain(down, now, MotionEvent.ACTION_MOVE, cx, cy, 0);
                move.setSource(InputDevice.SOURCE_TOUCHSCREEN);
                injectEvent(move, displayId);
                move.recycle();
            }
            long up = SystemClock.uptimeMillis();
            MotionEvent evUp = MotionEvent.obtain(down, up, MotionEvent.ACTION_UP, x2, y2, 0);
            evUp.setSource(InputDevice.SOURCE_TOUCHSCREEN);
            injectEvent(evUp, displayId);
            evUp.recycle();
        }
    }

    private static void injectPinch(float cx, float cy, float startDist, float endDist, long durationMs, int displayId) throws Exception {
        long dur = Math.max(80L, Math.min(durationMs, 5_000L));
        float startHalf = Math.max(2f, startDist / 2.0f);
        float endHalf = Math.max(2f, endDist / 2.0f);
        int steps = (int) Math.max(6, Math.min(60, dur / 16));

        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[2];
        props[0] = new MotionEvent.PointerProperties();
        props[0].id = 0;
        props[0].toolType = MotionEvent.TOOL_TYPE_FINGER;
        props[1] = new MotionEvent.PointerProperties();
        props[1].id = 1;
        props[1].toolType = MotionEvent.TOOL_TYPE_FINGER;

        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[2];
        coords[0] = new MotionEvent.PointerCoords();
        coords[0].pressure = 1.0f;
        coords[0].size = 1.0f;
        coords[1] = new MotionEvent.PointerCoords();
        coords[1].pressure = 1.0f;
        coords[1].size = 1.0f;

        synchronized (inputLockFor(displayId)) {
            long downTime = SystemClock.uptimeMillis();

            // 1. Primary finger down
            setPinchCoords(coords, cx, cy, startHalf);
            MotionEvent down0 = MotionEvent.obtain(
                downTime, downTime, MotionEvent.ACTION_DOWN, 1, props, coords,
                0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
            injectEvent(down0, displayId);
            down0.recycle();

            // 2. Second finger down
            long p2DownTime = SystemClock.uptimeMillis();
            MotionEvent down1 = MotionEvent.obtain(
                downTime, p2DownTime,
                MotionEvent.ACTION_POINTER_DOWN | (1 << MotionEvent.ACTION_POINTER_INDEX_SHIFT),
                2, props, coords,
                0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
            injectEvent(down1, displayId);
            down1.recycle();

            // 3. Interpolated two-finger move
            for (int i = 1; i <= steps; i++) {
                float t = (float) i / (float) steps;
                float half = startHalf + (endHalf - startHalf) * t;
                Thread.sleep(dur / steps);
                setPinchCoords(coords, cx, cy, half);
                MotionEvent move = MotionEvent.obtain(
                    downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE,
                    2, props, coords,
                    0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
                injectEvent(move, displayId);
                move.recycle();
            }

            // 4. Second finger up
            setPinchCoords(coords, cx, cy, endHalf);
            MotionEvent up1 = MotionEvent.obtain(
                downTime, SystemClock.uptimeMillis(),
                MotionEvent.ACTION_POINTER_UP | (1 << MotionEvent.ACTION_POINTER_INDEX_SHIFT),
                2, props, coords,
                0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
            injectEvent(up1, displayId);
            up1.recycle();

            // 5. Primary finger up
            MotionEvent up0 = MotionEvent.obtain(
                downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_UP,
                1, props, coords,
                0, 0, 1.0f, 1.0f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
            injectEvent(up0, displayId);
            up0.recycle();
        }
    }

    private static void setPinchCoords(MotionEvent.PointerCoords[] coords, float cx, float cy, float half) {
        coords[0].x = Math.max(0f, cx - half);
        coords[0].y = cy;
        coords[1].x = Math.max(0f, cx + half);
        coords[1].y = cy;
    }

    /**
     * 3-tier Unicode/emoji text injection (never uses deprecated {@code ACTION_MULTIPLE}):
     * (a) Focused {@code AccessibilityNodeInfo} {@code ACTION_SET_TEXT} when clearing or non-ASCII/long;
     * (b) Pure printable ASCII via {@code KeyCharacterMap.VIRTUAL_KEYBOARD};
     * (c) Atomic clipboard save -> set -> {@code KEYCODE_PASTE} (with {@code Ctrl+V} fallback) -> restore.
     */
    @SuppressWarnings("deprecation")
    private static void injectUnicodeText(String text, boolean clear, int displayId) throws Exception {
        synchronized (inputLockFor(displayId)) {
            boolean ascii = isPurePrintableAscii(text);
            AccessibilityNodeInfo focused = findFocusedInputNode(displayId);
            try {
                // Tier (a): Direct AccessibilityNodeInfo ACTION_SET_TEXT
                if (focused != null && focused.isEditable() && (clear || !ascii || text.length() > 32)) {
                    String payload = text;
                    if (!clear) {
                        String existing = readNonHintNodeText(focused);
                        if (!existing.isEmpty()) {
                            payload = existing + text;
                        }
                    }
                    Bundle args = new Bundle();
                    args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, payload);
                    if (focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                        return;
                    }
                }

                // If caller asked to clear and Tier (a) did not handle it (e.g. WebView/Flutter), clear via Ctrl+A + Del.
                if (clear) {
                    injectKey(KeyEvent.KEYCODE_A, KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON, displayId);
                    injectKey(KeyEvent.KEYCODE_DEL, 0, displayId);
                    if (text.isEmpty()) {
                        return;
                    }
                } else if (text.isEmpty()) {
                    return;
                }

                // Tier (b): Pure printable ASCII via KeyCharacterMap.VIRTUAL_KEYBOARD
                if (ascii) {
                    KeyCharacterMap kcm = KeyCharacterMap.load(KeyCharacterMap.VIRTUAL_KEYBOARD);
                    KeyEvent[] events = kcm.getEvents(text.toCharArray());
                    if (events != null) {
                        for (KeyEvent ev : events) {
                            ev.setSource(InputDevice.SOURCE_KEYBOARD);
                            injectEvent(ev, displayId);
                        }
                        return;
                    }
                }

                // Tier (c): Atomic clipboard save -> paste -> restore for Unicode/emoji on custom/WebView/Flutter editors
                injectViaClipboardPaste(text, focused, displayId);
            } finally {
                safeRecycle(focused);
            }
        }
    }

    private static void injectViaClipboardPaste(String text, AccessibilityNodeInfo focused, int displayId) throws Exception {
        synchronized (CLIPBOARD_LOCK) {
            if (clipboardManager == null) {
                throw new IllegalStateException("ClipboardManager unavailable for Unicode paste fallback");
            }
            ClipData prevClip = null;
            try {
                prevClip = clipboardManager.getPrimaryClip();
            } catch (Throwable ignored) {}

            String beforeText = null;
            boolean canVerifyText = focused != null && !focused.isPassword();
            if (canVerifyText) {
                beforeText = readNonHintNodeText(focused);
            }

            try {
                clipboardManager.setPrimaryClip(ClipData.newPlainText("papz", text));
                boolean pasteSent = false;
                try {
                    injectKey(KeyEvent.KEYCODE_PASTE, 0, displayId);
                    pasteSent = true;
                } catch (Throwable ignored) {}

                Thread.sleep(40L);

                boolean needsCtrlV = !pasteSent;
                if (!needsCtrlV && canVerifyText) {
                    try {
                        focused.refresh();
                        String afterText = readNonHintNodeText(focused);
                        if (afterText.equals(beforeText)) {
                            needsCtrlV = true;
                        }
                    } catch (Throwable ignored) {}
                }
                if (needsCtrlV) {
                    injectKey(KeyEvent.KEYCODE_V, KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON, displayId);
                    Thread.sleep(40L);
                }
            } finally {
                restoreClip(prevClip);
            }
        }
    }

    private static void restoreClip(ClipData prevClip) {
        if (clipboardManager == null) return;
        try {
            if (prevClip != null) {
                clipboardManager.setPrimaryClip(prevClip);
            } else if (Build.VERSION.SDK_INT >= 28) {
                clipboardManager.clearPrimaryClip();
            } else {
                clipboardManager.setPrimaryClip(ClipData.newPlainText("", ""));
            }
        } catch (Throwable ignored) {}
    }

    private static String getClipboardText() {
        synchronized (CLIPBOARD_LOCK) {
            if (clipboardManager == null) {
                throw new IllegalStateException("ClipboardManager unavailable (ShellContext=" + (shellContext != null) + ")");
            }
            ClipData clip = clipboardManager.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0) {
                return "";
            }
            ClipData.Item item = clip.getItemAt(0);
            if (item == null) return "";
            CharSequence cs = item.getText();
            if (cs != null) return cs.toString();
            if (shellContext != null) {
                CharSequence coerced = item.coerceToText(shellContext);
                return coerced != null ? coerced.toString() : "";
            }
            return "";
        }
    }

    private static void setClipboardText(String text) {
        synchronized (CLIPBOARD_LOCK) {
            if (clipboardManager == null) {
                throw new IllegalStateException("ClipboardManager unavailable (ShellContext=" + (shellContext != null) + ")");
            }
            if (text.isEmpty() && Build.VERSION.SDK_INT >= 28) {
                clipboardManager.clearPrimaryClip();
            } else {
                clipboardManager.setPrimaryClip(ClipData.newPlainText("papz", text));
            }
        }
    }

    private static void hideKeyboard() throws Exception {
        if (!isImeWindowVisible()) {
            return;
        }
        // Best-effort InputMethodManager dismissal via ShellContext first.
        if (shellContext != null) {
            try {
                InputMethodManager imm = (InputMethodManager) shellContext.getSystemService(Context.INPUT_METHOD_SERVICE);
                if (imm != null) {
                    imm.hideSoftInputFromWindow(null, 0);
                    Thread.sleep(60L);
                    if (!isImeWindowVisible()) {
                        return;
                    }
                }
            } catch (Throwable ignored) {}
        }
        // Reliable fallback: send KEYCODE_BACK only because we verified an IME window is visible.
        synchronized (inputLockFor(Display.DEFAULT_DISPLAY)) {
            if (isImeWindowVisible()) {
                injectKey(KeyEvent.KEYCODE_BACK, 0, -1);
            }
        }
    }

    @SuppressWarnings("deprecation")
    private static boolean isImeWindowVisible() {
        if (uiAutomation == null) return false;
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                SparseArray<List<AccessibilityWindowInfo>> all = uiAutomation.getWindowsOnAllDisplays();
                if (all != null) {
                    for (int i = 0; i < all.size(); i++) {
                        List<AccessibilityWindowInfo> list = all.valueAt(i);
                        if (list == null) continue;
                        for (AccessibilityWindowInfo win : list) {
                            if (win == null) continue;
                            boolean isIme = win.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD;
                            if (isIme) {
                                Rect r = new Rect();
                                win.getBoundsInScreen(r);
                                if (!r.isEmpty()) return true;
                            }
                        }
                    }
                    return false;
                }
            }
            List<AccessibilityWindowInfo> wins = uiAutomation.getWindows();
            if (wins != null) {
                for (AccessibilityWindowInfo win : wins) {
                    if (win != null && win.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                        Rect r = new Rect();
                        win.getBoundsInScreen(r);
                        if (!r.isEmpty()) return true;
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private static String formatEventsSince(long sinceSeq, int displayFilter) {
        long latest;
        StringBuilder json = new StringBuilder(512);
        json.append('[');
        synchronized (EVENT_RING_LOCK) {
            latest = eventSeq;
            boolean first = true;
            for (EventItem item : EVENT_RING) {
                if (item.seq <= sinceSeq) continue;
                if (displayFilter >= 0 && item.displayId != displayFilter) continue;
                if (!first) json.append(',');
                first = false;
                json.append("{\"seq\":").append(item.seq)
                    .append(",\"timestamp_ms\":").append(item.timestampMs);
                if (item.displayId >= 0) {
                    json.append(",\"display_id\":").append(item.displayId);
                }
                json.append(",\"event_type\":\"").append(escapeJson(item.eventType)).append('"')
                    .append(",\"package\":\"").append(escapeJson(item.pkg)).append('"')
                    .append(",\"text\":\"").append(escapeJson(item.text)).append("\"}");
            }
        }
        json.append(']');
        String b64 = Base64.encodeToString(json.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
        return "OK " + latest + " " + b64;
    }

    private static AccessibilityNodeInfo findFocusedInputNode(int displayId) {
        if (uiAutomation == null) return null;
        if (displayId > 0) {
            List<WindowEntry> wins = collectWindows(displayId);
            AccessibilityNodeInfo found = null;
            for (WindowEntry entry : wins) {
                AccessibilityNodeInfo root = null;
                try {
                    if (found == null) {
                        root = entry.window.getRoot();
                        if (root != null) {
                            found = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    safeRecycle(root);
                    safeRecycleWindow(entry.window);
                }
            }
            return found;
        }
        try {
            AccessibilityNodeInfo focused = uiAutomation.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (focused != null) return focused;
        } catch (Throwable ignored) {}
        try {
            AccessibilityNodeInfo root = uiAutomation.getRootInActiveWindow();
            if (root != null) {
                try {
                    return root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                } finally {
                    safeRecycle(root);
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static String readNonHintNodeText(AccessibilityNodeInfo node) {
        if (node == null) return "";
        try {
            if (Build.VERSION.SDK_INT >= 26 && node.isShowingHintText()) {
                return "";
            }
        } catch (Throwable ignored) {}
        CharSequence text = node.getText();
        if (text == null) return "";
        String s = text.toString();
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                CharSequence hint = node.getHintText();
                if (hint != null && s.equals(hint.toString())) {
                    return "";
                }
            } catch (Throwable ignored) {}
        }
        return s;
    }

    private static boolean isPurePrintableAscii(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static byte[] captureFastPng() throws Exception {
        if (uiAutomation == null) {
            throw new IllegalStateException("UiAutomation unavailable: " + uiAutomationErr);
        }
        Bitmap bmp = uiAutomation.takeScreenshot();
        if (bmp == null) {
            throw new IllegalStateException("takeScreenshot returned null (protected surface or screen off)");
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256 * 1024);
            bmp.compress(Bitmap.CompressFormat.PNG, 100, baos);
            return baos.toByteArray();
        } finally {
            bmp.recycle();
        }
    }

    @SuppressWarnings("deprecation")
    private static byte[] captureFastWebp(int maxDim, int quality) throws Exception {
        if (uiAutomation == null) {
            throw new IllegalStateException("UiAutomation unavailable: " + uiAutomationErr);
        }
        Bitmap raw = uiAutomation.takeScreenshot();
        if (raw == null) {
            throw new IllegalStateException("takeScreenshot returned null (protected surface or screen off)");
        }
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
            int outW = target.getWidth();
            int outH = target.getHeight();
            int q = Math.max(40, Math.min(100, quality));
            Bitmap.CompressFormat fmt;
            if (Build.VERSION.SDK_INT >= 30) {
                fmt = (q >= 100) ? Bitmap.CompressFormat.WEBP_LOSSLESS : Bitmap.CompressFormat.WEBP_LOSSY;
            } else {
                fmt = Bitmap.CompressFormat.WEBP;
            }
            ByteArrayOutputStream baos = new ByteArrayOutputStream(32 * 1024);
            DataOutputStream header = new DataOutputStream(baos);
            header.writeInt(outW);
            header.writeInt(outH);
            header.flush();
            target.compress(fmt, q, baos);
            return baos.toByteArray();
        } finally {
            if (target != raw) {
                target.recycle();
            }
            raw.recycle();
        }
    }

    /**
     * Fast 64-bit FNV-1a sampled pixel fingerprint (~0.3 ms for 1080x2400) enabling true
     * {@code UNCHANGED <seq>} zero-encode / zero-wire skips on physical Display 0.
     */
    private static long computeBitmapHash64(Bitmap bmp) {
        int w = bmp.getWidth();
        int h = bmp.getHeight();
        long hash = 0xcbf29ce484222325L;
        hash ^= w; hash *= 0x100000001b3L;
        hash ^= h; hash *= 0x100000001b3L;
        int rowStep = Math.max(1, h / 64);
        int colStep = Math.max(1, w / 32);
        int[] rowBuf = new int[w];
        for (int y = 0; y < h; y += rowStep) {
            bmp.getPixels(rowBuf, 0, w, 0, y, w, 1);
            for (int x = 0; x < w; x += colStep) {
                hash ^= (rowBuf[x] & 0xFFFFFFFFL);
                hash *= 0x100000001b3L;
            }
        }
        return hash == 0L ? 1L : hash;
    }

    private static byte[] captureSmartWebp(int maxDim, int quality, int displayId, long ifNewerThanSeq) throws Exception {
        if (displayId >= 0 && VirtualDisplayManager.get(displayId) != null) {
            return VirtualDisplayManager.captureSmartWebp(displayId, maxDim, quality, ifNewerThanSeq);
        }
        if (uiAutomation == null) {
            throw new IllegalStateException("UiAutomation unavailable: " + uiAutomationErr);
        }
        Bitmap raw = uiAutomation.takeScreenshot();
        if (raw == null) {
            throw new IllegalStateException("takeScreenshot returned null (protected surface or screen off)");
        }
        try {
            long hash = computeBitmapHash64(raw);
            long seq;
            synchronized (DISPLAY0_HASH_LOCK) {
                if (hash == lastDisplay0Hash && lastDisplay0Seq > 0L) {
                    if (ifNewerThanSeq >= lastDisplay0Seq && ifNewerThanSeq > 0L) {
                        return ("UNCHANGED " + lastDisplay0Seq).getBytes(StandardCharsets.UTF_8);
                    }
                    seq = lastDisplay0Seq;
                } else {
                    lastDisplay0Hash = hash;
                    lastDisplay0Seq = DISPLAY0_CAPTURE_SEQ.incrementAndGet();
                    seq = lastDisplay0Seq;
                }
            }
            byte[] webp = VirtualDisplayManager.encodeWebp(raw, maxDim, quality);
            return VirtualDisplayManager.buildSmartOkFrame(seq, webp);
        } finally {
            raw.recycle();
        }
    }

    @SuppressWarnings("deprecation")
    private static String dumpMultiWindowUiXml(int displayFilter) throws Exception {
        if (uiAutomation == null) {
            throw new IllegalStateException("UiAutomation unavailable: " + uiAutomationErr);
        }
        int rotation = displayFilter > 0
            ? VirtualDisplayManager.queryRotation(shellContext, displayFilter)
            : queryDisplayRotation();
        List<WindowEntry> windows = collectWindows(displayFilter);

        StringBuilder sb = new StringBuilder(24 * 1024);
        sb.append("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>");

        if (!windows.isEmpty()) {
            sb.append("<hierarchy rotation=\"").append(rotation).append("\" multi_window=\"true\">");
            int emitted = 0;
            for (WindowEntry entry : windows) {
                AccessibilityNodeInfo root = null;
                try {
                    root = entry.window.getRoot();
                    if (root == null) continue;
                    sb.append("<window id=\"").append(entry.window.getId()).append('"')
                        .append(" display=\"").append(entry.displayId).append('"')
                        .append(" type=\"").append(windowTypeName(entry.window.getType())).append('"')
                        .append(" active=\"").append(entry.window.isActive()).append('"')
                        .append(" focused=\"").append(entry.window.isFocused()).append('"')
                        .append(" title=\"").append(escapeXml(entry.window.getTitle())).append("\">");
                    appendNodeXml(sb, root, 0, 0);
                    sb.append("</window>");
                    emitted++;
                } finally {
                    safeRecycle(root);
                    safeRecycleWindow(entry.window);
                }
            }
            if (emitted > 0) {
                sb.append("</hierarchy>");
                return sb.toString();
            }
            // Fall through if all windows had null roots.
            sb.setLength(0);
            sb.append("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>");
        }

        // Never leak Display 0's active window when caller explicitly targeted a non-zero display.
        if (displayFilter > 0) {
            sb.append("<hierarchy rotation=\"").append(rotation).append("\" multi_window=\"true\"></hierarchy>");
            return sb.toString();
        }

        // Last fallback: single active window root on Display 0.
        AccessibilityNodeInfo root = uiAutomation.getRootInActiveWindow();
        if (root == null) {
            throw new IllegalStateException("getRootInActiveWindow returned null");
        }
        try {
            sb.append("<hierarchy rotation=\"").append(rotation).append("\" multi_window=\"true\">");
            sb.append("<window id=\"0\" display=\"0\" type=\"application\" active=\"true\" focused=\"true\" title=\"\">");
            appendNodeXml(sb, root, 0, 0);
            sb.append("</window></hierarchy>");
            return sb.toString();
        } finally {
            safeRecycle(root);
        }
    }

    private static final class WindowEntry {
        final int displayId;
        final AccessibilityWindowInfo window;

        WindowEntry(int displayId, AccessibilityWindowInfo window) {
            this.displayId = displayId;
            this.window = window;
        }
    }

    private static List<WindowEntry> collectWindows(int displayFilter) {
        List<WindowEntry> out = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                SparseArray<List<AccessibilityWindowInfo>> all = uiAutomation.getWindowsOnAllDisplays();
                if (all != null && all.size() > 0) {
                    for (int i = 0; i < all.size(); i++) {
                        int dispId = all.keyAt(i);
                        if (displayFilter >= 0 && dispId != displayFilter) continue;
                        List<AccessibilityWindowInfo> list = all.valueAt(i);
                        if (list == null) continue;
                        for (AccessibilityWindowInfo w : list) {
                            if (w != null) {
                                out.add(new WindowEntry(dispId, w));
                            }
                        }
                    }
                    if (!out.isEmpty()) return out;
                }
            } catch (Throwable ignored) {}
        }
        if (displayFilter <= 0) {
            try {
                List<AccessibilityWindowInfo> wins = uiAutomation.getWindows();
                if (wins != null) {
                    for (AccessibilityWindowInfo w : wins) {
                        if (w != null) {
                            out.add(new WindowEntry(0, w));
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    private static String windowTypeName(int type) {
        switch (type) {
            case AccessibilityWindowInfo.TYPE_APPLICATION:
                return "application";
            case AccessibilityWindowInfo.TYPE_INPUT_METHOD:
                return "input_method";
            case AccessibilityWindowInfo.TYPE_SYSTEM:
                return "system";
            case AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY:
                return "accessibility_overlay";
            case AccessibilityWindowInfo.TYPE_SPLIT_SCREEN_DIVIDER:
                return "split_screen_divider";
            case AccessibilityWindowInfo.TYPE_MAGNIFICATION_OVERLAY:
                return "magnification_overlay";
            default:
                return "unknown";
        }
    }

    @SuppressWarnings("deprecation")
    private static int queryDisplayRotation() {
        if (shellContext == null) return 0;
        try {
            WindowManager wm = (WindowManager) shellContext.getSystemService(Context.WINDOW_SERVICE);
            if (wm != null) {
                Display disp = wm.getDefaultDisplay();
                if (disp != null) return disp.getRotation();
            }
        } catch (Throwable ignored) {}
        return 0;
    }

    private static void appendNodeXml(StringBuilder sb, AccessibilityNodeInfo node, int index, int depth) {
        if (node == null || depth > MAX_XML_DEPTH) return;
        Rect r = new Rect();
        node.getBoundsInScreen(r);
        sb.append("<node index=\"").append(index).append('"')
            .append(" text=\"").append(escapeXml(node.getText())).append('"')
            .append(" resource-id=\"").append(escapeXml(node.getViewIdResourceName())).append('"')
            .append(" class=\"").append(escapeXml(node.getClassName())).append('"')
            .append(" package=\"").append(escapeXml(node.getPackageName())).append('"')
            .append(" content-desc=\"").append(escapeXml(node.getContentDescription())).append('"')
            .append(" checkable=\"").append(node.isCheckable()).append('"')
            .append(" checked=\"").append(node.isChecked()).append('"')
            .append(" clickable=\"").append(node.isClickable()).append('"')
            .append(" enabled=\"").append(node.isEnabled()).append('"')
            .append(" focusable=\"").append(node.isFocusable()).append('"')
            .append(" focused=\"").append(node.isFocused()).append('"')
            .append(" scrollable=\"").append(node.isScrollable()).append('"')
            .append(" long-clickable=\"").append(node.isLongClickable()).append('"')
            .append(" password=\"").append(node.isPassword()).append('"')
            .append(" selected=\"").append(node.isSelected()).append('"')
            .append(" bounds=\"[").append(r.left).append(',').append(r.top)
            .append("][").append(r.right).append(',').append(r.bottom).append("]\">");
        int count = node.getChildCount();
        for (int i = 0; i < count; i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child != null) {
                try {
                    appendNodeXml(sb, child, i, depth + 1);
                } finally {
                    safeRecycle(child);
                }
            }
        }
        sb.append("</node>");
    }

    @SuppressWarnings("deprecation")
    private static void safeRecycle(AccessibilityNodeInfo node) {
        if (node == null) return;
        try { node.recycle(); } catch (Throwable ignored) {}
    }

    @SuppressWarnings("deprecation")
    private static void safeRecycleWindow(AccessibilityWindowInfo win) {
        if (win == null) return;
        try { win.recycle(); } catch (Throwable ignored) {}
    }

    private static String computeFileFnv1a64Hex(String path) {
        File f = new File(path);
        if (!f.isFile()) return "";
        long hash = 0xcbf29ce484222325L;
        byte[] buf = new byte[4096];
        try (FileInputStream fis = new FileInputStream(f)) {
            int n;
            while ((n = fis.read(buf)) != -1) {
                for (int i = 0; i < n; i++) {
                    hash ^= (buf[i] & 0xffL);
                    hash *= 0x100000001b3L;
                }
            }
            return String.format("%016x", hash);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String escapeXml(CharSequence cs) {
        if (cs == null) return "";
        String s = cs.toString();
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&': out.append("&amp;"); break;
                case '<': out.append("&lt;"); break;
                case '>': out.append("&gt;"); break;
                case '"': out.append("&quot;"); break;
                case '\'': out.append("&apos;"); break;
                default:
                    if (c >= 0x20 || c == '\t' || c == '\n' || c == '\r') out.append(c);
            }
        }
        return out.toString();
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c >= 0x20) out.append(c);
            }
        }
        return out.toString();
    }

    private static String readLine(InputStream in) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
            if (baos.size() > 64 * 1024) break;
        }
        return baos.size() == 0 && b == -1 ? null : new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static byte[] readExact(InputStream in, int len) throws Exception {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n == -1) {
                throw new IllegalStateException("unexpected EOF reading binary payload (" + off + "/" + len + " bytes)");
            }
            off += n;
        }
        return buf;
    }

    private static void writeResponse(DataOutputStream out, boolean ok, byte[] payload) throws Exception {
        out.writeByte(ok ? 0 : 1);
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }
}
