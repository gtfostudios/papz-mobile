package com.gtfostudios.papzhelper;

import android.app.UiAutomation;
import android.graphics.Bitmap;
import android.graphics.Rect;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Build;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

/**
 * Tiny on-device `app_process` helper running under ADB `shell` UID on `localabstract:papz_mobile_helper`.
 * Zero APK install required, zero network ports opened (abstract UNIX socket accessible only over ADB).
 *
 * Protocol (line request -> 4-byte big-endian status+length response):
 *   Request: "<CMD> [args...]\n"
 *   Response: 1 byte status (0=OK, 1=ERR) + 4-byte big-endian payload length + payload bytes.
 */
public final class Main {
    private static final String SOCKET_NAME = "papz_mobile_helper";
    private static final String VERSION = "0.1.7";
    private static final int INJECT_WAIT_FOR_FINISH = 2;

    private static Object inputManagerObj;
    private static Method injectInputEventMethod;
    private static UiAutomation uiAutomation;
    private static String uiAutomationErr = "";

    public static void main(String[] args) {
        try {
            if (Looper.getMainLooper() == null) {
                Looper.prepareMainLooper();
            }
            initInputManager();
            initUiAutomation();

            LocalServerSocket server = new LocalServerSocket(SOCKET_NAME);
            System.out.println("PAPZ_HELPER_READY version=" + VERSION
                + " api=" + Build.VERSION.SDK_INT
                + " input=" + (injectInputEventMethod != null)
                + " uiauto=" + (uiAutomation != null));
            System.out.flush();

            while (true) {
                LocalSocket client = server.accept();
                try {
                    handleClient(client);
                } catch (Throwable t) {
                    // Keep daemon alive across malformed single client frames.
                } finally {
                    try { client.close(); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable t) {
            System.err.println("PAPZ_HELPER_FATAL: " + t);
            t.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void initInputManager() {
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
            HandlerThread ht = new HandlerThread("papz-uiauto");
            ht.start();
            Class<?> connCls = Class.forName("android.app.UiAutomationConnection");
            Class<?> iConnCls = Class.forName("android.app.IUiAutomationConnection");
            Object conn = connCls.getDeclaredConstructor().newInstance();

            UiAutomation ua = null;
            for (Constructor<?> c : UiAutomation.class.getDeclaredConstructors()) {
                Class<?>[] p = c.getParameterTypes();
                if (p.length == 2 && p[0] == Looper.class && iConnCls.isAssignableFrom(p[1])) {
                    c.setAccessible(true);
                    ua = (UiAutomation) c.newInstance(ht.getLooper(), conn);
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
        } catch (Throwable t) {
            uiAutomationErr = t.getClass().getSimpleName() + ": " + t.getMessage();
            uiAutomation = null;
        }
    }

    private static void handleClient(LocalSocket client) throws Exception {
        client.setSoTimeout(5000);
        InputStream rawIn = new BufferedInputStream(client.getInputStream());
        DataOutputStream out = new DataOutputStream(client.getOutputStream());

        String line = readLine(rawIn);
        if (line == null || line.trim().isEmpty()) return;
        String[] parts = line.trim().split(" ", 6);
        String cmd = parts[0].toUpperCase();

        try {
            switch (cmd) {
                case "PING": {
                    String json = "{\"ok\":true,\"version\":\"" + VERSION
                        + "\",\"api\":" + Build.VERSION.SDK_INT
                        + ",\"input\":" + (injectInputEventMethod != null)
                        + ",\"uiauto\":" + (uiAutomation != null)
                        + ",\"uiauto_err\":\"" + escapeJson(uiAutomationErr) + "\"}";
                    writeResponse(out, true, json.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TAP": {
                    float x = Float.parseFloat(parts[1]);
                    float y = Float.parseFloat(parts[2]);
                    long dur = parts.length >= 4 ? Long.parseLong(parts[3]) : 25L;
                    injectTap(x, y, dur);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "SWIPE": {
                    float x1 = Float.parseFloat(parts[1]);
                    float y1 = Float.parseFloat(parts[2]);
                    float x2 = Float.parseFloat(parts[3]);
                    float y2 = Float.parseFloat(parts[4]);
                    long dur = parts.length >= 6 ? Long.parseLong(parts[5]) : 300L;
                    injectSwipe(x1, y1, x2, y2, dur);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "TYPE": {
                    if (parts.length < 2) throw new IllegalArgumentException("missing base64 text");
                    byte[] decoded = Base64.decode(parts[1], Base64.DEFAULT);
                    String text = new String(decoded, StandardCharsets.UTF_8);
                    injectUnicodeText(text);
                    writeResponse(out, true, "OK".getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "SCREENCAP": {
                    byte[] png = captureFastPng();
                    writeResponse(out, true, png);
                    break;
                }
                case "SCREENCAP_WEBP": {
                    int maxDim = parts.length >= 2 ? Integer.parseInt(parts[1]) : 720;
                    int quality = parts.length >= 3 ? Integer.parseInt(parts[2]) : 80;
                    byte[] payload = captureFastWebp(maxDim, quality);
                    writeResponse(out, true, payload);
                    break;
                }
                case "UI_XML": {
                    String xml = dumpFastUiXml();
                    writeResponse(out, true, xml.getBytes(StandardCharsets.UTF_8));
                    break;
                }
                case "QUIT": {
                    writeResponse(out, true, "BYE".getBytes(StandardCharsets.UTF_8));
                    System.exit(0);
                    break;
                }
                default:
                    writeResponse(out, false, ("unknown cmd: " + cmd).getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable t) {
            String msg = t.getClass().getSimpleName() + ": " + (t.getMessage() == null ? "" : t.getMessage());
            writeResponse(out, false, msg.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void injectEvent(InputEvent ev) throws Exception {
        if (injectInputEventMethod == null) {
            throw new IllegalStateException("InputManager unavailable");
        }
        injectInputEventMethod.invoke(inputManagerObj, ev, INJECT_WAIT_FOR_FINISH);
    }

    private static void injectTap(float x, float y, long durationMs) throws Exception {
        long down = SystemClock.uptimeMillis();
        MotionEvent evDown = MotionEvent.obtain(down, down, MotionEvent.ACTION_DOWN, x, y, 0);
        evDown.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        injectEvent(evDown);
        evDown.recycle();

        if (durationMs > 25L) {
            Thread.sleep(Math.min(durationMs, 10_000L));
        }
        long up = SystemClock.uptimeMillis();
        MotionEvent evUp = MotionEvent.obtain(down, up, MotionEvent.ACTION_UP, x, y, 0);
        evUp.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        injectEvent(evUp);
        evUp.recycle();
    }

    private static void injectSwipe(float x1, float y1, float x2, float y2, long durationMs) throws Exception {
        long dur = Math.max(50L, Math.min(durationMs, 5_000L));
        int steps = (int) Math.max(4, Math.min(30, dur / 16));
        long down = SystemClock.uptimeMillis();
        MotionEvent evDown = MotionEvent.obtain(down, down, MotionEvent.ACTION_DOWN, x1, y1, 0);
        evDown.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        injectEvent(evDown);
        evDown.recycle();

        for (int i = 1; i <= steps; i++) {
            float t = (float) i / (float) steps;
            float cx = x1 + (x2 - x1) * t;
            float cy = y1 + (y2 - y1) * t;
            Thread.sleep(dur / steps);
            long now = SystemClock.uptimeMillis();
            MotionEvent move = MotionEvent.obtain(down, now, MotionEvent.ACTION_MOVE, cx, cy, 0);
            move.setSource(InputDevice.SOURCE_TOUCHSCREEN);
            injectEvent(move);
            move.recycle();
        }
        long up = SystemClock.uptimeMillis();
        MotionEvent evUp = MotionEvent.obtain(down, up, MotionEvent.ACTION_UP, x2, y2, 0);
        evUp.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        injectEvent(evUp);
        evUp.recycle();
    }

    @SuppressWarnings("deprecation")
    private static void injectUnicodeText(String text) throws Exception {
        KeyCharacterMap kcm = KeyCharacterMap.load(KeyCharacterMap.VIRTUAL_KEYBOARD);
        // Try standard KeyEvents first for pure ASCII strings (works in every IME/WebView/Compose field).
        KeyEvent[] events = kcm.getEvents(text.toCharArray());
        if (events != null) {
            for (KeyEvent ev : events) {
                ev.setSource(InputDevice.SOURCE_KEYBOARD);
                injectEvent(ev);
            }
            return;
        }
        // Fallback for non-ASCII Unicode / emoji: inject ACTION_MULTIPLE character string event.
        long now = SystemClock.uptimeMillis();
        KeyEvent unicodeEv = new KeyEvent(now, text, KeyCharacterMap.VIRTUAL_KEYBOARD, 0);
        unicodeEv.setSource(InputDevice.SOURCE_KEYBOARD);
        injectEvent(unicodeEv);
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
            // Fast lossless PNG; papz-mobile-ui downscales and converts to WebP on host CPU.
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
            Bitmap.CompressFormat fmt = Build.VERSION.SDK_INT >= 30
                ? Bitmap.CompressFormat.WEBP_LOSSY
                : Bitmap.CompressFormat.WEBP;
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

    private static String dumpFastUiXml() throws Exception {
        if (uiAutomation == null) {
            throw new IllegalStateException("UiAutomation unavailable: " + uiAutomationErr);
        }
        AccessibilityNodeInfo root = uiAutomation.getRootInActiveWindow();
        if (root == null) {
            throw new IllegalStateException("getRootInActiveWindow returned null");
        }
        StringBuilder sb = new StringBuilder(16 * 1024);
        sb.append("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>");
        sb.append("<hierarchy rotation=\"0\">");
        appendNodeXml(sb, root, 0);
        sb.append("</hierarchy>");
        return sb.toString();
    }

    private static void appendNodeXml(StringBuilder sb, AccessibilityNodeInfo node, int index) {
        if (node == null) return;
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
                appendNodeXml(sb, child, i);
            }
        }
        sb.append("</node>");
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
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ");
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

    private static void writeResponse(DataOutputStream out, boolean ok, byte[] payload) throws Exception {
        out.writeByte(ok ? 0 : 1);
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }
}
