package com.gtfostudios.papzhelper;

import android.content.Context;
import android.os.Build;
import android.os.HandlerThread;
import android.os.MessageQueue;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Kernel {@code /dev/uhid} virtual USB HID manager running directly under ADB {@code shell} UID.
 *
 * <p>Supports four virtual hardware HID device profiles:
 * <ul>
 *   <li><b>touch</b>: 10-point USB Multi-Touch Digitizer (Usage Page {@code 0x0D}, absolute X/Y
 *       {@code 0..32767}). Enters the Linux {@code hid-multitouch} driver directly, completely
 *       bypassing Xiaomi/Oppo/Vivo {@code INJECT_EVENTS} {@code SecurityException} blocks.</li>
 *   <li><b>keyboard</b>: Standard USB Boot Keyboard with {@code UHID_OUTPUT} LED state tracking
 *       (CapsLock / NumLock / ScrollLock) via public {@link MessageQueue#addOnFileDescriptorEventListener}
 *       (100% compatible with Android 18's lock-free {@code MessageQueue}).</li>
 *   <li><b>mouse</b>: 3-button Relative USB Mouse with vertical scroll wheel.</li>
 *   <li><b>gamepad</b>: Standard Xbox 360 / Android Gamepad ({@code VID=0x045e, PID=0x028e}).</li>
 * </ul>
 *
 * <p>On Android 15+ (API 35+), automatically binds virtual UHID devices targeting a non-default
 * display via {@code InputManager.addUniqueIdAssociationByPort(phys, displayUniqueId)}.
 */
final class UhidManager {
    // Linux include/uapi/linux/uhid.h
    private static final int UHID_OUTPUT = 6;
    private static final int UHID_CREATE2 = 11;
    private static final int UHID_INPUT2 = 12;
    private static final int SIZE_OF_UHID_EVENT = 4380;
    private static final short BUS_VIRTUAL = 0x06;

    // Default vendor/product IDs.
    private static final int VID_PAPZ = 0x18d1;
    private static final int PID_TOUCH = 0x4f01;
    private static final int PID_KEYBOARD = 0x4f02;
    private static final int PID_MOUSE = 0x4f03;
    private static final int VID_XBOX360 = 0x045e;
    private static final int PID_XBOX360 = 0x028e;

    // Built-in default touch UHID device id used by automatic INJECT_EVENTS fallback.
    static final int AUTO_TOUCH_ID = 9001;

    // 1. USB HID Multi-Touch Digitizer (Usage Page 0x0D, Report ID 1, 2 simultaneous contacts,
    //    Logical X/Y 0..32767). Report layout (13 bytes):
    //    [0] report_id = 1
    //    [1] contact0: bit0=TipSwitch, bit1=InRange, bits2..7=pad
    //    [2] contact0: ContactID (0..15)
    //    [3..4] contact0: X u16 LE (0..32767)
    //    [5..6] contact0: Y u16 LE (0..32767)
    //    [7] contact1: bit0=TipSwitch, bit1=InRange, bits2..7=pad
    //    [8] contact1: ContactID (0..15)
    //    [9..10] contact1: X u16 LE (0..32767)
    //    [11..12] contact1: Y u16 LE (0..32767)
    //    [13] ContactCount (0..2)
    static final byte[] REPORT_DESC_TOUCH = new byte[] {
        0x05, 0x0D,             // Usage Page (Digitizers)
        0x09, 0x04,             // Usage (Touch Screen)
        (byte) 0xA1, 0x01,      // Collection (Application)
        (byte) 0x85, 0x01,      //   Report ID (1)

        // Contact 0
        0x09, 0x22,             //   Usage (Finger)
        (byte) 0xA1, 0x02,      //   Collection (Logical)
        0x09, 0x42,             //     Usage (Tip Switch)
        0x09, 0x32,             //     Usage (In Range)
        0x15, 0x00,             //     Logical Minimum (0)
        0x25, 0x01,             //     Logical Maximum (1)
        0x75, 0x01,             //     Report Size (1)
        (byte) 0x95, 0x02,      //     Report Count (2)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        0x75, 0x06,             //     Report Size (6)
        (byte) 0x95, 0x01,      //     Report Count (1)
        (byte) 0x81, 0x03,      //     Input (Const, Var, Abs)
        0x09, 0x51,             //     Usage (Contact Identifier)
        0x25, 0x0F,             //     Logical Maximum (15)
        0x75, 0x08,             //     Report Size (8)
        (byte) 0x95, 0x01,      //     Report Count (1)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        0x05, 0x01,             //     Usage Page (Generic Desktop)
        0x09, 0x30,             //     Usage (X)
        0x09, 0x31,             //     Usage (Y)
        0x16, 0x00, 0x00,       //     Logical Minimum (0)
        0x26, (byte) 0xFF, 0x7F,//     Logical Maximum (32767)
        0x75, 0x10,             //     Report Size (16)
        (byte) 0x95, 0x02,      //     Report Count (2)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        (byte) 0xC0,            //   End Collection

        // Contact 1
        0x05, 0x0D,             //   Usage Page (Digitizers)
        0x09, 0x22,             //   Usage (Finger)
        (byte) 0xA1, 0x02,      //   Collection (Logical)
        0x09, 0x42,             //     Usage (Tip Switch)
        0x09, 0x32,             //     Usage (In Range)
        0x15, 0x00,             //     Logical Minimum (0)
        0x25, 0x01,             //     Logical Maximum (1)
        0x75, 0x01,             //     Report Size (1)
        (byte) 0x95, 0x02,      //     Report Count (2)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        0x75, 0x06,             //     Report Size (6)
        (byte) 0x95, 0x01,      //     Report Count (1)
        (byte) 0x81, 0x03,      //     Input (Const, Var, Abs)
        0x09, 0x51,             //     Usage (Contact Identifier)
        0x25, 0x0F,             //     Logical Maximum (15)
        0x75, 0x08,             //     Report Size (8)
        (byte) 0x95, 0x01,      //     Report Count (1)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        0x05, 0x01,             //     Usage Page (Generic Desktop)
        0x09, 0x30,             //     Usage (X)
        0x09, 0x31,             //     Usage (Y)
        0x16, 0x00, 0x00,       //     Logical Minimum (0)
        0x26, (byte) 0xFF, 0x7F,//     Logical Maximum (32767)
        0x75, 0x10,             //     Report Size (16)
        (byte) 0x95, 0x02,      //     Report Count (2)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        (byte) 0xC0,            //   End Collection

        // Contact Count
        0x05, 0x0D,             //   Usage Page (Digitizers)
        0x09, 0x54,             //   Usage (Contact Count)
        0x15, 0x00,             //   Logical Minimum (0)
        0x25, 0x02,             //   Logical Maximum (2)
        0x75, 0x08,             //   Report Size (8)
        (byte) 0x95, 0x01,      //   Report Count (1)
        (byte) 0x81, 0x02,      //   Input (Data, Var, Abs)

        // Feature: Contact Count Maximum (2)
        (byte) 0x85, 0x02,      //   Report ID (2)
        0x09, 0x55,             //   Usage (Contact Count Maximum)
        0x25, 0x02,             //   Logical Maximum (2)
        (byte) 0xB1, 0x02,      //   Feature (Data, Var, Abs)
        (byte) 0xC0             // End Collection
    };

    // 2. Standard USB Boot Keyboard with 5-bit LED output report (Num/Caps/Scroll/Compose/Kana).
    //    Input report: 8 bytes [mods, reserved, k0, k1, k2, k3, k4, k5].
    static final byte[] REPORT_DESC_KEYBOARD = new byte[] {
        0x05, 0x01,             // Usage Page (Generic Desktop)
        0x09, 0x06,             // Usage (Keyboard)
        (byte) 0xA1, 0x01,      // Collection (Application)
        0x05, 0x07,             //   Usage Page (Key Codes)
        0x19, (byte) 0xE0,      //   Usage Minimum (224 - Left Control)
        0x29, (byte) 0xE7,      //   Usage Maximum (231 - Right GUI)
        0x15, 0x00,             //   Logical Minimum (0)
        0x25, 0x01,             //   Logical Maximum (1)
        0x75, 0x01,             //   Report Size (1)
        (byte) 0x95, 0x08,      //   Report Count (8)
        (byte) 0x81, 0x02,      //   Input (Data, Var, Abs) - Modifier byte
        (byte) 0x95, 0x01,      //   Report Count (1)
        0x75, 0x08,             //   Report Size (8)
        (byte) 0x81, 0x01,      //   Input (Const) - Reserved byte
        (byte) 0x95, 0x05,      //   Report Count (5)
        0x75, 0x01,             //   Report Size (1)
        0x05, 0x08,             //   Usage Page (LEDs)
        0x19, 0x01,             //   Usage Minimum (1 - Num Lock)
        0x29, 0x05,             //   Usage Maximum (5 - Kana)
        (byte) 0x91, 0x02,      //   Output (Data, Var, Abs) - LED report
        (byte) 0x95, 0x01,      //   Report Count (1)
        0x75, 0x03,             //   Report Size (3)
        (byte) 0x91, 0x01,      //   Output (Const) - LED padding
        (byte) 0x95, 0x06,      //   Report Count (6)
        0x75, 0x08,             //   Report Size (8)
        0x15, 0x00,             //   Logical Minimum (0)
        0x25, 0x65,             //   Logical Maximum (101)
        0x05, 0x07,             //   Usage Page (Key Codes)
        0x19, 0x00,             //   Usage Minimum (0)
        0x29, 0x65,             //   Usage Maximum (101)
        (byte) 0x81, 0x00,      //   Input (Data, Array)
        (byte) 0xC0             // End Collection
    };

    // 3. Relative USB Mouse (3 buttons + X/Y + vertical Wheel).
    //    Input report: 4 bytes [buttons, dx (i8), dy (i8), wheel (i8)].
    static final byte[] REPORT_DESC_MOUSE = new byte[] {
        0x05, 0x01,             // Usage Page (Generic Desktop)
        0x09, 0x02,             // Usage (Mouse)
        (byte) 0xA1, 0x01,      // Collection (Application)
        0x09, 0x01,             //   Usage (Pointer)
        (byte) 0xA1, 0x00,      //   Collection (Physical)
        0x05, 0x09,             //     Usage Page (Buttons)
        0x19, 0x01,             //     Usage Minimum (1)
        0x29, 0x03,             //     Usage Maximum (3)
        0x15, 0x00,             //     Logical Minimum (0)
        0x25, 0x01,             //     Logical Maximum (1)
        (byte) 0x95, 0x03,      //     Report Count (3)
        0x75, 0x01,             //     Report Size (1)
        (byte) 0x81, 0x02,      //     Input (Data, Var, Abs)
        (byte) 0x95, 0x01,      //     Report Count (1)
        0x75, 0x05,             //     Report Size (5)
        (byte) 0x81, 0x01,      //     Input (Const)
        0x05, 0x01,             //     Usage Page (Generic Desktop)
        0x09, 0x30,             //     Usage (X)
        0x09, 0x31,             //     Usage (Y)
        0x09, 0x38,             //     Usage (Wheel)
        0x15, (byte) 0x81,      //     Logical Minimum (-127)
        0x25, 0x7F,             //     Logical Maximum (127)
        0x75, 0x08,             //     Report Size (8)
        (byte) 0x95, 0x03,      //     Report Count (3)
        (byte) 0x81, 0x06,      //     Input (Data, Var, Rel)
        (byte) 0xC0,            //   End Collection
        (byte) 0xC0             // End Collection
    };

    // 4. Standard Gamepad (VID=0x045e, PID=0x028e): 16 buttons + 4 axes (X,Y,Z,Rz) + 2 triggers (Rx,Ry) + Hat.
    //    Input report: 9 bytes [btnLo, btnHi, hat, lx, ly, rx, ry, lt, rt].
    static final byte[] REPORT_DESC_GAMEPAD = new byte[] {
        0x05, 0x01,             // Usage Page (Generic Desktop)
        0x09, 0x05,             // Usage (Gamepad)
        (byte) 0xA1, 0x01,      // Collection (Application)
        0x05, 0x09,             //   Usage Page (Button)
        0x19, 0x01,             //   Usage Minimum (1)
        0x29, 0x10,             //   Usage Maximum (16)
        0x15, 0x00,             //   Logical Minimum (0)
        0x25, 0x01,             //   Logical Maximum (1)
        0x75, 0x01,             //   Report Size (1)
        (byte) 0x95, 0x10,      //   Report Count (16)
        (byte) 0x81, 0x02,      //   Input (Data, Var, Abs)
        0x05, 0x01,             //   Usage Page (Generic Desktop)
        0x09, 0x39,             //   Usage (Hat switch)
        0x15, 0x00,             //   Logical Minimum (0)
        0x25, 0x07,             //   Logical Maximum (7)
        0x75, 0x08,             //   Report Size (8)
        (byte) 0x95, 0x01,      //   Report Count (1)
        (byte) 0x81, 0x42,      //   Input (Data, Var, Abs, Null)
        0x09, 0x30,             //   Usage (X)
        0x09, 0x31,             //   Usage (Y)
        0x09, 0x32,             //   Usage (Z)
        0x09, 0x35,             //   Usage (Rz)
        0x09, 0x33,             //   Usage (Rx)
        0x09, 0x34,             //   Usage (Ry)
        0x15, (byte) 0x81,      //   Logical Minimum (-127)
        0x25, 0x7F,             //   Logical Maximum (127)
        0x75, 0x08,             //   Report Size (8)
        (byte) 0x95, 0x06,      //   Report Count (6)
        (byte) 0x81, 0x02,      //   Input (Data, Var, Abs)
        (byte) 0xC0             // End Collection
    };

    private static final Object LOCK = new Object();
    private static final Map<Integer, UhidDevice> DEVICES = new HashMap<>();
    private static final ConcurrentHashMap<Integer, Integer> LAST_LED_MASK = new ConcurrentHashMap<>();

    private static HandlerThread listenerThread;
    private static MessageQueue listenerQueue;
    private static ByteBuffer readBuffer;

    private static final class UhidDevice {
        final int id;
        final String kind;
        final FileDescriptor fd;
        final String physPort;
        final boolean hasDisplayAssoc;

        UhidDevice(int id, String kind, FileDescriptor fd, String physPort, boolean hasDisplayAssoc) {
            this.id = id;
            this.kind = kind;
            this.fd = fd;
            this.physPort = physPort;
            this.hasDisplayAssoc = hasDisplayAssoc;
        }
    }

    private UhidManager() {}

    /**
     * Probes whether {@code /dev/uhid} can be opened read-write under the current UID/groups.
     */
    static boolean probeAvailable() {
        FileDescriptor fd = null;
        try {
            fd = Os.open("/dev/uhid", OsConstants.O_RDWR, 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (fd != null) {
                try { Os.close(fd); } catch (Throwable ignored) {}
            }
        }
    }

    static int activeCount() {
        synchronized (LOCK) {
            return DEVICES.size();
        }
    }

    static void openPreset(Context ctx, int id, String kind, int displayId) throws IOException {
        String k = kind == null ? "touch" : kind.trim().toLowerCase();
        switch (k) {
            case "touch":
            case "digitizer":
                open(ctx, id, "touch", VID_PAPZ, PID_TOUCH, "papz-uhid-touch", REPORT_DESC_TOUCH, displayId);
                break;
            case "keyboard":
            case "kbd":
                open(ctx, id, "keyboard", VID_PAPZ, PID_KEYBOARD, "papz-uhid-keyboard", REPORT_DESC_KEYBOARD, displayId);
                break;
            case "mouse":
                open(ctx, id, "mouse", VID_PAPZ, PID_MOUSE, "papz-uhid-mouse", REPORT_DESC_MOUSE, displayId);
                break;
            case "gamepad":
            case "xbox":
                open(ctx, id, "gamepad", VID_XBOX360, PID_XBOX360, "papz-uhid-gamepad", REPORT_DESC_GAMEPAD, displayId);
                break;
            default:
                throw new IllegalArgumentException("unsupported UHID kind: " + kind + " (expected touch|keyboard|mouse|gamepad)");
        }
    }

    static void open(
        Context ctx,
        int id,
        String kind,
        int vendorId,
        int productId,
        String name,
        byte[] reportDesc,
        int displayId
    ) throws IOException {
        synchronized (LOCK) {
            UhidDevice existing = DEVICES.get(id);
            if (existing != null) {
                closeLocked(id);
            }
            ensureListenerQueueLocked();

            FileDescriptor fd;
            try {
                fd = Os.open("/dev/uhid", OsConstants.O_RDWR, 0);
            } catch (ErrnoException e) {
                throw new IOException("failed to open /dev/uhid: " + e.getMessage(), e);
            }

            boolean associated = false;
            String phys = null;
            try {
                String uniqueId = (displayId > 0 && Build.VERSION.SDK_INT >= 35)
                    ? VirtualDisplayManager.getDisplayUniqueId(ctx, displayId)
                    : null;
                if (uniqueId != null && !uniqueId.isEmpty()) {
                    phys = "papz-uhid:" + Os.getpid() + ":" + id;
                }
                byte[] req = buildUhidCreate2Req(vendorId, productId, name, reportDesc, phys);
                Os.write(fd, req, 0, req.length);

                if (phys != null && uniqueId != null) {
                    associated = addUniqueIdAssociationByPort(ctx, phys, uniqueId);
                }

                UhidDevice dev = new UhidDevice(id, kind, fd, phys, associated);
                DEVICES.put(id, dev);
                LAST_LED_MASK.put(id, 0);
                registerFdListenerLocked(id, fd);
            } catch (Throwable t) {
                if (associated && phys != null) {
                    removeUniqueIdAssociationByPort(ctx, phys);
                }
                try { Os.close(fd); } catch (Throwable ignored) {}
                if (t instanceof IOException) throw (IOException) t;
                throw new IOException("UHID_CREATE2 failed: " + t.getMessage(), t);
            }
        }
    }

    static void ensureAutoTouchOpen(Context ctx, int displayId) throws IOException {
        synchronized (LOCK) {
            if (!DEVICES.containsKey(AUTO_TOUCH_ID)) {
                openPreset(ctx, AUTO_TOUCH_ID, "touch", displayId);
                // Give InputReader ~40ms to register the new virtual touch device on first open.
                try { Thread.sleep(40L); } catch (InterruptedException ignored) {}
            }
        }
    }

    static void writeReport(int id, byte[] data) throws IOException {
        FileDescriptor fd;
        synchronized (LOCK) {
            UhidDevice dev = DEVICES.get(id);
            if (dev == null) {
                throw new IllegalArgumentException("unknown UHID device id: " + id);
            }
            fd = dev.fd;
        }
        try {
            byte[] req = buildUhidInput2Req(data);
            Os.write(fd, req, 0, req.length);
        } catch (ErrnoException e) {
            throw new IOException("UHID_INPUT2 failed: " + e.getMessage(), e);
        }
    }

    /**
     * Emits a normalized single-finger touch frame ({@code x, y} in {@code 0..32767}) on a UHID
     * digitizer device.
     */
    static void sendTouchFrame(int id, boolean down, int normX, int normY) throws IOException {
        int cx = clamp(normX, 0, 32767);
        int cy = clamp(normY, 0, 32767);
        byte[] report = new byte[14];
        report[0] = 0x01; // Report ID 1
        if (down) {
            report[1] = 0x03; // TipSwitch (bit0) | InRange (bit1)
            report[2] = 0x00; // Contact ID 0
            report[3] = (byte) (cx & 0xFF);
            report[4] = (byte) ((cx >>> 8) & 0xFF);
            report[5] = (byte) (cy & 0xFF);
            report[6] = (byte) ((cy >>> 8) & 0xFF);
            report[13] = 0x01; // Contact Count = 1
        } else {
            report[1] = 0x00;
            report[2] = 0x00;
            report[3] = (byte) (cx & 0xFF);
            report[4] = (byte) ((cx >>> 8) & 0xFF);
            report[5] = (byte) (cy & 0xFF);
            report[6] = (byte) ((cy >>> 8) & 0xFF);
            report[13] = 0x00; // Contact Count = 0 (lift)
        }
        writeReport(id, report);
    }

    static void sendTouchTap(int id, int normX, int normY, long durationMs) throws Exception {
        sendTouchFrame(id, true, normX, normY);
        Thread.sleep(Math.max(20L, Math.min(durationMs, 10_000L)));
        sendTouchFrame(id, false, normX, normY);
    }

    static void sendTouchSwipe(
        int id,
        int x1,
        int y1,
        int x2,
        int y2,
        long durationMs
    ) throws Exception {
        long dur = Math.max(50L, Math.min(durationMs, 5_000L));
        int steps = (int) Math.max(4, Math.min(30, dur / 16));
        sendTouchFrame(id, true, x1, y1);
        for (int i = 1; i <= steps; i++) {
            float t = (float) i / (float) steps;
            int cx = Math.round(x1 + (x2 - x1) * t);
            int cy = Math.round(y1 + (y2 - y1) * t);
            Thread.sleep(dur / steps);
            sendTouchFrame(id, true, cx, cy);
        }
        sendTouchFrame(id, false, x2, y2);
    }

    /**
     * Emits a standard 8-byte USB Boot Keyboard press+release pair for a HID usage code (e.g. 0x04='a').
     */
    static void sendBootKey(int id, int hidUsage, int modifiers) throws Exception {
        byte[] down = new byte[8];
        down[0] = (byte) (modifiers & 0xFF);
        down[2] = (byte) (hidUsage & 0xFF);
        writeReport(id, down);
        Thread.sleep(15L);
        byte[] up = new byte[8];
        writeReport(id, up);
    }

    /**
     * Emits a 4-byte Relative Mouse HID report ({@code buttons}, {@code dx}, {@code dy}, {@code wheel}).
     */
    static void sendMouseReport(int id, int buttons, int dx, int dy, int wheel) throws IOException {
        byte[] report = new byte[] {
            (byte) (buttons & 0x07),
            (byte) clamp(dx, -127, 127),
            (byte) clamp(dy, -127, 127),
            (byte) clamp(wheel, -127, 127)
        };
        writeReport(id, report);
    }

    static int getLedMask(int id) {
        Integer mask = LAST_LED_MASK.get(id);
        return mask != null ? mask : 0;
    }

    static void close(Context ctx, int id) {
        synchronized (LOCK) {
            UhidDevice dev = closeLocked(id);
            if (dev != null && dev.hasDisplayAssoc && dev.physPort != null) {
                removeUniqueIdAssociationByPort(ctx, dev.physPort);
            }
        }
    }

    static void closeAll(Context ctx) {
        List<UhidDevice> closed = new ArrayList<>();
        synchronized (LOCK) {
            List<Integer> ids = new ArrayList<>(DEVICES.keySet());
            for (Integer id : ids) {
                UhidDevice dev = closeLocked(id);
                if (dev != null) closed.add(dev);
            }
        }
        for (UhidDevice dev : closed) {
            if (dev.hasDisplayAssoc && dev.physPort != null) {
                removeUniqueIdAssociationByPort(ctx, dev.physPort);
            }
        }
    }

    private static UhidDevice closeLocked(int id) {
        UhidDevice dev = DEVICES.remove(id);
        LAST_LED_MASK.remove(id);
        if (dev != null) {
            if (listenerQueue != null && Build.VERSION.SDK_INT >= 23) {
                try {
                    listenerQueue.removeOnFileDescriptorEventListener(dev.fd);
                } catch (Throwable ignored) {}
            }
            try { Os.close(dev.fd); } catch (Throwable ignored) {}
        }
        return dev;
    }

    private static void ensureListenerQueueLocked() {
        if (listenerQueue != null || Build.VERSION.SDK_INT < 23) return;
        listenerThread = new HandlerThread("papz-uhid-leds");
        listenerThread.setDaemon(true);
        listenerThread.start();
        listenerQueue = listenerThread.getLooper().getQueue();
        readBuffer = ByteBuffer.allocate(SIZE_OF_UHID_EVENT).order(ByteOrder.nativeOrder());
    }

    /**
     * Registers a public {@link MessageQueue.OnFileDescriptorEventListener} to track keyboard
     * {@code UHID_OUTPUT} LED state (NumLock/CapsLock/ScrollLock). Safe on Android 18 lock-free
     * {@code MessageQueue} because zero private fields are reflected.
     */
    private static void registerFdListenerLocked(int id, FileDescriptor fd) {
        if (listenerQueue == null || Build.VERSION.SDK_INT < 23) return;
        listenerQueue.addOnFileDescriptorEventListener(
            fd,
            MessageQueue.OnFileDescriptorEventListener.EVENT_INPUT,
            (readyFd, events) -> {
                try {
                    readBuffer.clear();
                    int r = Os.read(readyFd, readBuffer);
                    readBuffer.flip();
                    if (r >= 4) {
                        int type = readBuffer.getInt();
                        if (type == UHID_OUTPUT && readBuffer.remaining() >= 4099) {
                            int size = readBuffer.getShort(readBuffer.position() + 4096) & 0xFFFF;
                            if (size >= 1 && size <= 4096) {
                                int ledByte = readBuffer.get() & 0xFF;
                                LAST_LED_MASK.put(id, ledByte);
                            }
                        }
                    }
                } catch (ErrnoException | InterruptedIOException e) {
                    return 0;
                } catch (Throwable ignored) {
                    return 0;
                }
                return events;
            }
        );
    }

    private static byte[] buildUhidCreate2Req(
        int vendorId,
        int productId,
        String name,
        byte[] reportDesc,
        String phys
    ) {
        ByteBuffer buf = ByteBuffer.allocate(280 + reportDesc.length).order(ByteOrder.nativeOrder());
        buf.putInt(UHID_CREATE2);

        String actualName = (name == null || name.isEmpty()) ? "papz-uhid" : name;
        byte[] nameBytes = actualName.getBytes(StandardCharsets.UTF_8);
        int nameLen = Math.min(nameBytes.length, 127);
        buf.put(nameBytes, 0, nameLen);

        if (phys != null && !phys.isEmpty()) {
            buf.position(4 + 128);
            byte[] physBytes = phys.getBytes(StandardCharsets.US_ASCII);
            buf.put(physBytes, 0, Math.min(physBytes.length, 63));
        }

        buf.position(4 + 256);
        buf.putShort((short) reportDesc.length);
        buf.putShort(BUS_VIRTUAL);
        buf.putInt(vendorId);
        buf.putInt(productId);
        buf.putInt(0); // version
        buf.putInt(0); // country
        buf.put(reportDesc);
        return buf.array();
    }

    private static byte[] buildUhidInput2Req(byte[] data) {
        ByteBuffer buf = ByteBuffer.allocate(6 + data.length).order(ByteOrder.nativeOrder());
        buf.putInt(UHID_INPUT2);
        buf.putShort((short) data.length);
        buf.put(data);
        return buf.array();
    }

    private static boolean addUniqueIdAssociationByPort(Context ctx, String port, String uniqueId) {
        if (ctx == null || Build.VERSION.SDK_INT < 35) return false;
        try {
            Object im = ctx.getSystemService(Context.INPUT_SERVICE);
            if (im == null) return false;
            Method m = im.getClass().getMethod("addUniqueIdAssociationByPort", String.class, String.class);
            m.invoke(im, port, uniqueId);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void removeUniqueIdAssociationByPort(Context ctx, String port) {
        if (ctx == null || Build.VERSION.SDK_INT < 35) return;
        try {
            Object im = ctx.getSystemService(Context.INPUT_SERVICE);
            if (im == null) return;
            Method m = im.getClass().getMethod("removeUniqueIdAssociationByPort", String.class);
            m.invoke(im, port);
        } catch (Throwable ignored) {}
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }
}
