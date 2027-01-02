package com.gtfostudios.papzhelper;

import android.content.Context;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.MediaCodec;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Range;
import android.util.Size;
import android.view.Surface;

import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Clean-room Android {@code Camera2} hardware camera enumerator and zero-copy {@code Surface ->
 * OpenGLRunner (VFLIP_MATRIX) -> MediaCodec} streaming source.
 *
 * <p>Feeds directly into {@link VideoStreamer}'s {@code localabstract:papz_mobile_video} {@code PMV1}
 * pipeline so any viewer ({@code papz-mobile watch}, {@code DinkyDesk}) can stream front/back/external
 * cameras in hardware H.264/HEVC/AV1 with live torch and zoom controls.
 */
final class CameraStreamer {
    private static final Object LOCK = new Object();

    private static HandlerThread cameraThread;
    private static Handler cameraHandler;
    private static CameraDevice activeCamera;
    private static CameraCaptureSession activeSession;
    private static CaptureRequest.Builder activeReqBuilder;
    private static OpenGLRunner activeGl;
    private static String activeCameraId;
    private static Range<Float> activeZoomRange;
    private static boolean activeTorch;
    private static float activeZoom = 1.0f;

    private CameraStreamer() {}

    static boolean isActive() {
        synchronized (LOCK) {
            return activeCamera != null;
        }
    }

    /**
     * Lists all device cameras with facing, top MediaCodec video size, flash availability, and zoom range.
     * Format per line: {@code id|facing|max_size=WxH|flash=1/0|zoom=min..max}
     */
    static String listCameras(Context ctx) throws Exception {
        if (ctx == null) {
            throw new IllegalStateException("ShellContext unavailable for CameraManager");
        }
        CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) {
            throw new IllegalStateException("CameraManager unavailable");
        }
        StringBuilder sb = new StringBuilder();
        for (String id : cm.getCameraIdList()) {
            CameraCharacteristics cc = cm.getCameraCharacteristics(id);
            Integer facingVal = cc.get(CameraCharacteristics.LENS_FACING);
            String facing = "unknown";
            if (facingVal != null) {
                if (facingVal == CameraCharacteristics.LENS_FACING_BACK) facing = "back";
                else if (facingVal == CameraCharacteristics.LENS_FACING_FRONT) facing = "front";
                else if (facingVal == CameraCharacteristics.LENS_FACING_EXTERNAL) facing = "external";
            }
            boolean flash = Boolean.TRUE.equals(cc.get(CameraCharacteristics.FLASH_INFO_AVAILABLE));
            Size maxSize = pickBestSize(cc, 4096);
            String sizeStr = maxSize != null ? (maxSize.getWidth() + "x" + maxSize.getHeight()) : "0x0";
            String zoomStr = "1.0..1.0";
            if (Build.VERSION.SDK_INT >= 30) {
                Range<Float> zr = cc.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
                if (zr != null) {
                    zoomStr = zr.getLower() + ".." + zr.getUpper();
                }
            }
            if (sb.length() > 0) sb.append('\n');
            sb.append(id)
                .append('|').append(facing)
                .append("|max_size=").append(sizeStr)
                .append("|flash=").append(flash ? 1 : 0)
                .append("|zoom=").append(zoomStr);
        }
        return sb.toString();
    }

    /**
     * Opens a Camera2 device and binds it to the provided hardware {@code MediaCodec} input
     * {@link Surface} via {@link OpenGLRunner} ({@link OpenGLRunner#VFLIP_MATRIX}).
     * Returns the selected capture size {@code [width, height]}.
     */
    static int[] startIntoSurface(
        Context ctx,
        String cameraSelector,
        int maxWidth,
        int maxFps,
        boolean torch,
        float zoom,
        Surface codecSurface,
        int outW,
        int outH
    ) throws Exception {
        if (ctx == null) {
            throw new IllegalStateException("ShellContext unavailable for Camera2");
        }
        stop();

        CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) {
            throw new IllegalStateException("CameraManager unavailable");
        }
        String camId = resolveCameraId(cm, cameraSelector);
        CameraCharacteristics cc = cm.getCameraCharacteristics(camId);
        Size capSize = pickBestSize(cc, maxWidth > 0 ? maxWidth : 1280);
        if (capSize == null) {
            throw new IllegalStateException("no supported MediaCodec size for camera " + camId);
        }

        Range<Float> zoomRange = null;
        if (Build.VERSION.SDK_INT >= 30) {
            zoomRange = cc.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
        }

        synchronized (LOCK) {
            cameraThread = new HandlerThread("papz-camera2");
            cameraThread.setDaemon(true);
            cameraThread.start();
            cameraHandler = new Handler(cameraThread.getLooper());

            OpenGLRunner gl = new OpenGLRunner(OpenGLRunner.VFLIP_MATRIX, OpenGLRunner.IDENTITY_MATRIX);
            Surface cameraInput = gl.start(capSize.getWidth(), capSize.getHeight(), outW, outH, codecSurface);

            CameraDevice device = openCameraSync(cm, camId, cameraHandler);
            try {
                CaptureRequest.Builder req = device.createCaptureRequest(CameraDevice.TEMPLATE_RECORD);
                req.addTarget(cameraInput);
                if (maxFps > 0) {
                    req.set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE, new Range<>(Math.min(maxFps, 30), maxFps));
                }
                if (torch) {
                    req.set(CaptureRequest.FLASH_MODE, CaptureRequest.FLASH_MODE_TORCH);
                }
                if (Build.VERSION.SDK_INT >= 30 && zoomRange != null && zoom > 0f) {
                    float clamped = Math.max(zoomRange.getLower(), Math.min(zoomRange.getUpper(), zoom));
                    req.set(CaptureRequest.CONTROL_ZOOM_RATIO, clamped);
                }

                CameraCaptureSession session = createSessionSync(device, cameraInput, cameraHandler);
                session.setRepeatingRequest(req.build(), null, cameraHandler);

                activeGl = gl;
                activeCamera = device;
                activeSession = session;
                activeReqBuilder = req;
                activeCameraId = camId;
                activeZoomRange = zoomRange;
                activeTorch = torch;
                activeZoom = zoom;
                return new int[] { capSize.getWidth(), capSize.getHeight() };
            } catch (Throwable t) {
                try { device.close(); } catch (Throwable ignored) {}
                gl.stopAndRelease();
                stopThreadLocked();
                if (t instanceof Exception) throw (Exception) t;
                throw new RuntimeException(t);
            }
        }
    }

    static boolean setTorch(Context ctx, boolean on) {
        synchronized (LOCK) {
            if (activeSession != null && activeReqBuilder != null && cameraHandler != null) {
                try {
                    activeReqBuilder.set(
                        CaptureRequest.FLASH_MODE,
                        on ? CaptureRequest.FLASH_MODE_TORCH : CaptureRequest.FLASH_MODE_OFF
                    );
                    activeSession.setRepeatingRequest(activeReqBuilder.build(), null, cameraHandler);
                    activeTorch = on;
                    return true;
                } catch (Throwable ignored) {
                    return false;
                }
            }
        }
        // Fallback: standalone torch toggle on rear camera when not actively streaming.
        if (ctx != null) {
            try {
                CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
                if (cm != null) {
                    String id = resolveCameraId(cm, "back");
                    cm.setTorchMode(id, on);
                    return true;
                }
            } catch (Throwable ignored) {}
        }
        return false;
    }

    static boolean setZoom(float zoom) {
        synchronized (LOCK) {
            if (Build.VERSION.SDK_INT < 30 || activeSession == null || activeReqBuilder == null || activeZoomRange == null) {
                return false;
            }
            try {
                float clamped = Math.max(activeZoomRange.getLower(), Math.min(activeZoomRange.getUpper(), zoom));
                activeReqBuilder.set(CaptureRequest.CONTROL_ZOOM_RATIO, clamped);
                activeSession.setRepeatingRequest(activeReqBuilder.build(), null, cameraHandler);
                activeZoom = clamped;
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    static void stop() {
        synchronized (LOCK) {
            if (activeSession != null) {
                try { activeSession.close(); } catch (Throwable ignored) {}
                activeSession = null;
            }
            if (activeCamera != null) {
                try { activeCamera.close(); } catch (Throwable ignored) {}
                activeCamera = null;
            }
            if (activeGl != null) {
                activeGl.stopAndRelease();
                activeGl = null;
            }
            activeReqBuilder = null;
            activeCameraId = null;
            activeZoomRange = null;
            activeTorch = false;
            activeZoom = 1.0f;
            stopThreadLocked();
        }
    }

    private static void stopThreadLocked() {
        if (cameraThread != null) {
            try { cameraThread.quitSafely(); } catch (Throwable ignored) {}
            cameraThread = null;
            cameraHandler = null;
        }
    }

    private static String resolveCameraId(CameraManager cm, String selector) throws Exception {
        String[] ids = cm.getCameraIdList();
        if (ids == null || ids.length == 0) {
            throw new IllegalStateException("no cameras found");
        }
        String sel = (selector == null || selector.trim().isEmpty()) ? "back" : selector.trim().toLowerCase();
        for (String id : ids) {
            if (id.equalsIgnoreCase(sel)) return id;
        }
        int wantFacing = -1;
        if ("back".equals(sel) || "rear".equals(sel)) wantFacing = CameraCharacteristics.LENS_FACING_BACK;
        else if ("front".equals(sel) || "selfie".equals(sel)) wantFacing = CameraCharacteristics.LENS_FACING_FRONT;
        else if ("external".equals(sel)) wantFacing = CameraCharacteristics.LENS_FACING_EXTERNAL;
        if (wantFacing >= 0) {
            for (String id : ids) {
                Integer f = cm.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING);
                if (f != null && f == wantFacing) return id;
            }
        }
        return ids[0];
    }

    private static Size pickBestSize(CameraCharacteristics cc, int maxDim) {
        StreamConfigurationMap map = cc.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
        if (map == null) return null;
        Size[] sizes = map.getOutputSizes(MediaCodec.class);
        if (sizes == null || sizes.length == 0) return null;
        Size best = null;
        for (Size s : sizes) {
            if (s.getWidth() > maxDim || s.getHeight() > maxDim) continue;
            if (best == null || s.getWidth() * s.getHeight() > best.getWidth() * best.getHeight()) {
                best = s;
            }
        }
        return best != null ? best : sizes[sizes.length - 1];
    }

    @SuppressWarnings("MissingPermission")
    private static CameraDevice openCameraSync(CameraManager cm, String camId, Handler handler) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<CameraDevice> devRef = new AtomicReference<>();
        AtomicReference<Throwable> errRef = new AtomicReference<>();
        cm.openCamera(camId, new CameraDevice.StateCallback() {
            @Override
            public void onOpened(CameraDevice camera) {
                devRef.set(camera);
                latch.countDown();
            }

            @Override
            public void onDisconnected(CameraDevice camera) {
                camera.close();
                errRef.compareAndSet(null, new IllegalStateException("camera disconnected"));
                latch.countDown();
            }

            @Override
            public void onError(CameraDevice camera, int error) {
                camera.close();
                errRef.compareAndSet(null, new IllegalStateException("camera open error=" + error));
                latch.countDown();
            }
        }, handler);
        if (!latch.await(8, TimeUnit.SECONDS)) {
            throw new IllegalStateException("timed out opening camera " + camId);
        }
        if (errRef.get() != null) {
            throw new IllegalStateException(errRef.get().getMessage(), errRef.get());
        }
        return devRef.get();
    }

    @SuppressWarnings("deprecation")
    private static CameraCaptureSession createSessionSync(
        CameraDevice device,
        Surface surface,
        Handler handler
    ) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<CameraCaptureSession> sesRef = new AtomicReference<>();
        AtomicReference<Throwable> errRef = new AtomicReference<>();
        CameraCaptureSession.StateCallback cb = new CameraCaptureSession.StateCallback() {
            @Override
            public void onConfigured(CameraCaptureSession session) {
                sesRef.set(session);
                latch.countDown();
            }

            @Override
            public void onConfigureFailed(CameraCaptureSession session) {
                errRef.set(new IllegalStateException("camera capture session configure failed"));
                latch.countDown();
            }
        };
        if (Build.VERSION.SDK_INT >= 28) {
            OutputConfiguration cfg = new OutputConfiguration(surface);
            SessionConfiguration sc = new SessionConfiguration(
                SessionConfiguration.SESSION_REGULAR,
                Collections.singletonList(cfg),
                handler::post,
                cb
            );
            device.createCaptureSession(sc);
        } else {
            device.createCaptureSession(Collections.singletonList(surface), cb, handler);
        }
        if (!latch.await(8, TimeUnit.SECONDS)) {
            throw new IllegalStateException("timed out configuring camera session");
        }
        if (errRef.get() != null) {
            throw new IllegalStateException(errRef.get().getMessage(), errRef.get());
        }
        return sesRef.get();
    }
}
