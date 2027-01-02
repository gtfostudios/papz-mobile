package com.gtfostudios.papzhelper;

import android.graphics.SurfaceTexture;
import android.opengl.EGL14;
import android.opengl.EGLConfig;
import android.opengl.EGLContext;
import android.opengl.EGLDisplay;
import android.opengl.EGLExt;
import android.opengl.EGLSurface;
import android.opengl.GLES11Ext;
import android.opengl.GLES20;
import android.opengl.Matrix;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Surface;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.FloatBuffer;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Zero-copy EGL14 + GLES2 hardware surface pipeline ({@code SurfaceTexture -> GL_TEXTURE_EXTERNAL_OES
 * -> MediaCodec input Surface}).
 *
 * <p>Eliminates CPU {@code ImageReader -> Bitmap -> Canvas} pixel copies for Camera2 streaming and
 * GPU-transformed display mirroring (crop, rotation, vertical flip) while preserving exact
 * presentation timestamps via {@link EGLExt#eglPresentationTimeANDROID}.
 */
final class OpenGLRunner {
    /**
     * Vertical-flip 4x4 matrix compensating for Android Camera2's SurfaceTexture transform bug
     * (where {@code SurfaceTexture.getTransformMatrix()} introduces a spurious 90-degree rotation).
     */
    static final float[] VFLIP_MATRIX = new float[] {
        1f,  0f, 0f, 0f,
        0f, -1f, 0f, 0f,
        0f,  0f, 1f, 0f,
        0f,  1f, 0f, 1f
    };

    static final float[] IDENTITY_MATRIX = new float[] {
        1f, 0f, 0f, 0f,
        0f, 1f, 0f, 0f,
        0f, 0f, 1f, 0f,
        0f, 0f, 0f, 1f
    };

    private static final String VERTEX_SHADER =
        "#version 100\n"
        + "attribute vec4 a_pos;\n"
        + "attribute vec4 a_tex;\n"
        + "varying vec2 v_tex;\n"
        + "uniform mat4 u_tex_matrix;\n"
        + "uniform mat4 u_user_matrix;\n"
        + "void main() {\n"
        + "    gl_Position = a_pos;\n"
        + "    v_tex = (u_tex_matrix * u_user_matrix * a_tex).xy;\n"
        + "}\n";

    private static final String FRAGMENT_SHADER =
        "#version 100\n"
        + "#extension GL_OES_EGL_image_external : require\n"
        + "precision highp float;\n"
        + "uniform samplerExternalOES u_tex;\n"
        + "varying vec2 v_tex;\n"
        + "void main() {\n"
        + "    if (v_tex.x >= 0.0 && v_tex.x <= 1.0 && v_tex.y >= 0.0 && v_tex.y <= 1.0) {\n"
        + "        gl_FragColor = texture2D(u_tex, v_tex);\n"
        + "    } else {\n"
        + "        gl_FragColor = vec4(0.0);\n"
        + "    }\n"
        + "}\n";

    private static final Object THREAD_LOCK = new Object();
    private static HandlerThread glThread;
    private static Handler glHandler;

    private final float[] overrideTexMatrix;
    private final float[] userMatrix;

    private EGLDisplay eglDisplay = EGL14.EGL_NO_DISPLAY;
    private EGLContext eglContext = EGL14.EGL_NO_CONTEXT;
    private EGLSurface eglSurface = EGL14.EGL_NO_SURFACE;
    private int program;
    private int textureId;
    private int posLoc;
    private int texLoc;
    private int samplerLoc;
    private int texMatLoc;
    private int userMatLoc;
    private FloatBuffer vertexBuf;
    private FloatBuffer texCoordBuf;
    private SurfaceTexture surfaceTexture;
    private Surface inputSurface;
    private volatile boolean stopped;

    OpenGLRunner(float[] overrideTexMatrix, float[] userMatrix) {
        this.overrideTexMatrix = overrideTexMatrix;
        this.userMatrix = userMatrix != null ? userMatrix : IDENTITY_MATRIX;
    }

    static float[] buildRotationMatrix(int degrees) {
        float[] mat = new float[16];
        Matrix.setIdentityM(mat, 0);
        if ((degrees % 360) != 0) {
            Matrix.translateM(mat, 0, 0.5f, 0.5f, 0f);
            Matrix.rotateM(mat, 0, degrees, 0f, 0f, 1f);
            Matrix.translateM(mat, 0, -0.5f, -0.5f, 0f);
        }
        return mat;
    }

    private static Handler ensureHandler() {
        synchronized (THREAD_LOCK) {
            if (glThread == null) {
                glThread = new HandlerThread("papz-gles2");
                glThread.setDaemon(true);
                glThread.start();
                glHandler = new Handler(glThread.getLooper());
            }
            return glHandler;
        }
    }

    Surface start(int inputW, int inputH, int outputW, int outputH, Surface outputSurface) throws Exception {
        Handler h = ensureHandler();
        return runSync(h, () -> {
            initEglAndGl(inputW, inputH, outputW, outputH, outputSurface);
            return inputSurface;
        });
    }

    void stopAndRelease() {
        Handler h;
        synchronized (THREAD_LOCK) {
            h = glHandler;
        }
        if (h == null) return;
        try {
            runSync(h, () -> {
                stopped = true;
                if (surfaceTexture != null) {
                    try { surfaceTexture.setOnFrameAvailableListener(null, h); } catch (Throwable ignored) {}
                }
                if (program != 0) {
                    GLES20.glDeleteProgram(program);
                    program = 0;
                }
                if (textureId != 0) {
                    GLES20.glDeleteTextures(1, new int[] { textureId }, 0);
                    textureId = 0;
                }
                if (eglDisplay != EGL14.EGL_NO_DISPLAY) {
                    EGL14.eglMakeCurrent(eglDisplay, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT);
                    if (eglSurface != EGL14.EGL_NO_SURFACE) {
                        EGL14.eglDestroySurface(eglDisplay, eglSurface);
                    }
                    if (eglContext != EGL14.EGL_NO_CONTEXT) {
                        EGL14.eglDestroyContext(eglDisplay, eglContext);
                    }
                    EGL14.eglTerminate(eglDisplay);
                }
                eglDisplay = EGL14.EGL_NO_DISPLAY;
                eglContext = EGL14.EGL_NO_CONTEXT;
                eglSurface = EGL14.EGL_NO_SURFACE;
                if (surfaceTexture != null) {
                    try { surfaceTexture.release(); } catch (Throwable ignored) {}
                    surfaceTexture = null;
                }
                if (inputSurface != null) {
                    try { inputSurface.release(); } catch (Throwable ignored) {}
                    inputSurface = null;
                }
                return null;
            });
        } catch (Throwable ignored) {}
    }

    private void initEglAndGl(int inputW, int inputH, int outputW, int outputH, Surface outputSurface) throws Exception {
        eglDisplay = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY);
        if (eglDisplay == EGL14.EGL_NO_DISPLAY) {
            throw new IllegalStateException("eglGetDisplay failed");
        }
        int[] ver = new int[2];
        if (!EGL14.eglInitialize(eglDisplay, ver, 0, ver, 1)) {
            throw new IllegalStateException("eglInitialize failed");
        }

        int[] cfgAttribs = new int[] {
            EGL14.EGL_RED_SIZE, 8,
            EGL14.EGL_GREEN_SIZE, 8,
            EGL14.EGL_BLUE_SIZE, 8,
            EGL14.EGL_ALPHA_SIZE, 8,
            EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
            EGL14.EGL_NONE
        };
        EGLConfig[] configs = new EGLConfig[1];
        int[] numCfg = new int[1];
        if (!EGL14.eglChooseConfig(eglDisplay, cfgAttribs, 0, configs, 0, 1, numCfg, 0) || numCfg[0] <= 0) {
            throw new IllegalStateException("eglChooseConfig failed");
        }

        int[] ctxAttribs = new int[] {
            EGL14.EGL_CONTEXT_CLIENT_VERSION, 2,
            EGL14.EGL_NONE
        };
        eglContext = EGL14.eglCreateContext(eglDisplay, configs[0], EGL14.EGL_NO_CONTEXT, ctxAttribs, 0);
        if (eglContext == null || eglContext == EGL14.EGL_NO_CONTEXT) {
            throw new IllegalStateException("eglCreateContext failed");
        }

        eglSurface = EGL14.eglCreateWindowSurface(eglDisplay, configs[0], outputSurface, new int[] { EGL14.EGL_NONE }, 0);
        if (eglSurface == null || eglSurface == EGL14.EGL_NO_SURFACE) {
            throw new IllegalStateException("eglCreateWindowSurface failed");
        }

        if (!EGL14.eglMakeCurrent(eglDisplay, eglSurface, eglSurface, eglContext)) {
            throw new IllegalStateException("eglMakeCurrent failed");
        }

        int[] tex = new int[1];
        GLES20.glGenTextures(1, tex, 0);
        textureId = tex[0];
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId);
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR);
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_LINEAR);
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE);
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE);

        program = createProgram(VERTEX_SHADER, FRAGMENT_SHADER);
        posLoc = GLES20.glGetAttribLocation(program, "a_pos");
        texLoc = GLES20.glGetAttribLocation(program, "a_tex");
        samplerLoc = GLES20.glGetUniformLocation(program, "u_tex");
        texMatLoc = GLES20.glGetUniformLocation(program, "u_tex_matrix");
        userMatLoc = GLES20.glGetUniformLocation(program, "u_user_matrix");

        vertexBuf = toFloatBuffer(new float[] { -1f, -1f, 1f, -1f, -1f, 1f, 1f, 1f });
        texCoordBuf = toFloatBuffer(new float[] { 0f, 0f, 1f, 0f, 0f, 1f, 1f, 1f });

        surfaceTexture = new SurfaceTexture(textureId);
        surfaceTexture.setDefaultBufferSize(inputW, inputH);
        inputSurface = new Surface(surfaceTexture);

        final float[] texMatrixScratch = new float[16];
        surfaceTexture.setOnFrameAvailableListener(st -> {
            if (stopped) return;
            try {
                GLES20.glViewport(0, 0, outputW, outputH);
                st.updateTexImage();
                float[] mat;
                if (overrideTexMatrix != null) {
                    mat = overrideTexMatrix;
                } else {
                    st.getTransformMatrix(texMatrixScratch);
                    mat = texMatrixScratch;
                }
                GLES20.glUseProgram(program);
                GLES20.glEnableVertexAttribArray(posLoc);
                GLES20.glEnableVertexAttribArray(texLoc);
                GLES20.glVertexAttribPointer(posLoc, 2, GLES20.GL_FLOAT, false, 0, vertexBuf);
                GLES20.glVertexAttribPointer(texLoc, 2, GLES20.GL_FLOAT, false, 0, texCoordBuf);
                GLES20.glActiveTexture(GLES20.GL_TEXTURE0);
                GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId);
                GLES20.glUniform1i(samplerLoc, 0);
                GLES20.glUniformMatrix4fv(texMatLoc, 1, false, mat, 0);
                GLES20.glUniformMatrix4fv(userMatLoc, 1, false, userMatrix, 0);
                GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT);
                GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4);
                EGLExt.eglPresentationTimeANDROID(eglDisplay, eglSurface, st.getTimestamp());
                EGL14.eglSwapBuffers(eglDisplay, eglSurface);
            } catch (Throwable ignored) {}
        }, glHandler);
    }

    private static int createProgram(String vsSrc, String fsSrc) {
        int vs = compileShader(GLES20.GL_VERTEX_SHADER, vsSrc);
        int fs = compileShader(GLES20.GL_FRAGMENT_SHADER, fsSrc);
        int prog = GLES20.glCreateProgram();
        GLES20.glAttachShader(prog, vs);
        GLES20.glAttachShader(prog, fs);
        GLES20.glLinkProgram(prog);
        int[] linked = new int[1];
        GLES20.glGetProgramiv(prog, GLES20.GL_LINK_STATUS, linked, 0);
        GLES20.glDeleteShader(vs);
        GLES20.glDeleteShader(fs);
        if (linked[0] == 0) {
            String log = GLES20.glGetProgramInfoLog(prog);
            GLES20.glDeleteProgram(prog);
            throw new IllegalStateException("GLES2 program link failed: " + log);
        }
        return prog;
    }

    private static int compileShader(int type, String src) {
        int shader = GLES20.glCreateShader(type);
        GLES20.glShaderSource(shader, src);
        GLES20.glCompileShader(shader);
        int[] ok = new int[1];
        GLES20.glGetShaderiv(shader, GLES20.GL_COMPILE_STATUS, ok, 0);
        if (ok[0] == 0) {
            String log = GLES20.glGetShaderInfoLog(shader);
            GLES20.glDeleteShader(shader);
            throw new IllegalStateException("GLES2 shader compile failed: " + log);
        }
        return shader;
    }

    private static FloatBuffer toFloatBuffer(float[] data) {
        ByteBuffer bb = ByteBuffer.allocateDirect(data.length * 4).order(ByteOrder.nativeOrder());
        FloatBuffer fb = bb.asFloatBuffer();
        fb.put(data);
        fb.position(0);
        return fb;
    }

    private static <T> T runSync(Handler handler, Callable<T> task) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        handler.post(() -> {
            try {
                result.set(task.call());
            } catch (Throwable t) {
                error.set(t);
            } finally {
                latch.countDown();
            }
        });
        latch.await();
        Throwable err = error.get();
        if (err != null) {
            if (err instanceof Exception) throw (Exception) err;
            throw new RuntimeException(err);
        }
        return result.get();
    }
}
