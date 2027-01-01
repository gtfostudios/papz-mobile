package com.gtfostudios.papz.bridge

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class PapzComposeBridgeTest {

    @Before
    fun setUp() {
        PapzBridgeRegistry.reset()
    }

    @After
    fun tearDown() {
        PapzBridgeRegistry.reset()
    }

    @Test
    fun cameraInjectDecodesJpegBase64StartingWithSlash() {
        // JPEG SOI + APP0 prefix encodes to "/9j/..." in Base64; must not be mistaken for a file path.
        val jpegHeader = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
        val b64 = Base64.getEncoder().encodeToString(jpegHeader)
        assertTrue(b64.startsWith("/9j/"))

        val received = AtomicReference<ByteArray>()
        PapzBridgeRegistry.registerCameraInjector { bytes -> received.set(bytes) }

        val size = PapzBridgeRegistry.injectCameraFrame(b64)
        assertEquals(jpegHeader.size, size)
        assertArrayEquals(jpegHeader, received.get())
    }

    @Test
    fun cameraInjectAcceptsDataUriAndFilePaths() {
        val raw = byteArrayOf(1, 2, 3, 4, 5, 6)
        val received = AtomicReference<ByteArray>()
        val receivedMeta = AtomicReference<CameraFrameMeta>()
        PapzBridgeRegistry.registerCameraInjectorWithMeta { bytes, meta ->
            received.set(bytes)
            receivedMeta.set(meta)
        }

        val dataUri = "data:image/png;base64,${Base64.getEncoder().encodeToString(raw)}"
        assertEquals(raw.size, PapzBridgeRegistry.injectCameraFrame(dataUri, mimeType = "image/png"))
        assertArrayEquals(raw, received.get())
        assertEquals("image/png", receivedMeta.get().mimeType)

        val tempFile = File.createTempFile("papz-bridge-frame-", ".bin")
        try {
            tempFile.writeBytes(raw)
            received.set(null)
            assertEquals(raw.size, PapzBridgeRegistry.injectCameraFrame(tempFile.absolutePath))
            assertArrayEquals(raw, received.get())

            received.set(null)
            assertEquals(raw.size, PapzBridgeRegistry.injectCameraFrame("file://${tempFile.absolutePath}"))
            assertArrayEquals(raw, received.get())
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun audioInjectValidatesMetadataAndDeliversPcm() {
        val pcm = byteArrayOf(0x00, 0x10, 0x20, 0x30)
        val receivedBytes = AtomicReference<ByteArray>()
        val receivedMeta = AtomicReference<AudioMeta>()
        PapzBridgeRegistry.registerAudioInjectorWithMeta { bytes, meta ->
            receivedBytes.set(bytes)
            receivedMeta.set(meta)
        }

        val encoded = Base64.getEncoder().encodeToString(pcm)
        val count = PapzBridgeRegistry.injectAudio("base64:$encoded", sampleRate = 48_000, channels = 2)
        assertEquals(pcm.size, count)
        assertArrayEquals(pcm, receivedBytes.get())
        assertEquals(AudioMeta(sampleRate = 48_000, channels = 2), receivedMeta.get())

        val badRate = PapzBridgeCommandDispatcher.dispatch(
            op = PapzBridgeReceiver.OP_AUDIO_INJECT,
            params = PapzBridgeCommandParams(data = encoded, sampleRate = 0, channels = 1),
            packageName = "com.example.app",
        )
        assertFalse(badRate.ok)
        assertTrue(badRate.json.contains("must be > 0"))
    }

    @Test
    fun stateProvidersEmbedJsonAndEscapePlainStringsAndIsolateFailures() {
        PapzBridgeRegistry.registerStateProvider("nav") { """{"route":"settings","depth":2}""" }
        PapzBridgeRegistry.registerStateProvider("banner") { "hello \"world\"\nline2" }
        PapzBridgeRegistry.registerStateProvider("broken") { error("boom") }
        PapzBridgeRegistry.setFlag("qa_fast_anim", "true")

        val dump = PapzBridgeRegistry.dumpStateJson()
        assertTrue("dump must be valid JSON: $dump", PapzBridgeJson.isValidJsonValue(dump))
        assertEquals(
            """{"flags":{"qa_fast_anim":"true"},"state":{"banner":"hello \"world\"\nline2","broken":{"error":"boom"},"nav":{"route":"settings","depth":2}}}""",
            dump,
        )
    }

    @Test
    fun flagsNotifyListenersAndSupportRemoval() {
        val observed = AtomicReference<Pair<String, String>>()
        val listener: (String, String) -> Unit = { k, v -> observed.set(k to v) }
        PapzBridgeRegistry.registerFlagListener(listener)

        PapzBridgeRegistry.setFlag("mock_payments", "enabled")
        assertEquals("enabled", PapzBridgeRegistry.getFlag("mock_payments"))
        assertEquals("mock_payments" to "enabled", observed.get())

        assertEquals("enabled", PapzBridgeRegistry.removeFlag("mock_payments"))
        assertNull(PapzBridgeRegistry.getFlag("mock_payments"))

        PapzBridgeRegistry.unregisterFlagListener(listener)
    }

    @Test
    fun dispatcherHandlesAllBridgeOpsDeterministically() {
        PapzBridgeRegistry.registerCameraInjector { }
        PapzBridgeRegistry.registerStateProvider("auth") { """{"signedIn":false}""" }

        val ping = PapzBridgeCommandDispatcher.dispatch(
            op = PapzBridgeReceiver.OP_PING,
            params = PapzBridgeCommandParams(),
            packageName = "com.example.app",
        )
        assertTrue(ping.ok)
        assertTrue(PapzBridgeJson.isValidJsonValue(ping.json))
        assertTrue(ping.json.contains("\"camera_inject\":true"))
        assertTrue(ping.json.contains("\"audio_inject\":false"))
        assertTrue(ping.json.contains("\"state_providers\":[\"auth\"]"))

        val setFlag = PapzBridgeCommandDispatcher.dispatch(
            op = PapzBridgeReceiver.OP_SET_FLAG,
            params = PapzBridgeCommandParams(key = "feature_x", value = "on"),
            packageName = "com.example.app",
        )
        assertTrue(setFlag.ok)
        assertEquals("on", PapzBridgeRegistry.getFlag("feature_x"))

        val stateDump = PapzBridgeCommandDispatcher.dispatch(
            op = PapzBridgeReceiver.OP_STATE_DUMP,
            params = PapzBridgeCommandParams(),
            packageName = "com.example.app",
        )
        assertTrue(stateDump.ok)
        assertTrue(PapzBridgeJson.isValidJsonValue(stateDump.json))
        assertTrue(stateDump.json.contains("\"feature_x\":\"on\""))
        assertTrue(stateDump.json.contains("\"signedIn\":false"))

        val singleDump = PapzBridgeCommandDispatcher.dispatch(
            op = PapzBridgeReceiver.OP_STATE_DUMP,
            params = PapzBridgeCommandParams(name = "auth"),
            packageName = "com.example.app",
        )
        assertTrue(singleDump.ok)
        assertTrue(singleDump.json.contains("\"auth\":{\"signedIn\":false}"))

        val missingProvider = PapzBridgeCommandDispatcher.dispatch(
            op = PapzBridgeReceiver.OP_STATE_DUMP,
            params = PapzBridgeCommandParams(name = "missing"),
            packageName = "com.example.app",
        )
        assertFalse(missingProvider.ok)

        val unknownOp = PapzBridgeCommandDispatcher.dispatch(
            op = "reboot",
            params = PapzBridgeCommandParams(),
            packageName = "com.example.app",
        )
        assertFalse(unknownOp.ok)
        assertTrue(PapzBridgeJson.isValidJsonValue(unknownOp.json))
    }

    @Test
    fun registryIsThreadSafeUnderConcurrentUpdates() {
        val workers = Executors.newFixedThreadPool(4)
        val latch = CountDownLatch(40)
        try {
            for (i in 0 until 40) {
                workers.execute {
                    try {
                        PapzBridgeRegistry.setFlag("k$i", "v$i")
                        PapzBridgeRegistry.registerStateProvider("p$i") { """{"i":$i}""" }
                        val json = PapzBridgeRegistry.dumpStateJson()
                        assertTrue(PapzBridgeJson.isValidJsonValue(json))
                    } finally {
                        latch.countDown()
                    }
                }
            }
            assertTrue(latch.await(10, TimeUnit.SECONDS))
            assertEquals(40, PapzBridgeRegistry.allFlags().size)
            assertEquals(40, PapzBridgeRegistry.stateProviderNames().size)
        } finally {
            workers.shutdownNow()
        }
    }
}
