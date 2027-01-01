package com.gtfostudios.papzmobile.jni

import com.gtfostudios.papzmobile.security.CidrFirewall
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

class PapzRustBridgeTest {

    @After
    fun tearDown() {
        PapzRustBridge.resetTestOverrides()
    }

    @Test
    fun parseEnvelope_handlesSuccessAndErrorAndMalformedPayloads() {
        val ok = PapzRustBridge.parseEnvelope(
            """{"ok":true,"data":{"version":"0.1.8","engine":"papz-mobile-jni","abi_contract":1}}""",
        )
        assertTrue(ok.isSuccess)
        val data = JSONObject(ok.getOrThrow())
        assertEquals("0.1.8", data.getString("version"))
        assertEquals("papz-mobile-jni", data.getString("engine"))
        assertEquals(1, data.getInt("abi_contract"))

        val err = PapzRustBridge.parseEnvelope("""{"ok":false,"error":"unknown op: bogus"}""")
        assertTrue(err.isFailure)
        assertTrue(err.exceptionOrNull() is PapzJniException)
        assertEquals("unknown op: bogus", err.exceptionOrNull()?.message)

        for (bad in listOf(null, "", "   ", "{not json", "{}", """{"ok":"yes","data":{}}""", """{"ok":true}""")) {
            val res = PapzRustBridge.parseEnvelope(bad)
            assertTrue("expected failure for input=$bad", res.isFailure)
        }
    }

    @Test
    fun invokeAndInvokeBytes_pinExecutionToIoDispatcher() = runBlocking {
        val ioExecutor = Executors.newSingleThreadExecutor { r -> Thread(r, "papz-jni-io-test") }
        val ioThreadName = AtomicReference<String>()
        val bytesThreadName = AtomicReference<String>()
        try {
            PapzRustBridge.ioDispatcher = ioExecutor.asCoroutineDispatcher()
            PapzRustBridge.transport = object : PapzRustBridge.Transport {
                override val isAvailable: Boolean = true
                override val unavailableReason: String? = null
                override fun invoke(op: String, payloadJson: String): String {
                    ioThreadName.set(Thread.currentThread().name)
                    return """{"ok":true,"data":{"version":"0.1.8","engine":"papz-mobile-jni","abi_contract":1}}"""
                }

                override fun invokeBytes(op: String, payload: ByteArray): ByteArray {
                    bytesThreadName.set(Thread.currentThread().name)
                    return ByteArray(32) { idx -> idx.toByte() }
                }
            }

            val callerThread = Thread.currentThread().name
            val ping = PapzRustBridge.ping().getOrThrow()
            assertEquals("papz-mobile-jni", ping.engine)
            assertEquals("0.1.8", ping.version)
            assertEquals(1, ping.abiContract)
            assertTrue("expected IO dispatcher thread, got ${ioThreadName.get()}", ioThreadName.get().startsWith("papz-jni-io-test"))
            assertTrue(ioThreadName.get() != callerThread)

            val pin = PapzRustBridge.sha256CertPin(byteArrayOf(1, 2, 3)).getOrThrow()
            assertEquals(32, pin.size)
            assertTrue("expected IO dispatcher thread, got ${bytesThreadName.get()}", bytesThreadName.get().startsWith("papz-jni-io-test"))
        } finally {
            ioExecutor.shutdownNow()
        }
    }

    @Test
    fun typedMethods_roundTripStructuredPayloadsViaTransport() = runBlocking {
        val capturedOp = AtomicReference<String>()
        val capturedPayload = AtomicReference<String>()

        PapzRustBridge.transport = object : PapzRustBridge.Transport {
            override val isAvailable: Boolean = true
            override val unavailableReason: String? = null

            override fun invoke(op: String, payloadJson: String): String {
                capturedOp.set(op)
                capturedPayload.set(payloadJson)
                return when (op) {
                    "validate_cidr" -> {
                        val cidr = JSONObject(payloadJson).getString("cidr")
                        if (cidr == "fd12:3456:789a::1/48") {
                            """{"ok":true,"data":{"valid":true,"normalized":"fd12:3456:789a::/48","is_loopback":false,"is_private":true,"prefix_len":48}}"""
                        } else {
                            """{"ok":true,"data":{"valid":false,"normalized":"","is_loopback":false,"is_private":false,"prefix_len":0}}"""
                        }
                    }

                    "check_ip_allowed" -> {
                        val req = JSONObject(payloadJson)
                        val ip = req.getString("ip")
                        val cidrs = req.getJSONArray("cidrs")
                        if (ip == "192.168.1.55" && cidrs.length() == 2) {
                            """{"ok":true,"data":{"allowed":true,"matched_cidr":"192.168.1.0/24"}}"""
                        } else {
                            """{"ok":true,"data":{"allowed":false,"matched_cidr":null}}"""
                        }
                    }

                    "validate_pairing_code" -> {
                        val code = JSONObject(payloadJson).getString("code")
                        if (code == "123-456") {
                            """{"ok":true,"data":{"valid":true,"normalized":"123456"}}"""
                        } else {
                            """{"ok":true,"data":{"valid":false,"normalized":""}}"""
                        }
                    }

                    else -> """{"ok":false,"error":"unknown op: $op"}"""
                }
            }

            override fun invokeBytes(op: String, payload: ByteArray): ByteArray? =
                if (op == "sha256_cert_pin") ByteArray(32) { 0xAB.toByte() } else null
        }

        val v6 = PapzRustBridge.validateCidr("fd12:3456:789a::1/48").getOrThrow()
        assertEquals("validate_cidr", capturedOp.get())
        assertTrue(v6.valid)
        assertEquals("fd12:3456:789a::/48", v6.normalized)
        assertTrue(v6.isPrivate)
        assertFalse(v6.isLoopback)
        assertTrue(v6.isPrivateOrLocal)
        assertEquals(48, v6.prefixLen)

        val allowed = PapzRustBridge.checkIpAllowed(
            "192.168.1.55",
            listOf("127.0.0.1/32", "192.168.1.0/24"),
        ).getOrThrow()
        assertTrue(allowed.allowed)
        assertEquals("192.168.1.0/24", allowed.matchedCidr)
        val payloadObj = JSONObject(capturedPayload.get())
        assertEquals("192.168.1.55", payloadObj.getString("ip"))
        assertEquals(JSONArray(listOf("127.0.0.1/32", "192.168.1.0/24")).toString(), payloadObj.getJSONArray("cidrs").toString())

        val denied = PapzRustBridge.checkIpAllowed("198.51.100.9", listOf("127.0.0.1/32")).getOrThrow()
        assertFalse(denied.allowed)
        assertNull(denied.matchedCidr)

        val pairOk = PapzRustBridge.validatePairingCode("123-456").getOrThrow()
        assertTrue(pairOk.valid)
        assertEquals("123456", pairOk.normalized)

        val pin = PapzRustBridge.sha256CertPin(byteArrayOf(0x30, 0x82.toByte())).getOrThrow()
        assertArrayEquals(ByteArray(32) { 0xAB.toByte() }, pin)
        assertEquals("ab".repeat(32), PapzRustBridge.formatPinHex(pin))
    }

    @Test
    fun sha256CertPin_rejectsWrongDigestLengthOrNull() = runBlocking {
        PapzRustBridge.transport = object : PapzRustBridge.Transport {
            override val isAvailable: Boolean = true
            override val unavailableReason: String? = null
            override fun invoke(op: String, payloadJson: String): String = """{"ok":false,"error":"unused"}"""
            override fun invokeBytes(op: String, payload: ByteArray): ByteArray? =
                if (payload.isEmpty()) null else byteArrayOf(1, 2, 3)
        }

        assertTrue(PapzRustBridge.sha256CertPin(byteArrayOf()).isFailure)
        assertTrue(PapzRustBridge.sha256CertPin(byteArrayOf(42)).isFailure)
    }

    @Test
    fun unloadedNativeLib_failsGracefullyAndUsesKotlinFallbacks() = runBlocking {
        // On host JVM tests without Android arm64/x86_64 JNI on java.library.path, loader fails cleanly.
        assertFalse(PapzRustBridge.isLoaded)
        assertNotNull(PapzRustBridge.loadError)
        assertTrue(PapzRustBridge.ping().isFailure)
        assertTrue(PapzRustBridge.sha256CertPin(byteArrayOf(1, 2, 3)).isFailure)

        // CIDR fallback matches Rust contract for IPv4 private, loopback, public, and malformed inputs.
        val lan = PapzRustBridge.validateCidrWithFallback("192.168.1.42/24")
        assertTrue(lan.valid)
        assertEquals("192.168.1.0/24", lan.normalized)
        assertTrue(lan.isPrivate)
        assertFalse(lan.isLoopback)
        assertTrue(lan.isPrivateOrLocal)
        assertEquals(24, lan.prefixLen)

        val loop = PapzRustBridge.validateCidrWithFallback("127.0.0.1")
        assertTrue(loop.valid)
        assertEquals("127.0.0.1/32", loop.normalized)
        assertTrue(loop.isLoopback)
        assertFalse(loop.isPrivate)
        assertTrue(loop.isPrivateOrLocal)

        val pub = PapzRustBridge.validateCidrWithFallback("198.51.100.10/24")
        assertTrue(pub.valid)
        assertEquals("198.51.100.0/24", pub.normalized)
        assertFalse(pub.isPrivateOrLocal)

        val bad = PapzRustBridge.validateCidrWithFallback("not-a-cidr")
        assertFalse(bad.valid)
        assertEquals("", bad.normalized)

        // Pairing code fallback normalizes dashes/spaces and enforces 6 ASCII digits.
        val codeOk = PapzRustBridge.validatePairingCodeWithFallback(" 004-291 ")
        assertTrue(codeOk.valid)
        assertEquals("004291", codeOk.normalized)

        for (invalidCode in listOf("", "12345", "1234567", "12345a", "123_456")) {
            val res = PapzRustBridge.validatePairingCodeWithFallback(invalidCode)
            assertFalse("expected invalid for $invalidCode", res.valid)
            assertEquals("", res.normalized)
        }

        // CidrFirewall falls back to pure-Kotlin matching cleanly when JNI is unavailable.
        val cidrs = listOf("127.0.0.1/32", "192.168.1.0/24")
        assertTrue(CidrFirewall.isAllowed(InetAddress.getByName("192.168.1.99"), cidrs))
        assertFalse(CidrFirewall.isAllowed(InetAddress.getByName("198.51.100.9"), cidrs))
        assertTrue(CidrFirewall.isAllowed(InetAddress.getByName("127.0.0.1"), emptyList()))
    }

    @Test
    fun cidrFirewall_delegatesToRustBridgeWhenLoaded() {
        val calls = mutableListOf<Pair<String, String>>()
        PapzRustBridge.transport = object : PapzRustBridge.Transport {
            override val isAvailable: Boolean = true
            override val unavailableReason: String? = null
            override fun invoke(op: String, payloadJson: String): String {
                calls += op to payloadJson
                val ip = JSONObject(payloadJson).getString("ip")
                return if (ip.startsWith("fd12:")) {
                    """{"ok":true,"data":{"allowed":true,"matched_cidr":"fd12::/16"}}"""
                } else {
                    """{"ok":true,"data":{"allowed":false,"matched_cidr":null}}"""
                }
            }

            override fun invokeBytes(op: String, payload: ByteArray): ByteArray? = null
        }

        assertTrue(CidrFirewall.isAllowed(InetAddress.getByName("fd12::42"), listOf("fd12::/16")))
        assertFalse(CidrFirewall.isAllowed(InetAddress.getByName("198.51.100.9"), listOf("fd12::/16")))
        assertEquals(2, calls.size)
        assertEquals("check_ip_allowed", calls[0].first)
    }
}
