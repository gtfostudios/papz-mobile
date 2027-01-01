package com.gtfostudios.papzmobile.jni

import com.gtfostudios.papzmobile.security.Ipv4Cidr
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class PapzJniException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

data class PingInfo(
    val version: String,
    val engine: String,
    val abiContract: Int,
)

data class CidrValidation(
    val valid: Boolean,
    val normalized: String,
    val isLoopback: Boolean,
    val isPrivate: Boolean,
    val prefixLen: Int,
) {
    val isPrivateOrLocal: Boolean
        get() = isPrivate || isLoopback
}

data class IpAllowedResult(
    val allowed: Boolean,
    val matchedCidr: String?,
)

data class PairingCodeValidation(
    val valid: Boolean,
    val normalized: String,
)

/**
 * Thread-safe JNI bridge to Rust `libpapz_jni.so` (`crates/papz-mobile-jni`).
 *
 * Contract:
 * - All suspending entrypoints pin execution strictly to [Dispatchers.IO] (never UI thread).
 * - Mirrors `Java_com_gtfostudios_papzmobile_jni_PapzRustBridge_nativeInvoke` and
 *   `Java_com_gtfostudios_papzmobile_jni_PapzRustBridge_nativeInvokeBytes`.
 * - Falls back gracefully when the native library is absent (e.g. host JVM unit tests).
 */
object PapzRustBridge {
    private const val LIB_NAME = "papz_jni"
    private val loadLock = Any()

    @Volatile
    private var loadAttempted = false

    @Volatile
    private var loaded = false

    @Volatile
    private var lastLoadError: String? = null

    internal interface Transport {
        val isAvailable: Boolean
        val unavailableReason: String?
        fun invoke(op: String, payloadJson: String): String
        fun invokeBytes(op: String, payload: ByteArray): ByteArray?
    }

    private object JniTransport : Transport {
        override val isAvailable: Boolean
            get() = ensureLoaded()

        override val unavailableReason: String?
            get() {
                ensureLoaded()
                return lastLoadError
            }

        override fun invoke(op: String, payloadJson: String): String =
            nativeInvoke(op, payloadJson)

        override fun invokeBytes(op: String, payload: ByteArray): ByteArray? =
            nativeInvokeBytes(op, payload)
    }

    @Volatile
    internal var transport: Transport = JniTransport

    @Volatile
    internal var ioDispatcher: CoroutineDispatcher = Dispatchers.IO

    internal fun resetTestOverrides() {
        transport = JniTransport
        ioDispatcher = Dispatchers.IO
    }

    val isLoaded: Boolean
        get() = transport.isAvailable

    val loadError: String?
        get() = transport.unavailableReason

    /** One-shot, thread-safe native library loader; never throws on missing host `.so`. */
    fun ensureLoaded(): Boolean {
        if (loadAttempted) return loaded
        synchronized(loadLock) {
            if (loadAttempted) return loaded
            try {
                System.loadLibrary(LIB_NAME)
                loaded = true
                lastLoadError = null
            } catch (err: UnsatisfiedLinkError) {
                loaded = false
                lastLoadError = "UnsatisfiedLinkError: ${err.message ?: "failed to load lib$LIB_NAME.so"}"
            } catch (err: SecurityException) {
                loaded = false
                lastLoadError = "SecurityException: ${err.message ?: "blocked loading lib$LIB_NAME.so"}"
            } finally {
                loadAttempted = true
            }
            return loaded
        }
    }

    @JvmStatic
    external fun nativeInvoke(op: String, payloadJson: String): String

    @JvmStatic
    external fun nativeInvokeBytes(op: String, payload: ByteArray): ByteArray?

    /** Invokes a JSON-envelope native op on [Dispatchers.IO] and unwraps `{"ok":true,"data":...}`. */
    suspend fun invoke(op: String, payloadJson: String = "{}"): Result<String> =
        withContext(ioDispatcher) {
            invokeSync(op, payloadJson)
        }

    /** Invokes a binary native op on [Dispatchers.IO] (e.g. `"sha256_cert_pin"`). */
    suspend fun invokeBytes(op: String, payload: ByteArray): Result<ByteArray> =
        withContext(ioDispatcher) {
            invokeBytesSync(op, payload)
        }

    suspend fun ping(): Result<PingInfo> =
        invoke("ping", "{}").mapCatching { dataJson ->
            val obj = JSONObject(dataJson)
            PingInfo(
                version = obj.getString("version"),
                engine = obj.getString("engine"),
                abiContract = obj.getInt("abi_contract"),
            )
        }

    suspend fun validateCidr(cidr: String): Result<CidrValidation> {
        val payload = JSONObject().put("cidr", cidr).toString()
        return invoke("validate_cidr", payload).mapCatching(::parseCidrValidation)
    }

    suspend fun checkIpAllowed(ip: String, cidrs: List<String>): Result<IpAllowedResult> {
        val payload = JSONObject()
            .put("ip", ip)
            .put("cidrs", JSONArray(cidrs))
            .toString()
        return invoke("check_ip_allowed", payload).mapCatching(::parseIpAllowed)
    }

    suspend fun validatePairingCode(code: String): Result<PairingCodeValidation> {
        val payload = JSONObject().put("code", code).toString()
        return invoke("validate_pairing_code", payload).mapCatching(::parsePairingCodeValidation)
    }

    suspend fun sha256CertPin(derBytes: ByteArray): Result<ByteArray> =
        invokeBytes("sha256_cert_pin", derBytes).mapCatching { digest ->
            if (digest.size != 32) {
                throw PapzJniException("expected 32-byte SHA-256 digest, got ${digest.size}")
            }
            digest
        }

    /**
     * Validates a CIDR via Rust `papz-mobile-core` on [Dispatchers.IO], falling back cleanly to
     * pure-Kotlin [Ipv4Cidr] when the native `.so` is unavailable (e.g. host JVM unit tests).
     */
    suspend fun validateCidrWithFallback(cidr: String): CidrValidation =
        validateCidr(cidr).getOrElse { validateCidrKotlinFallback(cidr) }

    /**
     * Normalizes & validates a 6-digit pairing code via Rust JNI on [Dispatchers.IO], falling back
     * to identical pure-Kotlin validation when the native `.so` is unavailable.
     */
    suspend fun validatePairingCodeWithFallback(code: String): PairingCodeValidation =
        validatePairingCode(code).getOrElse { validatePairingCodeKotlinFallback(code) }

    /**
     * Synchronous helper strictly for background IO worker threads (e.g. socket accept in
     * `CompanionServer`). Callers on the UI thread MUST use the suspending APIs instead.
     */
    internal fun invokeSync(op: String, payloadJson: String = "{}"): Result<String> {
        val t = transport
        if (!t.isAvailable) {
            return Result.failure(
                PapzJniException(t.unavailableReason ?: "lib$LIB_NAME.so is not loaded"),
            )
        }
        val raw = try {
            t.invoke(op, payloadJson)
        } catch (err: Throwable) {
            return Result.failure(PapzJniException("nativeInvoke($op) failed: ${err.message}", err))
        }
        return parseEnvelope(raw)
    }

    internal fun invokeBytesSync(op: String, payload: ByteArray): Result<ByteArray> {
        val t = transport
        if (!t.isAvailable) {
            return Result.failure(
                PapzJniException(t.unavailableReason ?: "lib$LIB_NAME.so is not loaded"),
            )
        }
        val bytes = try {
            t.invokeBytes(op, payload)
        } catch (err: Throwable) {
            return Result.failure(PapzJniException("nativeInvokeBytes($op) failed: ${err.message}", err))
        }
        return if (bytes != null) {
            Result.success(bytes)
        } else {
            Result.failure(PapzJniException("nativeInvokeBytes($op) returned null"))
        }
    }

    internal fun checkIpAllowedSync(ip: String, cidrs: List<String>): Result<IpAllowedResult> {
        val payload = JSONObject()
            .put("ip", ip)
            .put("cidrs", JSONArray(cidrs))
            .toString()
        return invokeSync("check_ip_allowed", payload).mapCatching(::parseIpAllowed)
    }

    internal fun validateCidrSync(cidr: String): CidrValidation {
        val payload = JSONObject().put("cidr", cidr).toString()
        return invokeSync("validate_cidr", payload)
            .mapCatching(::parseCidrValidation)
            .getOrElse { validateCidrKotlinFallback(cidr) }
    }

    internal fun validatePairingCodeSync(code: String): PairingCodeValidation {
        val payload = JSONObject().put("code", code).toString()
        return invokeSync("validate_pairing_code", payload)
            .mapCatching(::parsePairingCodeValidation)
            .getOrElse { validatePairingCodeKotlinFallback(code) }
    }

    /** Parses a Rust JSON envelope (`{"ok":true,"data":...}` or `{"ok":false,"error":"..."}`). */
    internal fun parseEnvelope(rawJson: String?): Result<String> {
        if (rawJson.isNullOrBlank()) {
            return Result.failure(PapzJniException("empty JNI response envelope"))
        }
        val root = try {
            JSONObject(rawJson)
        } catch (err: Throwable) {
            return Result.failure(PapzJniException("malformed JNI JSON envelope: ${err.message}", err))
        }
        if (!root.has("ok") || root.opt("ok") !is Boolean) {
            return Result.failure(PapzJniException("JNI envelope missing boolean 'ok' field"))
        }
        return if (root.getBoolean("ok")) {
            if (!root.has("data")) {
                Result.failure(PapzJniException("JNI success envelope missing 'data' field"))
            } else {
                val data = root.get("data")
                Result.success(if (data === JSONObject.NULL) "null" else data.toString())
            }
        } else {
            val errMsg = root.optString("error").trim().ifEmpty { "unknown native bridge error" }
            Result.failure(PapzJniException(errMsg))
        }
    }

    internal fun validateCidrKotlinFallback(cidr: String): CidrValidation {
        val parsed = Ipv4Cidr.parse(cidr)
            ?: return CidrValidation(
                valid = false,
                normalized = "",
                isLoopback = false,
                isPrivate = false,
                prefixLen = 0,
            )
        val firstOctet = (parsed.networkBits ushr 24) and 0xFF
        val isLoopback = firstOctet == 127 && parsed.prefixLen >= 8
        val isPrivate = !isLoopback && parsed.isPrivateOrLocal()
        return CidrValidation(
            valid = true,
            normalized = parsed.canonical,
            isLoopback = isLoopback,
            isPrivate = isPrivate,
            prefixLen = parsed.prefixLen,
        )
    }

    internal fun validatePairingCodeKotlinFallback(code: String): PairingCodeValidation {
        val cleaned = buildString(code.length) {
            for (ch in code) {
                if (ch != '-' && !ch.isWhitespace()) {
                    append(ch)
                }
            }
        }
        val valid = cleaned.length == 6 && cleaned.all { it in '0'..'9' }
        return PairingCodeValidation(
            valid = valid,
            normalized = if (valid) cleaned else "",
        )
    }

    fun formatPinHex(digest: ByteArray): String =
        digest.joinToString("") { "%02x".format(it) }

    private fun parseCidrValidation(dataJson: String): CidrValidation {
        val obj = JSONObject(dataJson)
        return CidrValidation(
            valid = obj.getBoolean("valid"),
            normalized = obj.optString("normalized", ""),
            isLoopback = obj.optBoolean("is_loopback", false),
            isPrivate = obj.optBoolean("is_private", false),
            prefixLen = obj.optInt("prefix_len", 0),
        )
    }

    private fun parseIpAllowed(dataJson: String): IpAllowedResult {
        val obj = JSONObject(dataJson)
        val matched = if (obj.isNull("matched_cidr")) {
            null
        } else {
            obj.optString("matched_cidr").takeIf { it.isNotEmpty() }
        }
        return IpAllowedResult(
            allowed = obj.getBoolean("allowed"),
            matchedCidr = matched,
        )
    }

    private fun parsePairingCodeValidation(dataJson: String): PairingCodeValidation {
        val obj = JSONObject(dataJson)
        return PairingCodeValidation(
            valid = obj.getBoolean("valid"),
            normalized = obj.optString("normalized", ""),
        )
    }
}
