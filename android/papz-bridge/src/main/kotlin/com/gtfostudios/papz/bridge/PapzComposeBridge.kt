// Optional debug-only Jetpack Compose QA bridge for papz-mobile (zero network ports; ADB ordered broadcasts only).
// Contract: mirrors Flutter ext.papz.camera.inject / ext.papz.audio.inject semantics via PapzBridgeRegistry + PapzBridgeReceiver.
package com.gtfostudios.papz.bridge

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import java.io.File
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference

/**
 * Wraps the root Compose hierarchy with `Modifier.semantics { testTagsAsResourceId = true }` so
 * every descendant [Modifier.papzTag] / [Modifier.testTag] appears as an Android `resource-id`
 * in `uiautomator dump` and `papz-mobile` semantic snapshots.
 */
@Composable
fun PapzTestTagsRoot(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit,
) {
    Box(
        modifier = modifier.semantics { testTagsAsResourceId = true },
        content = content,
    )
}

/**
 * Attaches a stable semantic test tag exposed as `resource-id` beneath [PapzTestTagsRoot].
 */
fun Modifier.papzTag(tag: String): Modifier = testTag(tag)

/** Metadata accompanying an injected camera frame (mirrors `ext.papz.camera.inject`). */
data class CameraFrameMeta(
    val mimeType: String = PapzBridgeRegistry.DEFAULT_CAMERA_MIME_TYPE,
)

/** Metadata accompanying injected PCM audio (mirrors `ext.papz.audio.inject`). */
data class AudioMeta(
    val sampleRate: Int = PapzBridgeRegistry.DEFAULT_AUDIO_SAMPLE_RATE,
    val channels: Int = PapzBridgeRegistry.DEFAULT_AUDIO_CHANNELS,
)

/**
 * Thread-safe debug-only hook registry bridging Jetpack Compose apps with `papz-mobile` over
 * local ADB broadcasts without opening any network socket.
 */
object PapzBridgeRegistry {
    const val DEFAULT_CAMERA_MIME_TYPE: String = "image/jpeg"
    const val DEFAULT_AUDIO_SAMPLE_RATE: Int = 16_000
    const val DEFAULT_AUDIO_CHANNELS: Int = 1

    // Cap decoded payloads at 16 MiB so malformed inputs cannot exhaust app heap.
    const val MAX_PAYLOAD_BYTES: Int = 16 * 1024 * 1024

    private val cameraInjector = AtomicReference<((ByteArray, CameraFrameMeta) -> Unit)?>(null)
    private val audioInjector = AtomicReference<((ByteArray, AudioMeta) -> Unit)?>(null)
    private val stateProviders = ConcurrentHashMap<String, () -> String>()
    private val flags = ConcurrentHashMap<String, String>()
    private val flagListeners = CopyOnWriteArrayList<(String, String) -> Unit>()

    /** Registers a debug camera frame injector receiving raw encoded image bytes (JPEG/PNG/WebP). */
    fun registerCameraInjector(injector: (ByteArray) -> Unit) {
        cameraInjector.set { bytes, _ -> injector(bytes) }
    }

    /** Registers a debug camera frame injector that also receives [CameraFrameMeta]. */
    fun registerCameraInjectorWithMeta(injector: (ByteArray, CameraFrameMeta) -> Unit) {
        cameraInjector.set(injector)
    }

    /** Unregisters the active camera frame injector. */
    fun clearCameraInjector() {
        cameraInjector.set(null)
    }

    /** Returns `true` if a camera frame injector is currently registered. */
    fun hasCameraInjector(): Boolean = cameraInjector.get() != null

    /**
     * Decodes a camera frame from an on-device file path (`file://...` or absolute path) or
     * Base64 string (`base64:...`, `data:...;base64,...`, or raw Base64) and invokes the registered
     * camera injector. Returns the decoded byte count.
     */
    fun injectCameraFrame(
        pathOrBase64: String,
        mimeType: String = DEFAULT_CAMERA_MIME_TYPE,
    ): Int {
        val normalizedMime = mimeType.trim()
        require(normalizedMime.isNotEmpty()) { "mimeType must not be empty" }
        val injector = cameraInjector.get()
            ?: throw IllegalStateException("no camera injector registered")
        val bytes = decodePayload(pathOrBase64)
        injector.invoke(bytes, CameraFrameMeta(mimeType = normalizedMime))
        return bytes.size
    }

    /** Registers a debug audio injector receiving raw PCM or encoded audio bytes. */
    fun registerAudioInjector(injector: (ByteArray) -> Unit) {
        audioInjector.set { bytes, _ -> injector(bytes) }
    }

    /** Registers a debug audio injector that also receives [AudioMeta]. */
    fun registerAudioInjectorWithMeta(injector: (ByteArray, AudioMeta) -> Unit) {
        audioInjector.set(injector)
    }

    /** Unregisters the active audio injector. */
    fun clearAudioInjector() {
        audioInjector.set(null)
    }

    /** Returns `true` if an audio injector is currently registered. */
    fun hasAudioInjector(): Boolean = audioInjector.get() != null

    /**
     * Decodes audio bytes from an on-device file path or Base64 string and invokes the registered
     * audio injector. Mirrors `ext.papz.audio.inject` parameter validation (`sampleRate > 0`,
     * `channels > 0`). Returns the decoded byte count.
     */
    fun injectAudio(
        pathOrBase64: String,
        sampleRate: Int = DEFAULT_AUDIO_SAMPLE_RATE,
        channels: Int = DEFAULT_AUDIO_CHANNELS,
    ): Int {
        require(sampleRate > 0 && channels > 0) {
            "sampleRate ($sampleRate) and channels ($channels) must be > 0"
        }
        val injector = audioInjector.get()
            ?: throw IllegalStateException("no audio injector registered")
        val bytes = decodePayload(pathOrBase64)
        injector.invoke(bytes, AudioMeta(sampleRate = sampleRate, channels = channels))
        return bytes.size
    }

    /**
     * Registers a named debug state provider. The provider may return either a valid JSON value
     * (embedded directly in [dumpStateJson]) or a plain string (JSON-escaped automatically).
     */
    fun registerStateProvider(name: String, provider: () -> String) {
        val key = name.trim()
        require(key.isNotEmpty()) { "state provider name must not be blank" }
        stateProviders[key] = provider
    }

    /** Unregisters a previously registered state provider. */
    fun unregisterStateProvider(name: String) {
        stateProviders.remove(name.trim())
    }

    /** Returns a sorted snapshot of registered state provider names. */
    fun stateProviderNames(): List<String> = stateProviders.keys.sorted()

    /**
     * Evaluates all registered state providers and returns a deterministic JSON object containing
     * both `state` (keyed by provider name) and `flags` (keyed by flag name).
     */
    fun dumpStateJson(): String {
        val stateJson = buildStateEntriesJson(stateProviders.keys.sorted())
        val flagsJson = buildFlagsObjectJson()
        return "{\"flags\":$flagsJson,\"state\":$stateJson}"
    }

    internal fun dumpSingleStateJson(name: String): String? {
        val key = name.trim()
        val provider = stateProviders[key] ?: return null
        val valueJson = evaluateProviderAsJson(provider)
        return "{${PapzBridgeJson.quote(key)}:$valueJson}"
    }

    /** Sets a runtime QA feature flag and notifies registered listeners. */
    fun setFlag(key: String, value: String) {
        val normalizedKey = key.trim()
        require(normalizedKey.isNotEmpty()) { "flag key must not be blank" }
        flags[normalizedKey] = value
        for (listener in flagListeners) {
            runCatching { listener(normalizedKey, value) }
        }
    }

    /** Reads a runtime QA feature flag, or `null` if unset. */
    fun getFlag(key: String): String? = flags[key.trim()]

    /** Removes a runtime QA feature flag, returning its previous value if present. */
    fun removeFlag(key: String): String? = flags.remove(key.trim())

    /** Returns an immutable snapshot of all currently set QA flags. */
    fun allFlags(): Map<String, String> = flags.toSortedMap()

    /** Subscribes to flag updates triggered by [setFlag] or `PapzBridgeReceiver`. */
    fun registerFlagListener(listener: (key: String, value: String) -> Unit) {
        flagListeners.addIfAbsent(listener)
    }

    /** Removes a previously registered flag listener. */
    fun unregisterFlagListener(listener: (key: String, value: String) -> Unit) {
        flagListeners.remove(listener)
    }

    /** Clears all injectors, state providers, flags, and listeners (intended for test cleanup). */
    fun reset() {
        cameraInjector.set(null)
        audioInjector.set(null)
        stateProviders.clear()
        flags.clear()
        flagListeners.clear()
    }

    internal fun buildFlagsObjectJson(): String =
        PapzBridgeJson.stringMapObject(flags.toSortedMap())

    internal fun buildStateObjectJson(): String =
        buildStateEntriesJson(stateProviders.keys.sorted())

    private fun buildStateEntriesJson(keys: List<String>): String {
        val sb = StringBuilder()
        sb.append('{')
        var first = true
        for (key in keys) {
            val provider = stateProviders[key] ?: continue
            if (!first) sb.append(',')
            first = false
            sb.append(PapzBridgeJson.quote(key))
            sb.append(':')
            sb.append(evaluateProviderAsJson(provider))
        }
        sb.append('}')
        return sb.toString()
    }

    private fun evaluateProviderAsJson(provider: () -> String): String =
        try {
            val raw = provider()
            val trimmed = raw.trim()
            if (trimmed.isNotEmpty() && PapzBridgeJson.isValidJsonValue(trimmed)) {
                trimmed
            } else {
                PapzBridgeJson.quote(raw)
            }
        } catch (t: Throwable) {
            val detail = t.message?.takeIf { it.isNotBlank() } ?: (t::class.simpleName ?: "error")
            "{\"error\":${PapzBridgeJson.quote(detail)}}"
        }

    internal fun decodePayload(pathOrBase64: String): ByteArray {
        val trimmed = pathOrBase64.trim()
        require(trimmed.isNotEmpty()) { "payload must not be empty" }

        // 1. Explicit file:// URI.
        if (trimmed.startsWith("file://")) {
            return readBoundedFile(File(trimmed.removePrefix("file://")))
        }

        // 2. Explicit base64: or data:<mime>;base64,<payload> prefix.
        if (trimmed.startsWith("base64:")) {
            return decodeBase64Bounded(trimmed.removePrefix("base64:"))
        }
        if (trimmed.startsWith("data:")) {
            val marker = ";base64,"
            val idx = trimmed.indexOf(marker)
            if (idx > 0) {
                return decodeBase64Bounded(trimmed.substring(idx + marker.length))
            }
        }

        // 3. Existing absolute on-device file path.
        // Do NOT treat any leading '/' as a file unconditionally: Base64-encoded JPEGs begin with "/9j/".
        if (!trimmed.contains('\n') && !trimmed.contains('\r') && trimmed.length <= 4096) {
            val candidate = File(trimmed)
            if (candidate.isAbsolute && candidate.isFile) {
                return readBoundedFile(candidate)
            }
        }

        // 4. Raw standard or URL-safe Base64 string.
        return try {
            decodeBase64Bounded(trimmed)
        } catch (e: IllegalArgumentException) {
            if (trimmed.startsWith("/") && !trimmed.contains('\n')) {
                throw IllegalArgumentException(
                    "payload is neither an existing readable file nor valid Base64",
                    e,
                )
            }
            throw e
        }
    }

    private fun readBoundedFile(file: File): ByteArray {
        require(file.exists() && file.isFile) { "file not found: ${file.path}" }
        require(file.canRead()) { "file is not readable: ${file.path}" }
        val size = file.length()
        require(size > 0L) { "file is empty: ${file.path}" }
        require(size <= MAX_PAYLOAD_BYTES.toLong()) {
            "file exceeds max payload size ($MAX_PAYLOAD_BYTES bytes): $size"
        }
        return file.readBytes()
    }

    private fun decodeBase64Bounded(raw: String): ByteArray {
        val compact = buildString(raw.length) {
            for (ch in raw) {
                if (!ch.isWhitespace()) append(ch)
            }
        }
        require(compact.isNotEmpty()) { "base64 payload must not be empty" }
        // Base64 expands 3 bytes into 4 chars; reject oversized strings before allocating decode buffer.
        val maxEncodedChars = ((MAX_PAYLOAD_BYTES.toLong() + 2L) / 3L) * 4L + 4L
        require(compact.length.toLong() <= maxEncodedChars) {
            "base64 payload exceeds max payload size ($MAX_PAYLOAD_BYTES bytes)"
        }
        val useUrlDecoder = compact.indexOf('-') >= 0 || compact.indexOf('_') >= 0
        val decoded = if (useUrlDecoder) {
            Base64.getUrlDecoder().decode(compact)
        } else {
            Base64.getDecoder().decode(compact)
        }
        require(decoded.isNotEmpty()) { "decoded payload must not be empty" }
        require(decoded.size <= MAX_PAYLOAD_BYTES) {
            "decoded payload exceeds max payload size ($MAX_PAYLOAD_BYTES bytes): ${decoded.size}"
        }
        return decoded
    }
}

/**
 * Debug-only [BroadcastReceiver] handling `com.gtfostudios.papz.BRIDGE_CMD` ordered broadcasts
 * from `adb shell am broadcast` and returning deterministic JSON in `resultData`.
 *
 * Security boundary:
 * - Strictly refuses to execute unless `ApplicationInfo.FLAG_DEBUGGABLE` is set on the host app.
 * - Opens zero network ports; reachable only via local ADB shell broadcasts.
 * - Declared only in `src/debug/AndroidManifest.xml` so release/Play builds never export it.
 */
class PapzBridgeReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        // 1. Enforce debuggable runtime gate unconditionally before reading any extras.
        val isDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (!isDebuggable) {
            reply(
                Activity.RESULT_CANCELED,
                PapzBridgeCommandDispatcher.errorJson(
                    op = null,
                    message = "papz-bridge disabled on non-debuggable build",
                ),
            )
            return
        }

        // 2. Validate broadcast action.
        if (intent == null || intent.action != ACTION_BRIDGE_CMD) {
            reply(
                Activity.RESULT_CANCELED,
                PapzBridgeCommandDispatcher.errorJson(
                    op = null,
                    message = "unexpected action: ${intent?.action ?: "null"}",
                ),
            )
            return
        }

        // 3. Extract extras and dispatch synchronously.
        val op = intent.getStringExtra(EXTRA_OP)?.trim()
        val result = try {
            val params = PapzBridgeCommandParams(
                key = intent.getStringExtra(EXTRA_KEY),
                value = intent.getStringExtra(EXTRA_VALUE),
                name = intent.getStringExtra(EXTRA_NAME),
                data = intent.firstStringExtra(EXTRA_DATA, "imageBase64", "pcmBase64", "path", "payload"),
                mimeType = intent.firstStringExtra(EXTRA_MIME_TYPE, "mime_type")
                    ?: PapzBridgeRegistry.DEFAULT_CAMERA_MIME_TYPE,
                sampleRate = intent.readPositiveIntExtra(
                    EXTRA_SAMPLE_RATE,
                    "sample_rate",
                    defaultValue = PapzBridgeRegistry.DEFAULT_AUDIO_SAMPLE_RATE,
                ),
                channels = intent.readPositiveIntExtra(
                    EXTRA_CHANNELS,
                    defaultValue = PapzBridgeRegistry.DEFAULT_AUDIO_CHANNELS,
                ),
            )
            PapzBridgeCommandDispatcher.dispatch(
                op = op,
                params = params,
                packageName = context.packageName,
            )
        } catch (t: Throwable) {
            val msg = t.message?.takeIf { it.isNotBlank() } ?: (t::class.simpleName ?: "bridge error")
            PapzBridgeCommandResult(
                ok = false,
                json = PapzBridgeCommandDispatcher.errorJson(op = op, message = msg),
            )
        }

        reply(if (result.ok) Activity.RESULT_OK else Activity.RESULT_CANCELED, result.json)
    }

    private fun reply(resultCode: Int, json: String) {
        if (isOrderedBroadcast) {
            setResult(resultCode, json, null)
        }
    }

    private fun Intent.firstStringExtra(vararg keys: String): String? {
        for (key in keys) {
            val value = getStringExtra(key)
            if (value != null) return value
        }
        return null
    }

    private fun Intent.readPositiveIntExtra(vararg keys: String, defaultValue: Int): Int {
        for (key in keys) {
            if (!hasExtra(key)) continue
            val asString = getStringExtra(key)
            if (asString != null) {
                val parsed = asString.trim().toIntOrNull()
                    ?: throw IllegalArgumentException("invalid integer extra '$key': $asString")
                require(parsed > 0) { "extra '$key' must be > 0 (got $parsed)" }
                return parsed
            }
            val asInt = getIntExtra(key, Int.MIN_VALUE)
            if (asInt != Int.MIN_VALUE) {
                require(asInt > 0) { "extra '$key' must be > 0 (got $asInt)" }
                return asInt
            }
        }
        return defaultValue
    }

    companion object {
        const val ACTION_BRIDGE_CMD: String = "com.gtfostudios.papz.BRIDGE_CMD"

        const val EXTRA_OP: String = "op"
        const val EXTRA_KEY: String = "key"
        const val EXTRA_VALUE: String = "value"
        const val EXTRA_NAME: String = "name"
        const val EXTRA_DATA: String = "data"
        const val EXTRA_MIME_TYPE: String = "mimeType"
        const val EXTRA_SAMPLE_RATE: String = "sampleRate"
        const val EXTRA_CHANNELS: String = "channels"

        const val OP_PING: String = "ping"
        const val OP_STATE_DUMP: String = "state_dump"
        const val OP_SET_FLAG: String = "set_flag"
        const val OP_CAMERA_INJECT: String = "camera_inject"
        const val OP_AUDIO_INJECT: String = "audio_inject"

        const val PROTOCOL_VERSION: Int = 1
    }
}

internal data class PapzBridgeCommandParams(
    val key: String? = null,
    val value: String? = null,
    val name: String? = null,
    val data: String? = null,
    val mimeType: String = PapzBridgeRegistry.DEFAULT_CAMERA_MIME_TYPE,
    val sampleRate: Int = PapzBridgeRegistry.DEFAULT_AUDIO_SAMPLE_RATE,
    val channels: Int = PapzBridgeRegistry.DEFAULT_AUDIO_CHANNELS,
)

internal data class PapzBridgeCommandResult(
    val ok: Boolean,
    val json: String,
)

/**
 * Pure-Kotlin command dispatcher invoked by [PapzBridgeReceiver] so all bridge operations can be
 * exhaustively unit-tested on the JVM without requiring Android framework mocks.
 */
internal object PapzBridgeCommandDispatcher {
    fun dispatch(
        op: String?,
        params: PapzBridgeCommandParams,
        packageName: String,
    ): PapzBridgeCommandResult {
        if (op.isNullOrEmpty()) {
            return PapzBridgeCommandResult(
                ok = false,
                json = errorJson(
                    op = null,
                    message = "missing required extra: op (expected ping|state_dump|set_flag|camera_inject|audio_inject)",
                ),
            )
        }

        return try {
            when (op) {
                PapzBridgeReceiver.OP_PING -> handlePing(packageName)
                PapzBridgeReceiver.OP_STATE_DUMP -> handleStateDump(params)
                PapzBridgeReceiver.OP_SET_FLAG -> handleSetFlag(params)
                PapzBridgeReceiver.OP_CAMERA_INJECT -> handleCameraInject(params)
                PapzBridgeReceiver.OP_AUDIO_INJECT -> handleAudioInject(params)
                else -> PapzBridgeCommandResult(
                    ok = false,
                    json = errorJson(
                        op = op,
                        message = "unknown op: $op (expected ping|state_dump|set_flag|camera_inject|audio_inject)",
                    ),
                )
            }
        } catch (t: Throwable) {
            val detail = t.message?.takeIf { it.isNotBlank() } ?: (t::class.simpleName ?: "bridge error")
            PapzBridgeCommandResult(ok = false, json = errorJson(op = op, message = detail))
        }
    }

    private fun handlePing(packageName: String): PapzBridgeCommandResult {
        val providers = PapzBridgeRegistry.stateProviderNames()
        val providersJson = providers.joinToString(prefix = "[", postfix = "]") {
            PapzBridgeJson.quote(it)
        }
        val flagsCount = PapzBridgeRegistry.allFlags().size
        val json = buildString {
            append("{\"ok\":true")
            append(",\"op\":\"ping\"")
            append(",\"bridge\":\"papz-compose-bridge\"")
            append(",\"protocol\":")
            append(PapzBridgeReceiver.PROTOCOL_VERSION)
            append(",\"package\":")
            append(PapzBridgeJson.quote(packageName))
            append(",\"capabilities\":{")
            append("\"audio_inject\":")
            append(PapzBridgeRegistry.hasAudioInjector())
            append(",\"camera_inject\":")
            append(PapzBridgeRegistry.hasCameraInjector())
            append(",\"set_flag\":true")
            append(",\"state_dump\":true")
            append('}')
            append(",\"state_providers\":")
            append(providersJson)
            append(",\"flags_count\":")
            append(flagsCount)
            append('}')
        }
        return PapzBridgeCommandResult(ok = true, json = json)
    }

    private fun handleStateDump(params: PapzBridgeCommandParams): PapzBridgeCommandResult {
        val requestedName = params.name?.trim()?.takeIf { it.isNotEmpty() }
        val stateJson = if (requestedName != null) {
            PapzBridgeRegistry.dumpSingleStateJson(requestedName)
                ?: return PapzBridgeCommandResult(
                    ok = false,
                    json = errorJson(
                        op = PapzBridgeReceiver.OP_STATE_DUMP,
                        message = "state provider not registered: $requestedName",
                    ),
                )
        } else {
            PapzBridgeRegistry.buildStateObjectJson()
        }
        val flagsJson = PapzBridgeRegistry.buildFlagsObjectJson()
        val json = "{\"ok\":true,\"op\":\"state_dump\",\"flags\":$flagsJson,\"state\":$stateJson}"
        return PapzBridgeCommandResult(ok = true, json = json)
    }

    private fun handleSetFlag(params: PapzBridgeCommandParams): PapzBridgeCommandResult {
        val key = params.key?.trim()
        if (key.isNullOrEmpty()) {
            return PapzBridgeCommandResult(
                ok = false,
                json = errorJson(
                    op = PapzBridgeReceiver.OP_SET_FLAG,
                    message = "missing required extra: key",
                ),
            )
        }
        val value = params.value
            ?: return PapzBridgeCommandResult(
                ok = false,
                json = errorJson(
                    op = PapzBridgeReceiver.OP_SET_FLAG,
                    message = "missing required extra: value",
                ),
            )
        PapzBridgeRegistry.setFlag(key, value)
        val json = "{\"ok\":true,\"op\":\"set_flag\",\"key\":${PapzBridgeJson.quote(key)},\"value\":${PapzBridgeJson.quote(value)}}"
        return PapzBridgeCommandResult(ok = true, json = json)
    }

    private fun handleCameraInject(params: PapzBridgeCommandParams): PapzBridgeCommandResult {
        val data = params.data
            ?: return PapzBridgeCommandResult(
                ok = false,
                json = errorJson(
                    op = PapzBridgeReceiver.OP_CAMERA_INJECT,
                    message = "missing required extra: data (or imageBase64/path)",
                ),
            )
        val bytes = PapzBridgeRegistry.injectCameraFrame(data, params.mimeType)
        val json = "{\"ok\":true,\"op\":\"camera_inject\",\"bytes\":$bytes,\"mimeType\":${PapzBridgeJson.quote(params.mimeType.trim())}}"
        return PapzBridgeCommandResult(ok = true, json = json)
    }

    private fun handleAudioInject(params: PapzBridgeCommandParams): PapzBridgeCommandResult {
        val data = params.data
            ?: return PapzBridgeCommandResult(
                ok = false,
                json = errorJson(
                    op = PapzBridgeReceiver.OP_AUDIO_INJECT,
                    message = "missing required extra: data (or pcmBase64/path)",
                ),
            )
        val bytes = PapzBridgeRegistry.injectAudio(data, params.sampleRate, params.channels)
        val json = "{\"ok\":true,\"op\":\"audio_inject\",\"bytes\":$bytes,\"sampleRate\":${params.sampleRate},\"channels\":${params.channels}}"
        return PapzBridgeCommandResult(ok = true, json = json)
    }

    fun errorJson(op: String?, message: String): String = buildString {
        append("{\"ok\":false")
        if (op != null) {
            append(",\"op\":")
            append(PapzBridgeJson.quote(op))
        }
        append(",\"error\":")
        append(PapzBridgeJson.quote(message))
        append('}')
    }
}

/**
 * Minimal zero-dependency RFC 8259 JSON encoder and strict value validator so JSON output is
 * deterministic on Android and pure-JVM unit tests without pulling any serializer dependency.
 */
internal object PapzBridgeJson {
    private const val MAX_NESTING_DEPTH: Int = 64

    fun quote(value: String): String {
        val sb = StringBuilder(value.length + 2)
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u")
                    sb.append(ch.code.toString(16).padStart(4, '0'))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    fun stringMapObject(entries: Map<String, String>): String {
        val sb = StringBuilder()
        sb.append('{')
        var first = true
        for ((k, v) in entries) {
            if (!first) sb.append(',')
            first = false
            sb.append(quote(k))
            sb.append(':')
            sb.append(quote(v))
        }
        sb.append('}')
        return sb.toString()
    }

    fun isValidJsonValue(input: String): Boolean {
        val parser = StrictJsonValidator(input)
        return parser.parseValue(0) && parser.atEndAfterWhitespace()
    }

    private class StrictJsonValidator(private val s: String) {
        private var pos: Int = 0

        fun atEndAfterWhitespace(): Boolean {
            skipWhitespace()
            return pos == s.length
        }

        fun parseValue(depth: Int): Boolean {
            if (depth > MAX_NESTING_DEPTH) return false
            skipWhitespace()
            if (pos >= s.length) return false
            return when (s[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> parseString()
                't' -> consumeLiteral("true")
                'f' -> consumeLiteral("false")
                'n' -> consumeLiteral("null")
                '-', in '0'..'9' -> parseNumber()
                else -> false
            }
        }

        private fun parseObject(depth: Int): Boolean {
            pos++ // '{'
            skipWhitespace()
            if (pos < s.length && s[pos] == '}') {
                pos++
                return true
            }
            while (pos < s.length) {
                skipWhitespace()
                if (!parseString()) return false
                skipWhitespace()
                if (pos >= s.length || s[pos] != ':') return false
                pos++
                if (!parseValue(depth)) return false
                skipWhitespace()
                if (pos >= s.length) return false
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return true
                    }
                    else -> return false
                }
            }
            return false
        }

        private fun parseArray(depth: Int): Boolean {
            pos++ // '['
            skipWhitespace()
            if (pos < s.length && s[pos] == ']') {
                pos++
                return true
            }
            while (pos < s.length) {
                if (!parseValue(depth)) return false
                skipWhitespace()
                if (pos >= s.length) return false
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return true
                    }
                    else -> return false
                }
            }
            return false
        }

        private fun parseString(): Boolean {
            if (pos >= s.length || s[pos] != '"') return false
            pos++
            while (pos < s.length) {
                val ch = s[pos++]
                when {
                    ch == '"' -> return true
                    ch == '\\' -> {
                        if (pos >= s.length) return false
                        when (s[pos++]) {
                            '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> Unit
                            'u' -> {
                                if (pos + 4 > s.length) return false
                                repeat(4) {
                                    val h = s[pos++]
                                    val isHex = h in '0'..'9' || h in 'a'..'f' || h in 'A'..'F'
                                    if (!isHex) return false
                                }
                            }
                            else -> return false
                        }
                    }
                    ch.code < 0x20 -> return false
                }
            }
            return false
        }

        private fun parseNumber(): Boolean {
            if (pos < s.length && s[pos] == '-') pos++
            if (pos >= s.length) return false
            if (s[pos] == '0') {
                pos++
            } else if (s[pos] in '1'..'9') {
                while (pos < s.length && s[pos] in '0'..'9') pos++
            } else {
                return false
            }
            if (pos < s.length && s[pos] == '.') {
                pos++
                if (pos >= s.length || s[pos] !in '0'..'9') return false
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                if (pos >= s.length || s[pos] !in '0'..'9') return false
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            return true
        }

        private fun consumeLiteral(lit: String): Boolean {
            if (!s.startsWith(lit, pos)) return false
            pos += lit.length
            return true
        }

        private fun skipWhitespace() {
            while (pos < s.length) {
                when (s[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }
    }
}
