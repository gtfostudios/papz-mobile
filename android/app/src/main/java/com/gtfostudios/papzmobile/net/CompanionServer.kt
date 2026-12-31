package com.gtfostudios.papzmobile.net

import android.os.Build
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.security.CidrFirewall
import com.gtfostudios.papzmobile.security.KeystoreVault
import com.gtfostudios.papzmobile.security.PairedHostRecord
import com.gtfostudios.papzmobile.security.TlsIdentity
import com.gtfostudios.papzmobile.service.CompanionState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * Lightweight, zero-dependency LAN HTTP/1.1 server on fixed TCP port 8466 (`Host -> Phone`).
 * Enforces:
 * 1. Pre-handshake CidrFirewall check at socket accept() before reading HTTP bytes.
 * 2. Per-IP brute-force rate limit (5 attempts / 30s) on POST /api/pair/redeem.
 * 3. Constant-time 6-digit code & SHA-256 Bearer token verification.
 * 4. On-device Kill Switch (`paused == true` returns HTTP 423 Locked and hides ADB ports).
 */
class CompanionServer(
    private val port: Int = DEFAULT_PORT,
    private val scope: CoroutineScope,
) {
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var tlsCertSha256: String = ""
    private val rateWindows = ConcurrentHashMap<String, MutableList<Long>>()

    fun start() {
        stop()
        val tls = TlsIdentity.loadOrCreate()
        tlsCertSha256 = tls.certSha256Hex
        CompanionState.setTlsFingerprint(tls.certSha256Hex)

        val ss = (tls.sslContext.serverSocketFactory.createServerSocket() as SSLServerSocket).apply {
            reuseAddress = true
            val supported = supportedProtocols.toSet()
            enabledProtocols = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }.toTypedArray()
            bind(InetSocketAddress("0.0.0.0", port))
        }
        serverSocket = ss
        acceptJob = scope.launch(Dispatchers.IO) {
            while (isActive && !ss.isClosed) {
                val client = runCatching { ss.accept() }.getOrNull() ?: break
                launch(Dispatchers.IO) { handleClient(client) }
            }
        }
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private fun handleClient(socket: Socket) {
        socket.use { sock ->
            sock.soTimeout = 3000
            val peerAddr = sock.inetAddress
            val peerIp = peerAddr.hostAddress ?: "unknown"

            // 1. Pre-handshake Allowed CIDRs firewall gate BEFORE TLS ClientHello is parsed.
            val current = CompanionState.snapshot()
            if (!CidrFirewall.isAllowed(peerAddr, current.allowedCidrs)) {
                CompanionState.recordBlockedIp(peerIp)
                return
            }

            // 2. Complete TLS 1.3 handshake with hardware-backed ECDSA P-256 certificate.
            if (sock is SSLSocket) {
                if (runCatching { sock.startHandshake() }.isFailure) return
            }

            val input = BufferedInputStream(sock.getInputStream())
            val output = sock.getOutputStream()
            val req = parseHttpRequest(input) ?: return

            when {
                req.method == "GET" && req.path == "/hello" -> handleHello(output)
                req.method == "POST" && req.path == "/api/pair/redeem" -> handlePairRedeem(peerIp, req.body, output)
                req.method == "GET" && req.path == "/api/status" -> handleStatus(peerIp, req.headers, output)
                else -> writeJson(output, 404, "Not Found", JSONObject().put("error", "not found"))
            }
        }
    }

    private fun handleHello(output: OutputStream) {
        // Zero-leak banner: NEVER exposes Wireless ADB ports to unauthenticated LAN scans.
        val st = CompanionState.snapshot()
        val payload = JSONObject().apply {
            put("service", "papz-mobile-companion")
            put("version", BuildConfig.VERSION_NAME)
            put("device_name", deviceDisplayName())
            put("platform", "android")
            put("tls", true)
            put("cert_sha256", tlsCertSha256)
            put("pairing_open", st.isPairingActive())
            put("paused", st.paused)
        }
        writeJson(output, 200, "OK", payload)
    }

    private fun handlePairRedeem(peerIp: String, body: String, output: OutputStream) {
        val st = CompanionState.snapshot()
        if (st.paused) {
            writeJson(
                output,
                423,
                "Locked",
                JSONObject().put("paused", true).put("error", "device paused by user kill switch"),
            )
            return
        }
        if (!allowRateAttempt(peerIp)) {
            writeJson(
                output,
                429,
                "Too Many Requests",
                JSONObject().put("error", "too many pairing attempts; wait 30 seconds"),
            )
            return
        }

        val reqJson = runCatching { JSONObject(body) }.getOrNull()
        if (reqJson == null) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "invalid JSON payload"))
            return
        }
        val submittedCode = reqJson.optString("code").trim()
        val hostName = reqJson.optString("host_name").trim().ifBlank { peerIp }

        val redeemed = CompanionState.redeemPairingCode(submittedCode, hostName, peerIp)
        if (redeemed == null) {
            writeJson(
                output,
                401,
                "Unauthorized",
                JSONObject().put("error", "invalid, expired, or inactive 6-digit pairing code"),
            )
            return
        }

        val refreshed = CompanionState.snapshot()
        val resp = JSONObject().apply {
            put("device_id", refreshed.deviceId)
            put("device_name", deviceDisplayName())
            put("platform", "android")
            put("client_token", redeemed.plainToken)
            put("cert_sha256", tlsCertSha256)
            put("adb_connect_port", refreshed.adbConnectPort ?: JSONObject.NULL)
            put("adb_pair_port", refreshed.adbPairPort ?: JSONObject.NULL)
            put("allowed_cidrs", JSONArray(refreshed.allowedCidrs))
            put("paused", refreshed.paused)
        }
        writeJson(output, 201, "Created", resp)
    }

    private fun handleStatus(
        peerIp: String,
        headers: Map<String, String>,
        output: OutputStream,
    ) {
        val st = CompanionState.snapshot()
        val reqDeviceId = headers["x-papz-device-id"]?.trim().orEmpty()
        val auth = headers["authorization"]?.trim().orEmpty()
        val bearer = auth.removePrefix("Bearer ").takeIf { auth.startsWith("Bearer ") }?.trim()

        if (reqDeviceId != st.deviceId || bearer.isNullOrEmpty() || !verifyBearer(bearer, st.pairedHosts)) {
            writeJson(output, 401, "Unauthorized", JSONObject().put("error", "invalid device credentials"))
            return
        }

        if (st.paused) {
            writeJson(
                output,
                423,
                "Locked",
                JSONObject().put("paused", true).put("error", "device paused by user kill switch"),
            )
            return
        }

        CompanionState.recordPeerSeen(peerIp)
        val resp = JSONObject().apply {
            put("device_id", st.deviceId)
            put("device_name", deviceDisplayName())
            put("platform", "android")
            put("version", BuildConfig.VERSION_NAME)
            put("paused", false)
            put("adb_connect_port", st.adbConnectPort ?: JSONObject.NULL)
            put("adb_pair_port", st.adbPairPort ?: JSONObject.NULL)
            put("allowed_cidrs", JSONArray(st.allowedCidrs))
            put("wifi_ip", st.wifiIp ?: "")
        }
        writeJson(output, 200, "OK", resp)
    }

    private fun verifyBearer(bearer: String, hosts: List<PairedHostRecord>): Boolean {
        val candidateHash = KeystoreVault.sha256Hex(bearer)
        return hosts.any { KeystoreVault.constantTimeEquals(it.tokenSha256, candidateHash) }
    }

    private fun allowRateAttempt(ip: String): Boolean {
        val now = System.currentTimeMillis()
        val list = rateWindows.computeIfAbsent(ip) { mutableListOf() }
        synchronized(list) {
            list.removeAll { now - it > 30_000L }
            if (list.size >= 5) return false
            list.add(now)
            return true
        }
    }

    private data class HttpReq(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: String,
    )

    private fun parseHttpRequest(input: BufferedInputStream): HttpReq? {
        val headerBuf = ByteArray(8192)
        var filled = 0
        var headerEnd = -1
        while (filled < headerBuf.size) {
            val b = input.read()
            if (b == -1) break
            headerBuf[filled++] = b.toByte()
            if (filled >= 4 &&
                headerBuf[filled - 4] == '\r'.code.toByte() &&
                headerBuf[filled - 3] == '\n'.code.toByte() &&
                headerBuf[filled - 2] == '\r'.code.toByte() &&
                headerBuf[filled - 1] == '\n'.code.toByte()
            ) {
                headerEnd = filled
                break
            }
        }
        if (headerEnd <= 0) return null

        val headText = String(headerBuf, 0, headerEnd, Charsets.UTF_8)
        val lines = headText.split("\r\n")
        val reqParts = lines.firstOrNull()?.split(" ") ?: return null
        if (reqParts.size < 2) return null
        val method = reqParts[0].uppercase()
        val path = reqParts[1].substringBefore('?')

        val headers = mutableMapOf<String, String>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx > 0) {
                headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
        }

        val contentLen = (headers["content-length"]?.toIntOrNull() ?: 0).coerceIn(0, 16_384)
        val bodyBytes = ByteArray(contentLen)
        var read = 0
        while (read < contentLen) {
            val n = input.read(bodyBytes, read, contentLen - read)
            if (n <= 0) break
            read += n
        }
        return HttpReq(method, path, headers, String(bodyBytes, 0, read, Charsets.UTF_8))
    }

    private fun writeJson(output: OutputStream, status: Int, reason: String, json: JSONObject) {
        val body = json.toString().toByteArray(Charsets.UTF_8)
        val head = buildString {
            append("HTTP/1.1 $status $reason\r\n")
            append("Content-Type: application/json\r\n")
            append("Content-Length: ${body.size}\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(Charsets.UTF_8)
        output.write(head)
        output.write(body)
        output.flush()
    }

    private fun deviceDisplayName(): String {
        val mfg = Build.MANUFACTURER.orEmpty().trim()
        val model = Build.MODEL.orEmpty().trim()
        return if (model.startsWith(mfg, ignoreCase = true)) model else "$mfg $model".trim()
    }

    companion object {
        const val DEFAULT_PORT = 8466
    }
}
