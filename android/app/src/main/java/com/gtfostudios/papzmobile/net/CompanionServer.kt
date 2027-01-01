package com.gtfostudios.papzmobile.net

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.jni.PapzRustBridge
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.CidrFirewall
import com.gtfostudios.papzmobile.security.KeystoreVault
import com.gtfostudios.papzmobile.security.PairedHostRecord
import com.gtfostudios.papzmobile.security.TlsIdentity
import com.gtfostudios.papzmobile.security.TrustedApproverRecord
import com.gtfostudios.papzmobile.service.ActiveLeaseRecord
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
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * Lightweight, zero-dependency LAN TLS 1.3 HTTP/1.1 server on fixed TCP port 8466 (`Host -> Phone`).
 * Enforces:
 * 1. Pre-handshake CidrFirewall check at socket accept() before TLS ClientHello.
 * 2. Hardware-backed AndroidKeyStore ECDSA P-256 TLS 1.3 certificate.
 * 3. Per-IP brute-force rate limit (5 attempts / 30s) on POST /api/pair/redeem.
 * 4. Constant-time 6-digit code & SHA-256 Bearer token verification.
 * 5. ECDSA P-256 signature verification for Approver Session Leases & remote Admin commands.
 * 6. On-device Kill Switch (`paused == true` returns HTTP 423 Locked and hides ADB ports).
 */
class CompanionServer(
    private val port: Int = DEFAULT_PORT,
    private val scope: CoroutineScope,
    private val appContext: Context? = null,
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
                req.method == "GET" && req.path == "/api/admin/overview" -> handleAdminOverview(peerIp, req.headers, output)
                req.method == "POST" && req.path == "/api/lease/request" -> handleLeaseRequest(peerIp, req.headers, req.body, output)
                req.method == "GET" && req.path.startsWith("/api/lease/request/") -> {
                    val reqId = req.path.removePrefix("/api/lease/request/").trim()
                    handleLeasePoll(reqId, req.headers, output)
                }
                req.method == "POST" && req.path == "/api/lease/approve" -> handleLeaseApprove(req.headers, req.body, output)
                req.method == "POST" && req.path == "/api/admin/command" -> handleAdminCommand(req.headers, req.body, output)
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
        val role = reqJson.optString("role").trim()
        val approverId = if (role.equals("approver", ignoreCase = true)) {
            reqJson.optString("approver_id").trim().takeIf { it.isNotEmpty() }
        } else null
        val approverName = reqJson.optString("approver_name").trim().takeIf { it.isNotEmpty() }
        val approverPub = reqJson.optString("approver_pubkey_spki_b64").trim().takeIf { it.isNotEmpty() }

        val redeemed = CompanionState.redeemPairingCode(
            code = submittedCode,
            hostName = hostName,
            peerIp = peerIp,
            approverId = approverId,
            approverName = approverName,
            approverPubkeySpkiB64 = approverPub,
        )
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
        val effectiveRequireLease = refreshed.requireLease || refreshed.appMode == AppMode.CONTROLLER
        val discloseAdb = !effectiveRequireLease || refreshed.hasValidActiveLease()
        val resp = JSONObject().apply {
            put("device_id", refreshed.deviceId)
            put("device_name", deviceDisplayName())
            put("platform", "android")
            put("client_token", redeemed.plainToken)
            put("cert_sha256", tlsCertSha256)
            put("adb_connect_port", if (discloseAdb) refreshed.adbConnectPort ?: JSONObject.NULL else JSONObject.NULL)
            put("adb_pair_port", if (discloseAdb) refreshed.adbPairPort ?: JSONObject.NULL else JSONObject.NULL)
            put("allowed_cidrs", JSONArray(refreshed.allowedCidrs))
            put("paused", refreshed.paused)
            put("require_lease", effectiveRequireLease)
            put("trusted_approvers", approversToJson(refreshed.trustedApprovers))
        }
        writeJson(output, 201, "Created", resp)
    }

    private fun handleStatus(
        peerIp: String,
        headers: Map<String, String>,
        output: OutputStream,
    ) {
        val host = authenticateHost(headers, output) ?: return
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

        CompanionState.recordPeerSeen(peerIp)
        val now = System.currentTimeMillis() / 1000L
        val validLeases = st.activeLeases.filter { it.expiresAtUnix > now }
        val effectiveRequireLease = st.requireLease || st.appMode == AppMode.CONTROLLER
        val discloseAdb = !effectiveRequireLease || validLeases.isNotEmpty()
        val pendingCount = st.pendingRequests.count { it.status == "pending" && it.expiresAtUnix > now }

        val resp = JSONObject().apply {
            put("device_id", st.deviceId)
            put("device_name", deviceDisplayName())
            put("platform", "android")
            put("version", BuildConfig.VERSION_NAME)
            put("host_id", host.hostId)
            put("paused", false)
            put("require_lease", effectiveRequireLease)
            put("self_test_active", st.localTestActive)
            put("adb_connect_port", if (discloseAdb) st.adbConnectPort ?: JSONObject.NULL else JSONObject.NULL)
            put("adb_pair_port", if (discloseAdb) st.adbPairPort ?: JSONObject.NULL else JSONObject.NULL)
            put("allowed_cidrs", JSONArray(st.allowedCidrs))
            put("wifi_ip", st.wifiIp ?: "")
            put("trusted_approvers", approversToJson(st.trustedApprovers))
            put("active_leases", validLeases.size)
            put("pending_requests", pendingCount)
            appendDeviceHealth(this)
            if (st.localTestActive &&
                st.localTestExpiresAtUnix > now &&
                !st.localSelfSignedLeaseJson.isNullOrBlank()
            ) {
                put("active_lease", JSONObject(st.localSelfSignedLeaseJson))
                if (!st.localSelfSignedApproverJson.isNullOrBlank()) {
                    put("active_lease_approver", JSONObject(st.localSelfSignedApproverJson))
                }
            }
        }
        writeJson(output, 200, "OK", resp)
    }

    private fun handleAdminOverview(
        peerIp: String,
        headers: Map<String, String>,
        output: OutputStream,
    ) {
        authenticateHost(headers, output) ?: return
        CompanionState.recordPeerSeen(peerIp)
        val st = CompanionState.snapshot()
        val now = System.currentTimeMillis() / 1000L
        val pendingArr = JSONArray()
        for (req in st.pendingRequests) {
            if (req.status == "pending" && req.expiresAtUnix > now) {
                pendingArr.put(req.toJson())
            }
        }
        val pairedHostsArr = JSONArray()
        for (h in st.pairedHosts) {
            pairedHostsArr.put(
                JSONObject().apply {
                    put("host_id", h.hostId)
                    put("host_name", h.hostName)
                    put("peer_ip", h.peerIp)
                    put("paired_at_unix", h.pairedAtUnix)
                }
            )
        }
        val resp = JSONObject().apply {
            put("device_id", st.deviceId)
            put("device_name", deviceDisplayName())
            put("version", BuildConfig.VERSION_NAME)
            put("paused", st.paused)
            put("require_lease", st.requireLease)
            put("adb_connect_port", st.adbConnectPort ?: JSONObject.NULL)
            put("wifi_ip", st.wifiIp ?: "")
            put("allowed_cidrs", JSONArray(st.allowedCidrs))
            put("paired_hosts_count", st.pairedHosts.size)
            put("paired_hosts", pairedHostsArr)
            put("active_leases_count", st.activeLeases.count { it.expiresAtUnix > now })
            put("pending_requests", pendingArr)
        }
        writeJson(output, 200, "OK", resp)
    }

    private fun handleLeaseRequest(
        peerIp: String,
        headers: Map<String, String>,
        body: String,
        output: OutputStream,
    ) {
        val host = authenticateHost(headers, output) ?: return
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
        val reqJson = runCatching { JSONObject(body) }.getOrNull()
        if (reqJson == null) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "invalid JSON payload"))
            return
        }
        val scope = reqJson.optString("scope", "control").trim().lowercase()
        if (scope !in setOf("read_only", "control", "install", "admin")) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "invalid scope"))
            return
        }
        val ttlSecs = reqJson.optLong("ttl_secs", 1800L)
        val reason = reqJson.optString("reason", "AI session access").trim()
        val pkgsArr = reqJson.optJSONArray("allowed_packages") ?: JSONArray()
        val pkgs = buildList {
            for (i in 0 until pkgsArr.length()) {
                val p = pkgsArr.optString(i).trim()
                if (p.isNotEmpty()) add(p)
            }
        }

        val created = CompanionState.createLeaseRequest(
            hostName = host.hostName,
            peerIp = peerIp,
            scope = scope,
            ttlSecs = ttlSecs,
            allowedPackages = pkgs,
            reason = reason,
        )

        // Optional pluggable push alert (e.g. self-hosted ntfy / UnifiedPush webhook; zero central cloud).
        val webhook = st.webhookUrl.trim()
        if (webhook.startsWith("http://") || webhook.startsWith("https://")) {
            scope.let {
                this.scope.launch(Dispatchers.IO) {
                    sendOptionalWebhook(
                        webhook,
                        "Papz: ${host.hostName} requests $scope (${ttlSecs / 60}m) on ${deviceDisplayName()} — $reason",
                    )
                }
            }
        }

        writeJson(output, 202, "Accepted", created.toJson())
    }

    private fun handleLeasePoll(
        requestId: String,
        headers: Map<String, String>,
        output: OutputStream,
    ) {
        authenticateHost(headers, output) ?: return
        val req = CompanionState.getLeaseRequest(requestId)
        if (req == null) {
            writeJson(output, 404, "Not Found", JSONObject().put("error", "unknown request_id"))
            return
        }
        writeJson(output, 200, "OK", req.toJson())
    }

    private fun handleLeaseApprove(
        headers: Map<String, String>,
        body: String,
        output: OutputStream,
    ) {
        authenticateHost(headers, output) ?: return
        val reqJson = runCatching { JSONObject(body) }.getOrNull()
        if (reqJson == null) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "invalid JSON payload"))
            return
        }
        val requestId = reqJson.optString("request_id").trim()
        val leaseObj = reqJson.optJSONObject("lease")
        val claims = leaseObj?.optJSONObject("claims")
        val sigB64 = leaseObj?.optString("signature_b64").orEmpty().trim()
        if (requestId.isEmpty() || leaseObj == null || claims == null || sigB64.isEmpty()) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "missing lease or signature"))
            return
        }

        val st = CompanionState.snapshot()
        val approverId = claims.optString("approver_id").trim()
        val approver = st.trustedApprovers.find { it.approverId == approverId }
        if (approver == null) {
            writeJson(output, 403, "Forbidden", JSONObject().put("error", "untrusted approver_id"))
            return
        }

        val targetId = claims.optString("target_device_id").trim()
        if (targetId != st.deviceId) {
            writeJson(output, 403, "Forbidden", JSONObject().put("error", "target_device_id mismatch"))
            return
        }

        val now = System.currentTimeMillis() / 1000L
        val issuedAt = claims.optLong("issued_at")
        val expiresAt = claims.optLong("expires_at")
        if (expiresAt <= now || issuedAt > now + 60L) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "lease timestamps invalid or expired"))
            return
        }

        val pkgsArr = claims.optJSONArray("allowed_packages") ?: JSONArray()
        val pkgs = buildList {
            for (i in 0 until pkgsArr.length()) {
                val p = pkgsArr.optString(i).trim()
                if (p.isNotEmpty()) add(p)
            }
        }
        val canonical = ApproverCrypto.canonicalLeaseString(
            leaseId = claims.optString("lease_id"),
            approverId = approverId,
            targetDeviceId = targetId,
            hostId = claims.optString("host_id", "*"),
            scope = claims.optString("scope", "control"),
            allowedPackages = pkgs,
            authLevel = claims.optString("auth_level", "dev_unlocked"),
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            nonce = claims.optString("nonce"),
        )
        if (!ApproverCrypto.verifySignature(approver.pubkeySpkiB64, canonical.toByteArray(Charsets.UTF_8), sigB64)) {
            writeJson(output, 403, "Forbidden", JSONObject().put("error", "invalid ECDSA P-256 lease signature"))
            return
        }

        val approverObj = JSONObject().apply {
            put("approver_id", approver.approverId)
            put("approver_name", approver.approverName)
            put("pubkey_spki_b64", approver.pubkeySpkiB64)
            put("added_at_unix", approver.addedAtUnix)
        }
        CompanionState.recordApprovedLease(
            requestId = requestId,
            leaseRecord = ActiveLeaseRecord(
                leaseId = claims.optString("lease_id"),
                approverId = approverId,
                scope = claims.optString("scope", "control"),
                authLevel = claims.optString("auth_level", "dev_unlocked"),
                expiresAtUnix = expiresAt,
                allowedPackages = pkgs,
            ),
            signedLeaseJson = leaseObj.toString(),
            approverJson = approverObj.toString(),
        )
        writeJson(output, 200, "OK", JSONObject().put("ok", true).put("request_id", requestId))
    }

    private fun handleAdminCommand(
        headers: Map<String, String>,
        body: String,
        output: OutputStream,
    ) {
        authenticateHost(headers, output) ?: return
        val env = runCatching { JSONObject(body) }.getOrNull()
        val claims = env?.optJSONObject("claims")
        val sigB64 = env?.optString("signature_b64").orEmpty().trim()
        if (claims == null || sigB64.isEmpty()) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "missing signed admin claims"))
            return
        }

        val st = CompanionState.snapshot()
        val approverId = claims.optString("approver_id").trim()
        val approver = st.trustedApprovers.find { it.approverId == approverId }
        if (approver == null) {
            writeJson(output, 403, "Forbidden", JSONObject().put("error", "untrusted approver_id"))
            return
        }
        val targetId = claims.optString("target_device_id").trim()
        if (targetId != st.deviceId) {
            writeJson(output, 403, "Forbidden", JSONObject().put("error", "target_device_id mismatch"))
            return
        }
        val now = System.currentTimeMillis() / 1000L
        val issuedAt = claims.optLong("issued_at")
        val expiresAt = claims.optLong("expires_at")
        val nonce = claims.optString("nonce").trim()
        if (nonce.length < 8 || expiresAt < now || issuedAt > now + 60L) {
            writeJson(output, 400, "Bad Request", JSONObject().put("error", "expired or invalid admin command timestamps/nonce"))
            return
        }

        val action = claims.optString("action").trim().lowercase()
        val arg = claims.optString("arg").trim()
        val canonical = ApproverCrypto.canonicalAdminString(
            approverId = approverId,
            targetDeviceId = targetId,
            action = action,
            arg = arg,
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            nonce = nonce,
        )
        if (!ApproverCrypto.verifySignature(approver.pubkeySpkiB64, canonical.toByteArray(Charsets.UTF_8), sigB64)) {
            writeJson(output, 403, "Forbidden", JSONObject().put("error", "invalid ECDSA P-256 admin signature"))
            return
        }
        if (!CompanionState.consumeAdminNonce(nonce, expiresAt)) {
            writeJson(output, 409, "Conflict", JSONObject().put("error", "replayed admin command nonce"))
            return
        }

        val message = when (action) {
            "pause" -> {
                CompanionState.setPaused(true)
                "Kill Switch activated by ${approver.approverName}"
            }
            "resume" -> {
                CompanionState.setPaused(false)
                "AI access resumed by ${approver.approverName}"
            }
            "add_cidr" -> {
                val validated = PapzRustBridge.validateCidrSync(arg)
                if (!validated.valid || !CompanionState.addValidatedCidr(validated.normalized)) {
                    writeJson(output, 400, "Bad Request", JSONObject().put("error", "invalid CIDR '$arg'"))
                    return
                }
                "Added allowed CIDR ${validated.normalized}"
            }
            "remove_cidr" -> {
                CompanionState.removeAllowedCidr(arg)
                "Removed allowed CIDR $arg"
            }
            "revoke_host" -> {
                CompanionState.revokeHost(arg)
                "Revoked paired host $arg"
            }
            "deny_request" -> {
                CompanionState.denyLeaseRequest(arg)
                "Denied lease request $arg"
            }
            "clear_leases" -> {
                CompanionState.clearActiveLeases()
                "Cleared all active session leases"
            }
            "set_require_lease" -> {
                val on = arg.equals("true", ignoreCase = true) || arg == "1" || arg.equals("on", ignoreCase = true)
                if (!on && st.appMode == AppMode.CONTROLLER) {
                    writeJson(output, 403, "Forbidden", JSONObject().put("error", "Lease Gate cannot be disabled on a Controller phone"))
                    return
                }
                CompanionState.setRequireLease(on)
                "Set require_lease=$on"
            }
            else -> {
                writeJson(output, 400, "Bad Request", JSONObject().put("error", "unsupported admin action '$action'"))
                return
            }
        }

        val updated = CompanionState.snapshot()
        writeJson(
            output,
            200,
            "OK",
            JSONObject().apply {
                put("ok", true)
                put("action", action)
                put("paused", updated.paused)
                put("require_lease", updated.requireLease)
                put("allowed_cidrs", JSONArray(updated.allowedCidrs))
                put("message", message)
            },
        )
    }

    private fun authenticateHost(headers: Map<String, String>, output: OutputStream): PairedHostRecord? {
        val st = CompanionState.snapshot()
        val reqDeviceId = headers["x-papz-device-id"]?.trim().orEmpty()
        val auth = headers["authorization"]?.trim().orEmpty()
        val bearer = auth.removePrefix("Bearer ").takeIf { auth.startsWith("Bearer ") }?.trim()
        if (reqDeviceId != st.deviceId || bearer.isNullOrEmpty()) {
            writeJson(output, 401, "Unauthorized", JSONObject().put("error", "invalid device credentials"))
            return null
        }
        val candidateHash = KeystoreVault.sha256Hex(bearer)
        val matched = st.pairedHosts.find { KeystoreVault.constantTimeEquals(it.tokenSha256, candidateHash) }
        if (matched == null) {
            writeJson(output, 401, "Unauthorized", JSONObject().put("error", "invalid device credentials"))
            return null
        }
        return matched
    }

    private fun approversToJson(approvers: List<TrustedApproverRecord>): JSONArray {
        val arr = JSONArray()
        for (a in approvers) {
            arr.put(
                JSONObject().apply {
                    put("approver_id", a.approverId)
                    put("approver_name", a.approverName)
                    put("pubkey_spki_b64", a.pubkeySpkiB64)
                    put("added_at_unix", a.addedAtUnix)
                }
            )
        }
        return arr
    }

    private fun sendOptionalWebhook(urlStr: String, message: String) {
        runCatching {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 2500
                readTimeout = 2500
                doOutput = true
                setRequestProperty("Title", "Papz Approval Request")
                setRequestProperty("Priority", "high")
                setRequestProperty("Content-Type", "text/plain; charset=utf-8")
            }
            conn.outputStream.use { it.write(message.toByteArray(Charsets.UTF_8)) }
            conn.responseCode
            conn.disconnect()
        }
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

        val contentLen = (headers["content-length"]?.toIntOrNull() ?: 0).coerceIn(0, 32_768)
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

    /** Reads sticky battery intent + PowerManager state on-demand (<1 ms, zero permissions). */
    private fun appendDeviceHealth(target: JSONObject) {
        val ctx = appContext ?: return
        runCatching {
            val batt = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            if (batt != null) {
                val level = batt.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
                val scale = batt.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
                if (level >= 0 && scale > 0) {
                    target.put("battery_pct", ((level * 100) / scale).coerceIn(0, 100))
                }
                val tempTenths = batt.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
                if (tempTenths > -500 && tempTenths < 1500) {
                    target.put("battery_temp_c", tempTenths / 10.0)
                }
                val status = batt.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
                val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                    status == BatteryManager.BATTERY_STATUS_FULL
                target.put("battery_charging", charging)
                val plugged = when (batt.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0)) {
                    BatteryManager.BATTERY_PLUGGED_AC -> "ac"
                    BatteryManager.BATTERY_PLUGGED_USB -> "usb"
                    BatteryManager.BATTERY_PLUGGED_WIRELESS -> "wireless"
                    BatteryManager.BATTERY_PLUGGED_DOCK -> "dock"
                    else -> "none"
                }
                target.put("battery_plugged", plugged)
            }
            val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (pm != null) {
                target.put("screen_on", pm.isInteractive)
            }
        }
    }

    companion object {
        const val DEFAULT_PORT = 8466
    }
}
