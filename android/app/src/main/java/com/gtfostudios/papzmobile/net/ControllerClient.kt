package com.gtfostudios.papzmobile.net

import com.gtfostudios.papzmobile.security.KeystoreVault
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.service.PendingLeaseRequest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

data class RemotePairedHost(
    val hostId: String,
    val hostName: String,
    val peerIp: String,
    val pairedAtUnix: Long,
)

data class RemoteTargetOverview(
    val deviceId: String,
    val deviceName: String,
    val version: String,
    val paused: Boolean,
    val requireLease: Boolean,
    val adbConnectPort: Int?,
    val wifiIp: String,
    val allowedCidrs: List<String>,
    val pairedHostsCount: Int,
    val pairedHosts: List<RemotePairedHost>,
    val activeLeasesCount: Int,
    val pendingRequests: List<PendingLeaseRequest>,
    val targetKind: String = "mobile",
)

/**
 * Pinned TLS 1.3 client used by Controller / Approver Mode (personal phone) to pair with,
 * inspect, remotely Kill-Switch, edit CIDRs, and biometrically approve AI leases on Dev Targets.
 */
object ControllerClient {
    suspend fun pairAsApprover(
        hostIp: String,
        port: Int,
        code: String,
        approverId: String,
        approverName: String,
        pubkeySpkiB64: String,
        expectedCertSha256Prefix: String? = null,
    ): Result<ManagedTargetRecord> = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject().apply {
                put("code", code.trim())
                put("host_name", approverName.trim())
                put("role", "approver")
                put("approver_id", approverId.trim())
                put("approver_name", approverName.trim())
                put("approver_pubkey_spki_b64", pubkeySpkiB64.trim())
            }.toString()

            val resp = tlsJsonRequest(
                host = hostIp.trim(),
                port = port,
                method = "POST",
                path = "/api/pair/redeem",
                headers = emptyMap(),
                body = body,
                expectedCertSha256 = null,
            )
            if (resp.status !in 200..201) {
                error("HTTP ${resp.status}: ${resp.body}")
            }
            val json = JSONObject(resp.body)
            val claimedFp = json.optString("cert_sha256").trim().lowercase().removePrefix("sha256:")
            val observedFp = resp.observedCertSha256.lowercase()
            if (claimedFp.isNotEmpty() && !KeystoreVault.constantTimeEquals(observedFp, claimedFp)) {
                error("TLS certificate fingerprint mismatch during pairing")
            }
            val qrPin = expectedCertSha256Prefix?.trim()?.lowercase()?.removePrefix("sha256:").orEmpty()
            if (qrPin.isNotEmpty() && !observedFp.startsWith(qrPin)) {
                error("TLS pin mismatch against QR code (expected prefix $qrPin, observed ${observedFp.take(qrPin.length)})")
            }
            val kind = json.optString("target_kind", "mobile").trim().ifBlank { "mobile" }
            ManagedTargetRecord(
                deviceId = json.getString("device_id"),
                deviceName = json.optString("device_name", hostIp),
                hostIp = hostIp.trim(),
                port = port,
                clientToken = json.getString("client_token"),
                pinnedCertSha256 = observedFp,
                pairedAtUnix = System.currentTimeMillis() / 1000L,
                targetKind = kind,
            )
        }
    }

    suspend fun fetchOverview(target: ManagedTargetRecord): Result<RemoteTargetOverview> =
        withContext(Dispatchers.IO) {
            runCatching {
                val resp = tlsJsonRequest(
                    host = target.hostIp,
                    port = target.port,
                    method = "GET",
                    path = "/api/admin/overview",
                    headers = mapOf(
                        "X-Papz-Device-Id" to target.deviceId,
                        "Authorization" to "Bearer ${target.clientToken}",
                    ),
                    body = null,
                    expectedCertSha256 = target.pinnedCertSha256,
                )
                if (resp.status != 200) {
                    error("HTTP ${resp.status}: ${resp.body}")
                }
                val json = JSONObject(resp.body)
                val cidrsArr = json.optJSONArray("allowed_cidrs") ?: JSONArray()
                val cidrs = buildList {
                    for (i in 0 until cidrsArr.length()) add(cidrsArr.optString(i))
                }
                val hostsArr = json.optJSONArray("paired_hosts") ?: JSONArray()
                val hosts = buildList {
                    for (i in 0 until hostsArr.length()) {
                        val o = hostsArr.optJSONObject(i) ?: continue
                        val id = o.optString("host_id")
                        if (id.isNotBlank()) {
                            add(
                                RemotePairedHost(
                                    hostId = id,
                                    hostName = o.optString("host_name", id),
                                    peerIp = o.optString("peer_ip", ""),
                                    pairedAtUnix = o.optLong("paired_at_unix"),
                                )
                            )
                        }
                    }
                }
                val overviewKind = json.optString("target_kind", target.targetKind).trim().ifBlank { target.targetKind }
                val pendingArr = json.optJSONArray("pending_requests") ?: JSONArray()
                val pending = buildList {
                    for (i in 0 until pendingArr.length()) {
                        val o = pendingArr.optJSONObject(i) ?: continue
                        val pkgsArr = o.optJSONArray("allowed_packages") ?: JSONArray()
                        val pkgs = buildList {
                            for (j in 0 until pkgsArr.length()) add(pkgsArr.optString(j))
                        }
                        add(
                            PendingLeaseRequest(
                                requestId = o.optString("request_id"),
                                hostName = o.optString("host_name", "AI Agent"),
                                peerIp = o.optString("peer_ip", ""),
                                scope = o.optString("scope", if (overviewKind == "desktop") "desktop" else "control"),
                                ttlSecs = o.optLong("ttl_secs", 1800L),
                                allowedPackages = pkgs,
                                reason = o.optString("reason", ""),
                                createdAtUnix = o.optLong("created_at"),
                                expiresAtUnix = o.optLong("expires_at"),
                                status = o.optString("status", "pending"),
                                targetKind = o.optString("target_kind", overviewKind).ifBlank { overviewKind },
                                challengeNonce = o.optString("challenge_nonce", ""),
                            )
                        )
                    }
                }
                val adbPort = if (json.isNull("adb_connect_port")) null else json.optInt("adb_connect_port")
                RemoteTargetOverview(
                    deviceId = json.optString("device_id", target.deviceId),
                    deviceName = json.optString("device_name", target.deviceName),
                    version = json.optString("version", ""),
                    paused = json.optBoolean("paused", false),
                    requireLease = json.optBoolean("require_lease", false),
                    adbConnectPort = adbPort?.takeIf { it > 0 },
                    wifiIp = json.optString("wifi_ip", target.hostIp),
                    allowedCidrs = cidrs,
                    pairedHostsCount = json.optInt("paired_hosts_count", hosts.size),
                    pairedHosts = hosts,
                    activeLeasesCount = json.optInt("active_leases_count", 0),
                    pendingRequests = pending,
                    targetKind = overviewKind,
                )
            }
        }

    suspend fun submitApprovedLease(
        target: ManagedTargetRecord,
        requestId: String,
        signedLeaseJson: JSONObject,
        approverJson: JSONObject,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val payload = JSONObject().apply {
                put("request_id", requestId)
                put("lease", signedLeaseJson)
                put("approver", approverJson)
            }.toString()
            val resp = tlsJsonRequest(
                host = target.hostIp,
                port = target.port,
                method = "POST",
                path = "/api/lease/approve",
                headers = mapOf(
                    "X-Papz-Device-Id" to target.deviceId,
                    "Authorization" to "Bearer ${target.clientToken}",
                ),
                body = payload,
                expectedCertSha256 = target.pinnedCertSha256,
            )
            if (resp.status !in 200..201) {
                error("HTTP ${resp.status}: ${resp.body}")
            }
        }
    }

    suspend fun sendAdminCommand(
        target: ManagedTargetRecord,
        signedCommandJson: JSONObject,
    ): Result<JSONObject> = withContext(Dispatchers.IO) {
        runCatching {
            val resp = tlsJsonRequest(
                host = target.hostIp,
                port = target.port,
                method = "POST",
                path = "/api/admin/command",
                headers = mapOf(
                    "X-Papz-Device-Id" to target.deviceId,
                    "Authorization" to "Bearer ${target.clientToken}",
                ),
                body = signedCommandJson.toString(),
                expectedCertSha256 = target.pinnedCertSha256,
            )
            if (resp.status != 200) {
                error("HTTP ${resp.status}: ${resp.body}")
            }
            JSONObject(resp.body)
        }
    }

    private data class HttpResp(
        val status: Int,
        val body: String,
        val observedCertSha256: String,
    )

    private fun tlsJsonRequest(
        host: String,
        port: Int,
        method: String,
        path: String,
        headers: Map<String, String>,
        body: String?,
        expectedCertSha256: String?,
    ): HttpResp {
        var observedFp = ""
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                    ?: throw CertificateException("missing peer TLS certificate")
                val digest = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
                val fp = digest.joinToString("") { "%02x".format(it) }
                observedFp = fp
                if (!expectedCertSha256.isNullOrBlank() &&
                    !KeystoreVault.constantTimeEquals(fp, expectedCertSha256.trim().lowercase())
                ) {
                    throw CertificateException("TLS certificate pin mismatch")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        val ctx = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), SecureRandom())
        }
        val sock = ctx.socketFactory.createSocket() as SSLSocket
        sock.use { s ->
            s.connect(InetSocketAddress(host, port), 3000)
            s.soTimeout = 4000
            val supported = s.supportedProtocols.toSet()
            s.enabledProtocols = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }.toTypedArray()
            s.startHandshake()

            val bodyBytes = body?.toByteArray(Charsets.UTF_8)
            val req = buildString {
                append("$method $path HTTP/1.1\r\n")
                append("Host: $host:$port\r\n")
                append("Connection: close\r\n")
                for ((k, v) in headers) append("$k: $v\r\n")
                if (bodyBytes != null) {
                    append("Content-Type: application/json\r\n")
                    append("Content-Length: ${bodyBytes.size}\r\n\r\n")
                } else {
                    append("\r\n")
                }
            }
            val out = s.outputStream
            out.write(req.toByteArray(Charsets.UTF_8))
            if (bodyBytes != null) out.write(bodyBytes)
            out.flush()

            val raw = BufferedInputStream(s.inputStream).readBytes()
            val text = String(raw, Charsets.UTF_8)
            val sep = text.indexOf("\r\n\r\n")
            if (sep < 0) error("malformed HTTP response from $host:$port")
            val head = text.substring(0, sep)
            val respBody = text.substring(sep + 4).trim()
            val code = head.lineSequence().firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull()
                ?: error("missing HTTP status code")
            return HttpResp(code, respBody, observedFp)
        }
    }
}
