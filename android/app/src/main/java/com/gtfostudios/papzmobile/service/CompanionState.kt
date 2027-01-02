package com.gtfostudios.papzmobile.service

import android.content.Context
import android.util.Log
import com.gtfostudios.papzmobile.jni.PapzRustBridge
import com.gtfostudios.papzmobile.net.NsdBeacon
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.security.KeystoreVault
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.security.PairedHostRecord
import com.gtfostudios.papzmobile.security.TrustedApproverRecord
import com.gtfostudios.papzmobile.security.VaultData
import com.gtfostudios.papzmobile.ui.PairDeepLink
import com.gtfostudios.papzmobile.update.AppUpdater
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

data class PendingLeaseRequest(
    val requestId: String,
    val hostName: String,
    val peerIp: String,
    val scope: String,
    val ttlSecs: Long,
    val allowedPackages: List<String>,
    val reason: String,
    val createdAtUnix: Long,
    val expiresAtUnix: Long,
    val status: String = "pending",
    val signedLeaseJson: String? = null,
    val approverJson: String? = null,
    val targetKind: String = "mobile",
    val challengeNonce: String = "",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("request_id", requestId)
        put("host_name", hostName)
        put("peer_ip", peerIp)
        put("scope", scope)
        put("ttl_secs", ttlSecs)
        put("allowed_packages", JSONArray(allowedPackages))
        put("reason", reason)
        put("created_at", createdAtUnix)
        put("expires_at", expiresAtUnix)
        put("status", status)
        put("target_kind", targetKind)
        if (challengeNonce.isNotBlank()) {
            put("challenge_nonce", challengeNonce)
        }
        if (!signedLeaseJson.isNullOrBlank()) {
            put("lease", JSONObject(signedLeaseJson))
        }
        if (!approverJson.isNullOrBlank()) {
            put("approver", JSONObject(approverJson))
        }
    }
}

data class ActiveLeaseRecord(
    val leaseId: String,
    val approverId: String,
    val scope: String,
    val authLevel: String,
    val expiresAtUnix: Long,
    val allowedPackages: List<String>,
)

data class CompanionUiState(
    val initialized: Boolean = false,
    val appMode: AppMode = AppMode.DEV_TARGET,
    val running: Boolean = false,
    val paused: Boolean = false,
    val serviceError: String? = null,
    val requireLease: Boolean = false,
    val webhookUrl: String = "",
    val customUpdateFeedUrl: String = "",
    val notifyUpdates: Boolean = true,
    val wifiPreDownloadUpdates: Boolean = false,
    val autoUpdateRequested: Boolean = false,
    val localTestActive: Boolean = false,
    val localTestExpiresAtUnix: Long = 0L,
    val localTestScopePackage: String = "",
    val localTestLeaseId: String = "",
    val localSelfSignedLeaseJson: String? = null,
    val localSelfSignedApproverJson: String? = null,
    val pendingPairLink: PairDeepLink? = null,
    val deviceId: String = "",
    val approverId: String = "",
    val approverPubkeySpkiB64: String = "",
    val biometricBound: Boolean = false,
    val tlsFingerprint: String = "",
    val wifiIp: String? = null,
    val adbConnectPort: Int? = null,
    val adbPairPort: Int? = null,
    val pairingCode: String? = null,
    val pairingExpiresAtMs: Long = 0L,
    val allowedCidrs: List<String> = emptyList(),
    val pairedHosts: List<PairedHostRecord> = emptyList(),
    val trustedApprovers: List<TrustedApproverRecord> = emptyList(),
    val managedTargets: List<ManagedTargetRecord> = emptyList(),
    val pendingRequests: List<PendingLeaseRequest> = emptyList(),
    val activeLeases: List<ActiveLeaseRecord> = emptyList(),
    val blockedIps: List<String> = emptyList(),
    val lastSeenPeerIp: String? = null,
    val rustEngineLoaded: Boolean = false,
    val rustEngineInfo: String = "pending",
    val rustEngineVersion: String = "",
    val rustEngineAbi: Int = 0,
    val rustEngineError: String? = null,
) {
    fun isPairingActive(nowMs: Long = System.currentTimeMillis()): Boolean =
        pairingCode != null && nowMs < pairingExpiresAtMs

    fun hasValidActiveLease(nowUnix: Long = System.currentTimeMillis() / 1000L): Boolean =
        activeLeases.any { it.expiresAtUnix > nowUnix }
}

data class RedeemedPair(
    val hostRecord: PairedHostRecord,
    val plainToken: String,
)

/**
 * Thread-safe application state singleton synchronizing Foreground Service, LAN server,
 * Controller/Approver Mode, and Jetpack Compose UI.
 */
object CompanionState {
    private const val JNI_LOG_TAG = "PapzRustBridge"
    private val jniScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(CompanionUiState())
    val state: StateFlow<CompanionUiState> = _state.asStateFlow()

    @Volatile
    private var vault: KeystoreVault? = null

    private var onNotificationRefresh: (() -> Unit)? = null
    private var onLeaseRequestAlert: ((PendingLeaseRequest) -> Unit)? = null

    // Replay-protection nonce cache for signed Admin commands (nonce -> expiresAtUnix).
    private val usedAdminNonces = LinkedHashMap<String, Long>()

    @Synchronized
    fun init(context: Context) {
        if (vault != null) {
            refreshWifiIp(context)
            return
        }
        val appCtx = context.applicationContext
        val wifiIp = NsdBeacon.detectWifiIpv4(appCtx)
        val v = KeystoreVault(appCtx)
        val loaded = v.load(wifiIp)
        val identity = runCatching { ApproverCrypto.loadOrCreateIdentity(appCtx) }.getOrNull()
        vault = v

        // Ensure the local device's own approver identity is trusted for on-device approvals.
        var approvers = loaded.trustedApprovers
        if (identity != null && approvers.none { it.approverId == identity.approverId }) {
            val selfApprover = TrustedApproverRecord(
                approverId = identity.approverId,
                approverName = "${android.os.Build.MODEL} (On-Device)",
                pubkeySpkiB64 = identity.pubkeySpkiB64,
                addedAtUnix = System.currentTimeMillis() / 1000L,
            )
            approvers = approvers + selfApprover
            v.save(loaded.copy(trustedApprovers = approvers))
        }

        _state.update {
            it.copy(
                initialized = true,
                appMode = loaded.appMode,
                requireLease = loaded.requireLease,
                webhookUrl = loaded.webhookUrl,
                customUpdateFeedUrl = loaded.customUpdateFeedUrl,
                notifyUpdates = loaded.notifyUpdates,
                wifiPreDownloadUpdates = loaded.wifiPreDownloadUpdates,
                deviceId = loaded.deviceId,
                approverId = identity?.approverId ?: "",
                approverPubkeySpkiB64 = identity?.pubkeySpkiB64 ?: "",
                biometricBound = identity?.biometricBound ?: false,
                wifiIp = wifiIp,
                allowedCidrs = loaded.allowedCidrs,
                pairedHosts = loaded.pairedHosts,
                trustedApprovers = approvers,
                managedTargets = loaded.managedTargets,
            )
        }
        probeRustEngine()
    }

    /** Probes `libpapz_jni.so` off the UI thread (`Dispatchers.IO`) and updates diagnostics state. */
    fun probeRustEngine() {
        jniScope.launch {
            PapzRustBridge.ping()
                .onSuccess { info ->
                    Log.i(
                        JNI_LOG_TAG,
                        "ping ok engine=${info.engine} version=${info.version} abi=${info.abiContract}",
                    )
                    _state.update {
                        it.copy(
                            rustEngineLoaded = true,
                            rustEngineInfo = "${info.engine} v${info.version} (abi ${info.abiContract})",
                            rustEngineVersion = info.version,
                            rustEngineAbi = info.abiContract,
                            rustEngineError = null,
                        )
                    }
                }
                .onFailure { err ->
                    val msg = err.message ?: "native bridge unavailable"
                    Log.w(JNI_LOG_TAG, "ping unavailable (using Kotlin fallback): $msg")
                    _state.update {
                        it.copy(
                            rustEngineLoaded = false,
                            rustEngineInfo = "Kotlin fallback",
                            rustEngineVersion = "",
                            rustEngineAbi = 0,
                            rustEngineError = msg,
                        )
                    }
                }
        }
    }

    fun setNotificationRefreshHook(hook: (() -> Unit)?) {
        onNotificationRefresh = hook
    }

    fun setLeaseRequestAlertHook(hook: ((PendingLeaseRequest) -> Unit)?) {
        onLeaseRequestAlert = hook
    }

    fun snapshot(): CompanionUiState = _state.value

    fun refreshWifiIp(context: Context) {
        val ip = NsdBeacon.detectWifiIpv4(context.applicationContext)
        _state.update { it.copy(wifiIp = ip) }
    }

    @Synchronized
    fun setAppMode(context: Context, mode: AppMode) {
        val cur = _state.value
        if (cur.appMode == mode) return
        val next = cur.copy(
            appMode = mode,
            localTestActive = false,
            localTestExpiresAtUnix = 0L,
            localTestScopePackage = "",
            localTestLeaseId = "",
            localSelfSignedLeaseJson = null,
            localSelfSignedApproverJson = null,
        )
        persist(next)
        _state.value = next
        if (mode == AppMode.CONTROLLER) {
            // Hard safety invariant: Controller Mode stays silent (:8466 OFF) unless opt-in Local Test is started.
            CompanionService.stop(context)
        } else {
            CompanionService.start(context)
        }
    }

    @Synchronized
    fun startLocalTest(
        context: Context,
        leaseRecord: ActiveLeaseRecord,
        signedLeaseJson: String,
        approverJson: String,
        scopePackage: String,
    ) {
        val now = System.currentTimeMillis() / 1000L
        _state.update { cur ->
            val nextLeases = cur.activeLeases
                .filter { it.expiresAtUnix > now && it.leaseId != leaseRecord.leaseId } + leaseRecord
            cur.copy(
                localTestActive = true,
                localTestExpiresAtUnix = leaseRecord.expiresAtUnix,
                localTestScopePackage = scopePackage.trim(),
                localTestLeaseId = leaseRecord.leaseId,
                localSelfSignedLeaseJson = signedLeaseJson,
                localSelfSignedApproverJson = approverJson,
                paused = false,
                activeLeases = nextLeases,
            )
        }
        CompanionService.start(context)
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun stopLocalTest(context: Context) {
        val cur = _state.value
        if (!cur.localTestActive && !cur.running) return
        _state.update {
            it.copy(
                localTestActive = false,
                localTestExpiresAtUnix = 0L,
                localTestScopePackage = "",
                localTestLeaseId = "",
                localSelfSignedLeaseJson = null,
                localSelfSignedApproverJson = null,
                pairingCode = null,
                pairingExpiresAtMs = 0L,
                activeLeases = emptyList(),
            )
        }
        if (cur.appMode == AppMode.CONTROLLER) {
            CompanionService.stop(context)
        }
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun setNotifyUpdates(context: Context, enabled: Boolean) {
        val cur = _state.value
        val next = cur.copy(notifyUpdates = enabled)
        persist(next)
        _state.value = next
        AppUpdater.syncNotificationChannel(context, enabled)
    }

    @Synchronized
    fun setWifiPreDownloadUpdates(enabled: Boolean) {
        val cur = _state.value
        val next = cur.copy(wifiPreDownloadUpdates = enabled)
        persist(next)
        _state.value = next
    }

    fun requestAutoUpdate() {
        _state.update { it.copy(autoUpdateRequested = true) }
    }

    fun consumeAutoUpdateRequest(): Boolean {
        val req = _state.value.autoUpdateRequested
        if (req) {
            _state.update { it.copy(autoUpdateRequested = false) }
        }
        return req
    }

    @Synchronized
    fun setRequireLease(enabled: Boolean) {
        val cur = _state.value
        persist(cur.copy(requireLease = enabled))
        _state.update { it.copy(requireLease = enabled) }
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun setWebhookUrl(url: String) {
        val clean = url.trim()
        val cur = _state.value
        persist(cur.copy(webhookUrl = clean))
        _state.update { it.copy(webhookUrl = clean) }
    }

    @Synchronized
    fun setCustomUpdateFeedUrl(url: String) {
        val clean = url.trim()
        val cur = _state.value
        persist(cur.copy(customUpdateFeedUrl = clean))
        _state.update { it.copy(customUpdateFeedUrl = clean) }
    }

    fun setPendingPairLink(link: PairDeepLink?) {
        _state.update { it.copy(pendingPairLink = link) }
    }

    fun consumePendingPairLink(): PairDeepLink? {
        val link = _state.value.pendingPairLink
        if (link != null) {
            _state.update { it.copy(pendingPairLink = null) }
        }
        return link
    }

    fun setRunning(running: Boolean) {
        _state.update { it.copy(running = running, serviceError = if (running) null else it.serviceError) }
        onNotificationRefresh?.invoke()
    }

    fun setServiceError(error: String?) {
        _state.update { it.copy(serviceError = error) }
    }

    fun setPaused(paused: Boolean) {
        _state.update { it.copy(paused = paused) }
        onNotificationRefresh?.invoke()
    }

    fun setTlsFingerprint(fpHex: String) {
        _state.update { it.copy(tlsFingerprint = fpHex) }
    }

    fun updateAdbPorts(connectPort: Int?, pairPort: Int?) {
        _state.update { it.copy(adbConnectPort = connectPort, adbPairPort = pairPort) }
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun openPairingWindow(ttlSeconds: Long = 120L): String {
        val v = vault ?: error("CompanionState not initialized")
        val code = v.generateSixDigitCode()
        val expires = System.currentTimeMillis() + ttlSeconds * 1000L
        _state.update {
            it.copy(
                pairingCode = code,
                pairingExpiresAtMs = expires,
                paused = false,
            )
        }
        onNotificationRefresh?.invoke()
        return code
    }

    @Synchronized
    fun cancelPairingWindow() {
        _state.update { it.copy(pairingCode = null, pairingExpiresAtMs = 0L) }
    }

    @Synchronized
    fun redeemPairingCode(
        code: String,
        hostName: String,
        peerIp: String,
        approverId: String? = null,
        approverName: String? = null,
        approverPubkeySpkiB64: String? = null,
    ): RedeemedPair? {
        val v = vault ?: return null
        val cur = _state.value
        val activeCode = cur.pairingCode ?: return null
        if (System.currentTimeMillis() > cur.pairingExpiresAtMs) {
            _state.update { it.copy(pairingCode = null, pairingExpiresAtMs = 0L) }
            return null
        }
        val validatedCode = PapzRustBridge.validatePairingCodeSync(code)
        if (!validatedCode.valid) {
            return null
        }
        if (!KeystoreVault.constantTimeEquals(validatedCode.normalized, activeCode)) {
            return null
        }

        val nowUnix = System.currentTimeMillis() / 1000L
        val plainToken = v.generateBearerToken()
        val record = PairedHostRecord(
            hostId = v.generateHostId(),
            hostName = hostName,
            tokenSha256 = KeystoreVault.sha256Hex(plainToken),
            peerIp = peerIp,
            pairedAtUnix = nowUnix,
        )
        val updatedHosts = cur.pairedHosts + record

        var updatedApprovers = cur.trustedApprovers
        if (!approverId.isNullOrBlank() && !approverPubkeySpkiB64.isNullOrBlank()) {
            val cleanId = approverId.trim()
            val cleanName = approverName?.trim().orEmpty().ifBlank { hostName }
            val nextRecord = TrustedApproverRecord(
                approverId = cleanId,
                approverName = cleanName,
                pubkeySpkiB64 = approverPubkeySpkiB64.trim(),
                addedAtUnix = nowUnix,
            )
            updatedApprovers = updatedApprovers.filterNot { it.approverId == cleanId } + nextRecord
        }

        val nextUi = cur.copy(
            pairingCode = null,
            pairingExpiresAtMs = 0L,
            pairedHosts = updatedHosts,
            trustedApprovers = updatedApprovers,
            lastSeenPeerIp = peerIp,
        )
        persist(nextUi)
        _state.value = nextUi
        onNotificationRefresh?.invoke()
        return RedeemedPair(record, plainToken)
    }

    @Synchronized
    fun addAllowedCidr(rawCidr: String): Boolean {
        val parsed = Ipv4Cidr.parse(rawCidr) ?: return false
        return addValidatedCidr(parsed.canonical)
    }

    /** Persists a CIDR already normalized/validated (e.g. IPv4 or IPv6 via `PapzRustBridge`). */
    @Synchronized
    fun addValidatedCidr(canonicalCidr: String): Boolean {
        val clean = canonicalCidr.trim()
        if (clean.isEmpty()) return false
        val cur = _state.value
        if (clean in cur.allowedCidrs) return true
        val nextCidrs = cur.allowedCidrs + clean
        val nextUi = cur.copy(
            allowedCidrs = nextCidrs,
            blockedIps = cur.blockedIps.filterNot { ip ->
                val parsedIp = Ipv4Cidr.parse(ip)
                parsedIp != null && clean == parsedIp.canonical
            },
        )
        persist(nextUi)
        _state.value = nextUi
        return true
    }

    @Synchronized
    fun removeAllowedCidr(cidr: String) {
        if (cidr == "127.0.0.1/32") return
        val cur = _state.value
        val next = cur.allowedCidrs.filterNot { it == cidr }
        val nextUi = cur.copy(allowedCidrs = next)
        persist(nextUi)
        _state.value = nextUi
    }

    @Synchronized
    fun lockToOnlyIp(ip: String) {
        val parsed = Ipv4Cidr.parse("$ip/32") ?: return
        val cur = _state.value
        val next = listOf("127.0.0.1/32", parsed.canonical).distinct()
        val nextUi = cur.copy(allowedCidrs = next)
        persist(nextUi)
        _state.value = nextUi
    }

    @Synchronized
    fun revokeHost(hostId: String) {
        val cur = _state.value
        val next = cur.pairedHosts.filterNot { it.hostId == hostId }
        val nextUi = cur.copy(pairedHosts = next)
        persist(nextUi)
        _state.value = nextUi
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun revokeApprover(approverId: String) {
        val cur = _state.value
        val next = cur.trustedApprovers.filterNot { it.approverId == approverId }
        val nextUi = cur.copy(trustedApprovers = next)
        persist(nextUi)
        _state.value = nextUi
    }

    @Synchronized
    fun upsertManagedTarget(target: ManagedTargetRecord) {
        val cur = _state.value
        val next = cur.managedTargets.filterNot { it.deviceId == target.deviceId } + target
        val nextUi = cur.copy(managedTargets = next)
        persist(nextUi)
        _state.value = nextUi
    }

    @Synchronized
    fun removeManagedTarget(deviceId: String) {
        val cur = _state.value
        val next = cur.managedTargets.filterNot { it.deviceId == deviceId }
        val nextUi = cur.copy(managedTargets = next)
        persist(nextUi)
        _state.value = nextUi
    }

    @Synchronized
    fun createLeaseRequest(
        hostName: String,
        peerIp: String,
        scope: String,
        ttlSecs: Long,
        allowedPackages: List<String>,
        reason: String,
    ): PendingLeaseRequest {
        val now = System.currentTimeMillis() / 1000L
        val req = PendingLeaseRequest(
            requestId = "req-" + ApproverCrypto.randomHex(6),
            hostName = hostName,
            peerIp = peerIp,
            scope = scope,
            ttlSecs = ttlSecs.coerceIn(60L, 28_800L),
            allowedPackages = allowedPackages,
            reason = reason.ifBlank { "AI session access" },
            createdAtUnix = now,
            expiresAtUnix = now + 300L, // Request stays pending for 5 minutes.
            status = "pending",
        )
        _state.update { cur ->
            val pruned = cur.pendingRequests.filter { it.expiresAtUnix > now }.takeLast(12)
            cur.copy(pendingRequests = pruned + req)
        }
        onLeaseRequestAlert?.invoke(req)
        onNotificationRefresh?.invoke()
        return req
    }

    @Synchronized
    fun getLeaseRequest(requestId: String): PendingLeaseRequest? {
        val now = System.currentTimeMillis() / 1000L
        val found = _state.value.pendingRequests.find { it.requestId == requestId } ?: return null
        return if (found.status == "pending" && now > found.expiresAtUnix) {
            found.copy(status = "expired")
        } else {
            found
        }
    }

    @Synchronized
    fun recordApprovedLease(
        requestId: String,
        leaseRecord: ActiveLeaseRecord,
        signedLeaseJson: String,
        approverJson: String,
    ) {
        val now = System.currentTimeMillis() / 1000L
        _state.update { cur ->
            val nextReqs = cur.pendingRequests.map { r ->
                if (r.requestId == requestId) {
                    r.copy(
                        status = "approved",
                        signedLeaseJson = signedLeaseJson,
                        approverJson = approverJson,
                    )
                } else {
                    r
                }
            }
            val nextLeases = cur.activeLeases
                .filter { it.expiresAtUnix > now && it.leaseId != leaseRecord.leaseId } + leaseRecord
            cur.copy(pendingRequests = nextReqs, activeLeases = nextLeases)
        }
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun denyLeaseRequest(requestId: String) {
        _state.update { cur ->
            cur.copy(
                pendingRequests = cur.pendingRequests.map { r ->
                    if (r.requestId == requestId) r.copy(status = "denied") else r
                }
            )
        }
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun clearActiveLeases() {
        _state.update { it.copy(activeLeases = emptyList()) }
        onNotificationRefresh?.invoke()
    }

    @Synchronized
    fun consumeAdminNonce(nonce: String, expiresAtUnix: Long): Boolean {
        val now = System.currentTimeMillis() / 1000L
        usedAdminNonces.entries.removeIf { it.value < now }
        if (usedAdminNonces.containsKey(nonce)) return false
        usedAdminNonces[nonce] = expiresAtUnix
        return true
    }

    fun recordBlockedIp(ip: String) {
        _state.update { cur ->
            val next = (listOf(ip) + cur.blockedIps.filterNot { it == ip }).take(8)
            cur.copy(blockedIps = next)
        }
    }

    fun recordPeerSeen(ip: String) {
        _state.update { it.copy(lastSeenPeerIp = ip) }
    }

    private fun persist(ui: CompanionUiState) {
        val v = vault ?: return
        v.save(
            VaultData(
                deviceId = ui.deviceId,
                appMode = ui.appMode,
                requireLease = ui.requireLease,
                webhookUrl = ui.webhookUrl,
                customUpdateFeedUrl = ui.customUpdateFeedUrl,
                notifyUpdates = ui.notifyUpdates,
                wifiPreDownloadUpdates = ui.wifiPreDownloadUpdates,
                allowedCidrs = ui.allowedCidrs,
                pairedHosts = ui.pairedHosts,
                trustedApprovers = ui.trustedApprovers,
                managedTargets = ui.managedTargets,
            )
        )
    }
}
