package com.gtfostudios.papzmobile.service

import android.content.Context
import com.gtfostudios.papzmobile.net.NsdBeacon
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.security.KeystoreVault
import com.gtfostudios.papzmobile.security.PairedHostRecord
import com.gtfostudios.papzmobile.security.VaultData
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class CompanionUiState(
    val initialized: Boolean = false,
    val running: Boolean = false,
    val paused: Boolean = false,
    val deviceId: String = "",
    val tlsFingerprint: String = "",
    val wifiIp: String? = null,
    val adbConnectPort: Int? = null,
    val adbPairPort: Int? = null,
    val pairingCode: String? = null,
    val pairingExpiresAtMs: Long = 0L,
    val allowedCidrs: List<String> = emptyList(),
    val pairedHosts: List<PairedHostRecord> = emptyList(),
    val blockedIps: List<String> = emptyList(),
    val lastSeenPeerIp: String? = null,
) {
    fun isPairingActive(nowMs: Long = System.currentTimeMillis()): Boolean =
        pairingCode != null && nowMs < pairingExpiresAtMs
}

data class RedeemedPair(
    val hostRecord: PairedHostRecord,
    val plainToken: String,
)

/**
 * Thread-safe application state singleton synchronizing Foreground Service, LAN server, and UI.
 */
object CompanionState {
    private val _state = MutableStateFlow(CompanionUiState())
    val state: StateFlow<CompanionUiState> = _state.asStateFlow()

    @Volatile
    private var vault: KeystoreVault? = null

    private var onNotificationRefresh: (() -> Unit)? = null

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
        vault = v
        _state.update {
            it.copy(
                initialized = true,
                deviceId = loaded.deviceId,
                wifiIp = wifiIp,
                allowedCidrs = loaded.allowedCidrs,
                pairedHosts = loaded.pairedHosts,
            )
        }
    }

    fun setNotificationRefreshHook(hook: (() -> Unit)?) {
        onNotificationRefresh = hook
    }

    fun snapshot(): CompanionUiState = _state.value

    fun refreshWifiIp(context: Context) {
        val ip = NsdBeacon.detectWifiIpv4(context.applicationContext)
        _state.update { it.copy(wifiIp = ip) }
    }

    fun setRunning(running: Boolean) {
        _state.update { it.copy(running = running) }
        onNotificationRefresh?.invoke()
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
    fun redeemPairingCode(code: String, hostName: String, peerIp: String): RedeemedPair? {
        val v = vault ?: return null
        val cur = _state.value
        val activeCode = cur.pairingCode ?: return null
        if (System.currentTimeMillis() > cur.pairingExpiresAtMs) {
            _state.update { it.copy(pairingCode = null, pairingExpiresAtMs = 0L) }
            return null
        }
        if (!KeystoreVault.constantTimeEquals(code, activeCode)) {
            return null
        }

        val plainToken = v.generateBearerToken()
        val record = PairedHostRecord(
            hostId = v.generateHostId(),
            hostName = hostName,
            tokenSha256 = KeystoreVault.sha256Hex(plainToken),
            peerIp = peerIp,
            pairedAtUnix = System.currentTimeMillis() / 1000L,
        )
        val updatedHosts = cur.pairedHosts + record
        v.save(VaultData(cur.deviceId, cur.allowedCidrs, updatedHosts))
        _state.update {
            it.copy(
                pairingCode = null,
                pairingExpiresAtMs = 0L,
                pairedHosts = updatedHosts,
                lastSeenPeerIp = peerIp,
            )
        }
        onNotificationRefresh?.invoke()
        return RedeemedPair(record, plainToken)
    }

    @Synchronized
    fun addAllowedCidr(rawCidr: String): Boolean {
        val v = vault ?: return false
        val parsed = Ipv4Cidr.parse(rawCidr) ?: return false
        val cur = _state.value
        if (parsed.canonical in cur.allowedCidrs) return true
        val next = cur.allowedCidrs + parsed.canonical
        v.save(VaultData(cur.deviceId, next, cur.pairedHosts))
        _state.update {
            it.copy(
                allowedCidrs = next,
                blockedIps = it.blockedIps.filterNot { ip ->
                    val parsedIp = Ipv4Cidr.parse(ip)
                    parsedIp != null && parsed.canonical == parsedIp.canonical
                },
            )
        }
        return true
    }

    @Synchronized
    fun removeAllowedCidr(cidr: String) {
        val v = vault ?: return
        val cur = _state.value
        val next = cur.allowedCidrs.filterNot { it == cidr }
        v.save(VaultData(cur.deviceId, next, cur.pairedHosts))
        _state.update { it.copy(allowedCidrs = next) }
    }

    @Synchronized
    fun lockToOnlyIp(ip: String) {
        val v = vault ?: return
        val parsed = Ipv4Cidr.parse("$ip/32") ?: return
        val cur = _state.value
        val next = listOf("127.0.0.1/32", parsed.canonical).distinct()
        v.save(VaultData(cur.deviceId, next, cur.pairedHosts))
        _state.update { it.copy(allowedCidrs = next) }
    }

    @Synchronized
    fun revokeHost(hostId: String) {
        val v = vault ?: return
        val cur = _state.value
        val next = cur.pairedHosts.filterNot { it.hostId == hostId }
        v.save(VaultData(cur.deviceId, cur.allowedCidrs, next))
        _state.update { it.copy(pairedHosts = next) }
        onNotificationRefresh?.invoke()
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
}
