package com.gtfostudios.papzmobile.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.Executors

/**
 * On-device mDNS/NSD coordinator:
 * 1. Advertises `_papz-mobile._tcp.` on fixed port 8466 for instant macOS/Linux/Windows discovery.
 * 2. Discovers THIS phone's own randomized Wireless ADB ports (`_adb-tls-connect._tcp.` and
 *    `_adb-tls-pairing._tcp.`), strictly filtering resolved hosts to this device's Wi-Fi IPv4 so
 *    multi-phone dev labs never cross-report another phone's port.
 */
class NsdBeacon(
    private val context: Context,
    private val onPortsChanged: (connectPort: Int?, pairPort: Int?) -> Unit,
) {
    private val nsd: NsdManager? = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val executor = Executors.newSingleThreadExecutor()

    private var registrationListener: NsdManager.RegistrationListener? = null
    private var connectDiscoveryListener: NsdManager.DiscoveryListener? = null
    private var pairDiscoveryListener: NsdManager.DiscoveryListener? = null

    @Volatile
    private var lastConnectPort: Int? = null

    @Volatile
    private var lastPairPort: Int? = null

    fun start(serviceName: String, companionPort: Int) {
        val manager = nsd ?: return
        stop()

        // 1. Register `_papz-mobile._tcp.` so LAN hosts find this phone automatically.
        val regInfo = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = "_papz-mobile._tcp."
            this.port = companionPort
        }
        val regListener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) = Unit
            override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) = Unit
            override fun onServiceUnregistered(info: NsdServiceInfo) = Unit
            override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) = Unit
        }
        registrationListener = regListener
        runCatching {
            manager.registerService(regInfo, NsdManager.PROTOCOL_DNS_SD, regListener)
        }

        // 2. Discover local Wireless ADB connect & pairing ports on-device.
        connectDiscoveryListener = startDiscovery(manager, "_adb-tls-connect._tcp.", isPairing = false)
        pairDiscoveryListener = startDiscovery(manager, "_adb-tls-pairing._tcp.", isPairing = true)
    }

    fun stop() {
        val manager = nsd ?: return
        registrationListener?.let { runCatching { manager.unregisterService(it) } }
        connectDiscoveryListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
        pairDiscoveryListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
        registrationListener = null
        connectDiscoveryListener = null
        pairDiscoveryListener = null
    }

    private fun startDiscovery(
        manager: NsdManager,
        serviceType: String,
        isPairing: Boolean,
    ): NsdManager.DiscoveryListener {
        val listener = object : NsdManager.DiscoveryListener {
            override fun onStartDiscoveryFailed(type: String, errorCode: Int) = Unit
            override fun onStopDiscoveryFailed(type: String, errorCode: Int) = Unit
            override fun onDiscoveryStarted(type: String) = Unit
            override fun onDiscoveryStopped(type: String) = Unit

            override fun onServiceFound(service: NsdServiceInfo) {
                resolveServiceCompat(manager, service, isPairing)
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                if (isPairing) {
                    lastPairPort = null
                } else {
                    lastConnectPort = null
                }
                onPortsChanged(lastConnectPort, lastPairPort)
            }
        }
        runCatching {
            manager.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
        }
        return listener
    }

    @Suppress("DEPRECATION")
    private fun resolveServiceCompat(
        manager: NsdManager,
        service: NsdServiceInfo,
        isPairing: Boolean,
    ) {
        val localIps = detectAllLocalIpv4s(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                manager.registerServiceInfoCallback(
                    service,
                    executor,
                    object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) = Unit
                        override fun onServiceUpdated(info: NsdServiceInfo) {
                            val hosts = info.hostAddresses.mapNotNull { it.hostAddress }.toSet()
                            if (hosts.isEmpty() || hosts.any { it in localIps || it == "127.0.0.1" }) {
                                if (info.port > 0) {
                                    recordPort(info.port, isPairing)
                                }
                            }
                            runCatching { manager.unregisterServiceInfoCallback(this) }
                        }

                        override fun onServiceLost() = Unit
                        override fun onServiceInfoCallbackUnregistered() = Unit
                    },
                )
            }
        } else {
            runCatching {
                manager.resolveService(
                    service,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) = Unit
                        override fun onServiceResolved(info: NsdServiceInfo) {
                            val hostIp = info.host?.hostAddress
                            if (hostIp == null || hostIp in localIps || hostIp == "127.0.0.1") {
                                if (info.port > 0) {
                                    recordPort(info.port, isPairing)
                                }
                            }
                        }
                    },
                )
            }
        }
    }

    private fun recordPort(port: Int, isPairing: Boolean) {
        if (isPairing) {
            lastPairPort = port
        } else {
            lastConnectPort = port
        }
        onPortsChanged(lastConnectPort, lastPairPort)
    }

    companion object {
        fun detectWifiIpv4(context: Context): String? {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork
            if (cm != null && active != null) {
                val caps = cm.getNetworkCapabilities(active)
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
                    val v4 = cm.getLinkProperties(active)?.linkAddresses
                        ?.map { it.address }
                        ?.firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
                    if (v4 != null) return v4.hostAddress
                }
            }
            return detectAllLocalIpv4s(context).firstOrNull()
        }

        fun detectAllLocalIpv4s(context: Context): Set<String> {
            val out = mutableSetOf<String>()
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork
            if (cm != null && active != null) {
                cm.getLinkProperties(active)?.linkAddresses?.forEach { la ->
                    val addr = la.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        addr.hostAddress?.let { out.add(it) }
                    }
                }
            }
            runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces()
                while (ifaces.hasMoreElements()) {
                    val iface = ifaces.nextElement()
                    if (!iface.isUp || iface.isLoopback) continue
                    val addrs = iface.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            addr.hostAddress?.let { out.add(it) }
                        }
                    }
                }
            }
            return out
        }
    }
}
