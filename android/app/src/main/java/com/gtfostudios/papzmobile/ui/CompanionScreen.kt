package com.gtfostudios.papzmobile.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.service.CompanionService
import com.gtfostudios.papzmobile.service.CompanionState
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun CompanionScreen() {
    val context = LocalContext.current
    val ui by CompanionState.state.collectAsState()
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var cidrInput by remember { mutableStateOf("") }
    var cidrError by remember { mutableStateOf<String?>(null) }
    var pendingPublicCidr by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(ui.pairingExpiresAtMs) {
        while (ui.pairingCode != null && System.currentTimeMillis() < ui.pairingExpiresAtMs) {
            nowMs = System.currentTimeMillis()
            delay(500)
        }
        nowMs = System.currentTimeMillis()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Papz Mobile", fontWeight = FontWeight.Bold)
                        Text(
                            "v${BuildConfig.VERSION_NAME} · Dev Companion",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // 1. Live Status & Kill Switch Card
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = when {
                        ui.paused -> Color(0xFF451A1A)
                        ui.running -> Color(0xFF0E2936)
                        else -> MaterialTheme.colorScheme.surfaceVariant
                    },
                ),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    val statusHeadline = when {
                        !ui.running -> "Companion Stopped"
                        ui.paused -> "PAUSED — Kill Switch Active"
                        else -> "Listening on ${ui.wifiIp ?: "Wi-Fi"}:${CompanionServer.DEFAULT_PORT}"
                    }
                    Text(
                        statusHeadline,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = when {
                            ui.paused -> Color(0xFFFCA5A5)
                            ui.running -> Color(0xFF38BDF8)
                            else -> MaterialTheme.colorScheme.onSurface
                        },
                    )
                    val fpShort = ui.tlsFingerprint.take(12).ifEmpty { "-" }
                    Text(
                        "Device ID: ${ui.deviceId} · TLS: $fpShort · ADB: ${ui.adbConnectPort?.toString() ?: "waiting"}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = {
                                if (ui.running) {
                                    CompanionService.stop(context)
                                } else {
                                    CompanionService.start(context)
                                }
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(if (ui.running) "Stop Service" else "Start Service")
                        }
                        Button(
                            onClick = { CompanionState.setPaused(!ui.paused) },
                            enabled = ui.running,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (ui.paused) Color(0xFF16A34A) else Color(0xFFDC2626),
                                contentColor = Color.White,
                            ),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(if (ui.paused) "Resume AI" else "Kill Switch")
                        }
                    }
                }
            }

            // 2. Host -> Phone 6-Digit Pairing Card
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Pair Computer (Host → Phone)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        "Works natively on macOS, Linux, Windows & WSL2 with zero firewall or port-forwarding rules.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    val active = ui.isPairingActive(nowMs)
                    if (active && ui.pairingCode != null) {
                        val secsLeft = ((ui.pairingExpiresAtMs - nowMs) / 1000L).coerceAtLeast(0L)
                        val spaced = ui.pairingCode!!.chunked(3).joinToString(" ")
                        val cliCmd = "papz-mobile pair-app ${ui.pairingCode} --host ${ui.wifiIp ?: "<phone-ip>"}"

                        Text(
                            spaced,
                            fontSize = 36.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF38BDF8),
                        )
                        Text(
                            "Expires in ${secsLeft}s · One-time code",
                            style = MaterialTheme.typography.labelMedium,
                        )
                        Text(
                            cliCmd,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilledTonalButton(onClick = { copyToClipboard(context, cliCmd) }) {
                                Text("Copy CLI Command")
                            }
                            OutlinedButton(onClick = { CompanionState.cancelPairingWindow() }) {
                                Text("Cancel")
                            }
                        }
                    } else {
                        Button(
                            onClick = {
                                if (!ui.running) CompanionService.start(context)
                                CompanionState.openPairingWindow(120L)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Generate 6-Digit Pairing Code")
                        }
                    }
                }
            }

            // 3. Allowed IPs / CIDRs Socket Firewall Card
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Allowed IPs / CIDRs (Pre-Handshake Lock)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        "Only IPs matching this allowlist can reach port ${CompanionServer.DEFAULT_PORT}. Everything else is dropped at socket accept().",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        for (cidr in ui.allowedCidrs) {
                            AssistChip(
                                onClick = {
                                    if (cidr != "127.0.0.1/32") {
                                        CompanionState.removeAllowedCidr(cidr)
                                    }
                                },
                                label = { Text(if (cidr == "127.0.0.1/32") "$cidr (USB)" else "$cidr ✕") },
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = cidrInput,
                            onValueChange = {
                                cidrInput = it
                                cidrError = null
                            },
                            label = { Text("IP or CIDR") },
                            placeholder = { Text("192.168.1.0/24") },
                            singleLine = true,
                            isError = cidrError != null,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        Button(onClick = {
                            val parsed = Ipv4Cidr.parse(cidrInput)
                            if (parsed == null) {
                                cidrError = "Invalid IPv4 or CIDR"
                            } else if (!parsed.isPrivateOrLocal()) {
                                pendingPublicCidr = parsed.canonical
                            } else {
                                CompanionState.addAllowedCidr(parsed.canonical)
                                cidrInput = ""
                            }
                        }) {
                            Text("Add")
                        }
                    }
                    cidrError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ui.wifiIp?.let { ip ->
                            Ipv4Cidr.subnet24ForIp(ip)?.let { lan ->
                                OutlinedButton(onClick = { CompanionState.addAllowedCidr(lan) }) {
                                    Text("Allow $lan")
                                }
                            }
                        }
                        ui.lastSeenPeerIp?.takeIf { it != "127.0.0.1" }?.let { peer ->
                            OutlinedButton(onClick = { CompanionState.lockToOnlyIp(peer) }) {
                                Text("Lock to $peer")
                            }
                        }
                    }
                    if (ui.blockedIps.isNotEmpty()) {
                        Text(
                            "Recently blocked peers (tap to allow /32):",
                            style = MaterialTheme.typography.labelMedium,
                            color = Color(0xFFFCA5A5),
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            for (ip in ui.blockedIps) {
                                AssistChip(
                                    onClick = { CompanionState.addAllowedCidr("$ip/32") },
                                    label = { Text("+ Allow $ip") },
                                )
                            }
                        }
                    }
                }
            }

            // 4. Paired Computers & Wireless Debugging Helper
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Paired Computers (${ui.pairedHosts.size})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (ui.pairedHosts.isEmpty()) {
                        Text(
                            "No paired computers yet. Generate a 6-digit code above to pair your workstation.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        for (h in ui.pairedHosts) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(h.hostName, fontWeight = FontWeight.Medium)
                                    Text(
                                        "${h.peerIp} · ${h.hostId}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                TextButton(onClick = { CompanionState.revokeHost(h.hostId) }) {
                                    Text("Revoke", color = Color(0xFFF87171))
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    OutlinedButton(
                        onClick = { openDeveloperOptions(context) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Open Android Developer Options / Wireless Debugging")
                    }
                }
            }
        }
    }

    // Explicit Red Confirmation Dialog before allowing any non-RFC1918 / Public IP range.
    pendingPublicCidr?.let { cidr ->
        AlertDialog(
            onDismissRequest = { pendingPublicCidr = null },
            title = { Text("Warning: Public IP Range", color = Color(0xFFEF4444)) },
            text = {
                Text(
                    "$cidr is NOT a private local network (RFC1918) range. Allowing public IPs can expose your dev phone outside your LAN. Are you sure you want to add it?"
                )
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626)),
                    onClick = {
                        CompanionState.addAllowedCidr(cidr)
                        cidrInput = ""
                        pendingPublicCidr = null
                    },
                ) {
                    Text("Allow Anyway")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPublicCidr = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

private fun copyToClipboard(context: Context, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("papz-mobile pair command", text))
    Toast.makeText(context, "Copied CLI command", Toast.LENGTH_SHORT).show()
}

private fun openDeveloperOptions(context: Context) {
    val intents = listOf(
        Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS),
        Intent(Settings.ACTION_SETTINGS),
    )
    for (intent in intents) {
        val ok = runCatching {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
        }.isSuccess
        if (ok) return
    }
}
