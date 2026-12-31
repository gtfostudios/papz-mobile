package com.gtfostudios.papzmobile.ui

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.WifiTethering
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.service.CompanionService
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import kotlinx.coroutines.delay

/**
 * Redesigned Dev Target Companion screen matching the approved Stitch Dev Target design:
 * 1. Listening Status card (:8466, ACTIVE pill, TLS/ADB chips, full-width Kill Switch)
 * 2. Exact Pair Controller card (centered high-contrast white QR frame, large cyan 6-digit code,
 *    side-by-side Copy CLI & Copy Link buttons)
 * 3. Compact bottom drill-down pills (Firewall · N ›, Hosts · N ›) opening clean ModalBottomSheets.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun DevTargetConsole(activity: FragmentActivity, ui: CompanionUiState) {
    val context = LocalContext.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var showFirewallSheet by remember { mutableStateOf(false) }
    var showHostsSheet by remember { mutableStateOf(false) }

    var cidrInput by remember { mutableStateOf("") }
    var cidrError by remember { mutableStateOf<String?>(null) }
    var pendingPublicCidr by remember { mutableStateOf<String?>(null) }
    var webhookInput by remember(ui.webhookUrl) { mutableStateOf(ui.webhookUrl) }

    LaunchedEffect(ui.pairingExpiresAtMs, ui.pendingRequests.size, ui.activeLeases.size) {
        while (
            (ui.pairingCode != null && System.currentTimeMillis() < ui.pairingExpiresAtMs) ||
            ui.pendingRequests.any { it.status == "pending" } ||
            ui.activeLeases.isNotEmpty()
        ) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
        nowMs = System.currentTimeMillis()
    }

    val nowUnix = nowMs / 1000L
    val openRequests = ui.pendingRequests.filter { it.status == "pending" && it.expiresAtUnix > nowUnix }
    val validLeases = ui.activeLeases.filter { it.expiresAtUnix > nowUnix }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        // 1. Listening Status & Kill Switch Card
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            color = PapzColors.SurfaceLow,
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.Top,
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        val headerText = when {
                            !ui.running -> "Companion Stopped"
                            ui.paused -> "Paused (Kill Switch)"
                            else -> "Listening on"
                        }
                        val headerColor = when {
                            !ui.running -> PapzColors.TextMuted
                            ui.paused -> PapzColors.DangerSoft
                            else -> PapzColors.SuccessEmerald
                        }
                        Text(
                            text = headerText,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = headerColor,
                        )
                        Text(
                            text = "${ui.wifiIp ?: "Wi-Fi"}:${CompanionServer.DEFAULT_PORT}",
                            style = MaterialTheme.typography.titleMedium,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = PapzColors.TextPrimary,
                        )
                    }

                    val (badgeText, badgeBg, badgeFg) = when {
                        !ui.running -> Triple("STOPPED", PapzColors.SurfaceHigh, PapzColors.TextMuted)
                        ui.paused -> Triple("PAUSED", PapzColors.DangerContainer, PapzColors.OnDangerContainer)
                        else -> Triple("ACTIVE", PapzColors.SuccessContainer, PapzColors.OnSuccessContainer)
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(badgeBg)
                            .padding(horizontal = 12.dp, vertical = 5.dp),
                    ) {
                        Text(
                            text = badgeText,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = badgeFg,
                            maxLines = 1,
                        )
                    }
                }

                // Compact TLS & ADB metadata chips
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    MetadataChip(
                        icon = Icons.Outlined.Lock,
                        text = "TLS ${ui.tlsFingerprint.take(10).ifEmpty { "-" }}",
                    )
                    MetadataChip(
                        icon = Icons.Outlined.WifiTethering,
                        text = "ADB ${ui.adbConnectPort?.toString() ?: "waiting"}",
                    )
                }

                ui.serviceError?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = PapzColors.DangerSoft,
                    )
                }

                // Full-width Kill Switch (or Start Service when stopped)
                if (ui.running) {
                    Button(
                        onClick = { CompanionState.setPaused(!ui.paused) },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (ui.paused) PapzColors.SuccessContainer else PapzColors.DangerContainer,
                            contentColor = if (ui.paused) PapzColors.OnSuccessContainer else PapzColors.OnDangerContainer,
                        ),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                    ) {
                        Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (ui.paused) "Resume AI" else "Kill Switch",
                            maxLines = 1,
                            softWrap = false,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                } else {
                    Button(
                        onClick = { CompanionService.start(context) },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PapzColors.PrimaryCyan,
                            contentColor = PapzColors.OnPrimaryDark,
                        ),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                    ) {
                        Text("Start Service", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // 2. Pending On-Device AI Requests (zero brown/yellow — crisp cyan surface)
        if (openRequests.isNotEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = PapzColors.SurfaceLow,
                border = BorderStroke(1.dp, PapzColors.PrimaryCyan.copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    for ((idx, req) in openRequests.withIndex()) {
                        if (idx > 0) HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Fingerprint,
                                    contentDescription = null,
                                    tint = PapzColors.PrimaryCyan,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "PENDING AI REQUEST",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = PapzColors.PrimaryCyan,
                                )
                            }
                            Text(
                                text = "${req.scope.uppercase()} · ${req.ttlSecs / 60}m",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = PapzColors.TextMuted,
                            )
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "${req.hostName} (${req.peerIp})",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = PapzColors.TextPrimary,
                            )
                            Text(
                                text = "\"${req.reason}\"",
                                style = MaterialTheme.typography.bodySmall,
                                color = PapzColors.TextMuted,
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Button(
                                onClick = { approveLeaseOnDevice(activity, ui.deviceId, req, req.ttlSecs) },
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = PapzColors.PrimaryCyan,
                                    contentColor = PapzColors.OnPrimaryDark,
                                ),
                                modifier = Modifier.weight(1f).height(44.dp),
                            ) {
                                Text("Approve ${req.ttlSecs / 60}m", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                            }
                            OutlinedButton(
                                onClick = { CompanionState.denyLeaseRequest(req.requestId) },
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = PapzColors.SurfaceHigh,
                                    contentColor = PapzColors.DangerSoft,
                                ),
                                modifier = Modifier.height(44.dp),
                            ) {
                                Text("Deny", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }
        }

        // 3. Exact Stitch Pair Controller Card (Centered White QR Pad + Large Cyan Code + Copy CLI / Copy Link)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            color = PapzColors.SurfaceLow,
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                val active = ui.isPairingActive(nowMs)
                val secsLeft = if (active) ((ui.pairingExpiresAtMs - nowMs) / 1000L).coerceAtLeast(0L) else 0L

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Pair Controller",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = PapzColors.TextPrimary,
                    )
                    Text(
                        text = if (active) "${secsLeft}s · TLS-Pinned" else "TLS-Pinned",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = if (active) PapzColors.PrimaryCyan else PapzColors.TextMuted,
                    )
                }

                if (active && ui.pairingCode != null) {
                    val spaced = ui.pairingCode.chunked(3).joinToString("  ")
                    val hostAddr = ui.wifiIp ?: "<phone-ip>"
                    val cliCmd = "papz-mobile pair-app ${ui.pairingCode} --host $hostAddr"
                    val pairUri = ui.wifiIp?.let { ip ->
                        PairDeepLink(
                            hostIp = ip,
                            port = CompanionServer.DEFAULT_PORT,
                            code = ui.pairingCode,
                            fpPrefix = ui.tlsFingerprint.take(16),
                        ).toUriString()
                    }
                    val qrBitmap = remember(pairUri) { pairUri?.let { QrCodeRenderer.render(it, 480) } }

                    if (qrBitmap != null) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(16.dp))
                                .background(Color.White)
                                .padding(12.dp),
                        ) {
                            Image(
                                bitmap = qrBitmap,
                                contentDescription = "TLS-pinned pairing QR code",
                                modifier = Modifier.size(180.dp),
                            )
                        }
                    }

                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = "6-Digit Pairing Code",
                            style = MaterialTheme.typography.labelSmall,
                            color = PapzColors.TextMuted,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = spaced,
                            fontSize = 30.sp,
                            letterSpacing = 3.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = PapzColors.PrimaryCyan,
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = { copyToClipboard(context, cliCmd, "CLI command") },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = PapzColors.SurfaceHigh,
                                contentColor = PapzColors.TextPrimary,
                            ),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                            modifier = Modifier.weight(1f).height(46.dp),
                        ) {
                            Icon(Icons.Outlined.Terminal, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Copy CLI", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                        }

                        Button(
                            enabled = pairUri != null,
                            onClick = { pairUri?.let { copyToClipboard(context, it, "pairing link") } },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = PapzColors.PrimaryCyan,
                                contentColor = PapzColors.OnPrimaryDark,
                            ),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                            modifier = Modifier.weight(1f).height(46.dp),
                        ) {
                            Icon(Icons.Outlined.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Copy Link", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    TextButton(
                        onClick = { CompanionState.cancelPairingWindow() },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    ) {
                        Text("Cancel Code", color = PapzColors.TextMuted, fontSize = 12.sp)
                    }
                } else {
                    Text(
                        text = "Generate a one-time 6-digit code and TLS-pinned QR code to pair a computer CLI or personal Controller phone.",
                        style = MaterialTheme.typography.bodySmall,
                        color = PapzColors.TextMuted,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            if (!ui.running) CompanionService.start(context)
                            CompanionState.openPairingWindow(120L)
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PapzColors.PrimaryCyan,
                            contentColor = PapzColors.OnPrimaryDark,
                        ),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                    ) {
                        Text("Generate 6-Digit Pairing Code", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // 4. Compact Bottom Drill-Down Pills (Firewall · N ›  |  Hosts · N ›)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            DrillDownPill(
                label = "Firewall · ${ui.allowedCidrs.size}",
                onClick = { showFirewallSheet = true },
                modifier = Modifier.weight(1f),
            )
            DrillDownPill(
                label = "Hosts · ${ui.pairedHosts.size}",
                onClick = { showHostsSheet = true },
                modifier = Modifier.weight(1f),
            )
        }
    }

    // Firewall Bottom Sheet
    if (showFirewallSheet) {
        ModalBottomSheet(
            onDismissRequest = { showFirewallSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = PapzColors.SurfaceLow,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Allowed IPs / CIDRs",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = PapzColors.TextPrimary,
                )
                Text(
                    text = "Enforced at socket accept() before TLS handshake on port ${CompanionServer.DEFAULT_PORT}.",
                    style = MaterialTheme.typography.bodySmall,
                    color = PapzColors.TextMuted,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    for (cidr in ui.allowedCidrs) {
                        val isUsb = cidr == "127.0.0.1/32"
                        AssistChip(
                            onClick = { if (!isUsb) CompanionState.removeAllowedCidr(cidr) },
                            label = {
                                Text(
                                    text = if (isUsb) "$cidr (USB)" else "$cidr ✕",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                )
                            },
                            colors = AssistChipDefaults.assistChipColors(
                                containerColor = PapzColors.SurfaceHigh,
                                labelColor = PapzColors.TextPrimary,
                            ),
                            border = BorderStroke(1.dp, PapzColors.Hairline),
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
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
                    Button(
                        onClick = {
                            val parsed = Ipv4Cidr.parse(cidrInput)
                            if (parsed == null) {
                                cidrError = "Invalid IPv4 or CIDR"
                            } else if (!parsed.isPrivateOrLocal()) {
                                pendingPublicCidr = parsed.canonical
                            } else {
                                CompanionState.addAllowedCidr(parsed.canonical)
                                cidrInput = ""
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PapzColors.PrimaryCyan,
                            contentColor = PapzColors.OnPrimaryDark,
                        ),
                        modifier = Modifier.height(52.dp),
                    ) {
                        Text("Add", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }
                cidrError?.let { Text(it, color = PapzColors.DangerSoft, style = MaterialTheme.typography.labelSmall) }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    ui.wifiIp?.let { ip ->
                        Ipv4Cidr.subnet24ForIp(ip)?.let { lan ->
                            OutlinedButton(
                                onClick = { CompanionState.addAllowedCidr(lan) },
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                            ) {
                                Text("Allow $lan", color = PapzColors.TextPrimary)
                            }
                        }
                    }
                    ui.lastSeenPeerIp?.takeIf { it != "127.0.0.1" }?.let { peer ->
                        OutlinedButton(
                            onClick = { CompanionState.lockToOnlyIp(peer) },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                        ) {
                            Text("Lock to $peer", color = PapzColors.TextPrimary)
                        }
                    }
                }
                if (ui.blockedIps.isNotEmpty()) {
                    HorizontalDivider(color = PapzColors.Hairline)
                    Text(
                        text = "Recently blocked peers (tap to allow /32):",
                        style = MaterialTheme.typography.labelSmall,
                        color = PapzColors.DangerSoft,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (ip in ui.blockedIps) {
                            AssistChip(
                                onClick = { CompanionState.addAllowedCidr("$ip/32") },
                                label = { Text("+ Allow $ip", fontFamily = FontFamily.Monospace, fontSize = 12.sp) },
                            )
                        }
                    }
                }
            }
        }
    }

    // Hosts, Approvers, Lease Gate & Dev Settings Bottom Sheet
    if (showHostsSheet) {
        ModalBottomSheet(
            onDismissRequest = { showHostsSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = PapzColors.SurfaceLow,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Hosts, Approvers & Guardrails",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = PapzColors.TextPrimary,
                )

                // Require Signed Lease toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Require Signed Lease", fontWeight = FontWeight.SemiBold, color = PapzColors.TextPrimary)
                        Text(
                            text = "Active leases: ${validLeases.size} · ID: ${ui.deviceId}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = PapzColors.TextMuted,
                        )
                    }
                    Switch(
                        checked = ui.requireLease,
                        onCheckedChange = { CompanionState.setRequireLease(it) },
                    )
                }

                HorizontalDivider(color = PapzColors.Hairline)

                Text(
                    text = "Paired Hosts (${ui.pairedHosts.size})",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = PapzColors.TextMuted,
                )
                if (ui.pairedHosts.isEmpty()) {
                    Text("No paired computers or controllers yet.", style = MaterialTheme.typography.bodySmall, color = PapzColors.TextMuted)
                } else {
                    for (h in ui.pairedHosts) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(h.hostName, fontWeight = FontWeight.Medium, color = PapzColors.TextPrimary)
                                Text(
                                    text = "${h.peerIp} · ${h.hostId}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = PapzColors.TextMuted,
                                )
                            }
                            TextButton(onClick = { CompanionState.revokeHost(h.hostId) }) {
                                Text("Revoke", color = PapzColors.DangerSoft)
                            }
                        }
                    }
                }

                if (ui.trustedApprovers.isNotEmpty()) {
                    HorizontalDivider(color = PapzColors.Hairline)
                    Text(
                        text = "Trusted Approvers (${ui.trustedApprovers.size})",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = PapzColors.TextMuted,
                    )
                    for (a in ui.trustedApprovers) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(a.approverName, fontWeight = FontWeight.Medium, color = PapzColors.TextPrimary)
                                Text(
                                    text = a.approverId,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = PapzColors.SuccessEmerald,
                                )
                            }
                            if (a.approverId != ui.approverId) {
                                TextButton(onClick = { CompanionState.revokeApprover(a.approverId) }) {
                                    Text("Revoke", color = PapzColors.DangerSoft)
                                }
                            }
                        }
                    }
                }

                HorizontalDivider(color = PapzColors.Hairline)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = webhookInput,
                        onValueChange = { webhookInput = it },
                        label = { Text("Alert Webhook (optional)") },
                        placeholder = { Text("https://ntfy.sh/my-topic") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = {
                            CompanionState.setWebhookUrl(webhookInput)
                            Toast.makeText(context, "Saved webhook", Toast.LENGTH_SHORT).show()
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PapzColors.PrimaryCyan,
                            contentColor = PapzColors.OnPrimaryDark,
                        ),
                        modifier = Modifier.height(52.dp),
                    ) {
                        Text("Save", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { openDeveloperOptions(context) },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Developer Options", maxLines = 1, softWrap = false, color = PapzColors.TextPrimary)
                    }
                    if (ui.running) {
                        OutlinedButton(
                            onClick = {
                                CompanionService.stop(context)
                                showHostsSheet = false
                            },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                        ) {
                            Text("Stop Service", maxLines = 1, softWrap = false, color = PapzColors.DangerSoft)
                        }
                    }
                }
            }
        }
    }

    pendingPublicCidr?.let { cidr ->
        AlertDialog(
            onDismissRequest = { pendingPublicCidr = null },
            containerColor = PapzColors.SurfaceLow,
            title = { Text("Warning: Public IP Range", color = PapzColors.DangerSoft) },
            text = {
                Text(
                    "$cidr is NOT a private local network (RFC-1918) range. Allowing public IPs can expose your dev phone outside your LAN. Are you sure you want to add it?",
                    color = PapzColors.TextPrimary,
                )
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(
                        containerColor = PapzColors.DangerContainer,
                        contentColor = PapzColors.OnDangerContainer,
                    ),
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
                    Text("Cancel", color = PapzColors.TextMuted)
                }
            },
        )
    }
}

@Composable
private fun MetadataChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    text: String,
) {
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(PapzColors.SurfaceHigh)
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = PapzColors.TextMuted,
            modifier = Modifier.size(14.dp),
        )
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
            color = PapzColors.TextMuted,
            maxLines = 1,
        )
    }
}

@Composable
private fun DrillDownPill(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = PapzColors.SurfaceLow,
        border = BorderStroke(1.dp, PapzColors.Hairline),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = PapzColors.TextPrimary,
                maxLines = 1,
                softWrap = false,
            )
            Icon(
                imageVector = Icons.Outlined.ChevronRight,
                contentDescription = null,
                tint = PapzColors.TextMuted,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}
