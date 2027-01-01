package com.gtfostudios.papzmobile.ui

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.jni.PapzRustBridge
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.service.CompanionService
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import com.gtfostudios.papzmobile.ui.zinc.ZincCircleIconButton
import com.gtfostudios.papzmobile.ui.zinc.ZincCodeFamily
import com.gtfostudios.papzmobile.ui.zinc.ZincColors
import com.gtfostudios.papzmobile.ui.zinc.ZincGroupedCard
import com.gtfostudios.papzmobile.ui.zinc.ZincInsetDivider
import com.gtfostudios.papzmobile.ui.zinc.ZincQrPairCard
import com.gtfostudios.papzmobile.ui.zinc.ZincRow
import com.gtfostudios.papzmobile.ui.zinc.ZincStatusDot
import com.gtfostudios.papzmobile.ui.zinc.withTabularNumbers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Mobile Dark Zinc Dev Target Companion screen (Screen 3):
 * Pitch-black OLED canvas, grouped Listener Status card, exact centered QR Pair Controller card,
 * and grouped Firewall CIDRs / Paired hosts drill-down rows opening clean Zinc sheets.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun DevTargetConsole(
    activity: FragmentActivity,
    ui: CompanionUiState,
    onOpenSettings: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ZincColors.Canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        // 1. Minimal OLED Top Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Papz",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                        color = ZincColors.TextPrimary,
                    )
                    if (com.gtfostudios.papzmobile.BuildConfig.UPDATER_ENABLED) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = ZincColors.Control,
                            border = BorderStroke(1.dp, ZincColors.BorderCard),
                        ) {
                            Text(
                                text = "Beta",
                                style = MaterialTheme.typography.labelSmall,
                                color = ZincColors.TextSecondary,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
                Text(
                    text = "Dev Target Mode",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
                )
            }
            // Adjacent 48dp touch wrappers house 38dp visual circles (5dp inset each side -> 10dp visual gap).
            Row(horizontalArrangement = Arrangement.spacedBy(0.dp)) {
                ZincCircleIconButton(
                    icon = Icons.Outlined.SwapHoriz,
                    contentDescription = "Switch to Controller Mode",
                    onClick = { CompanionState.setAppMode(context, AppMode.CONTROLLER) },
                    modifier = Modifier.testTag("btn_switch_controller"),
                )
                ZincCircleIconButton(
                    icon = Icons.Outlined.Settings,
                    contentDescription = "Settings",
                    onClick = onOpenSettings,
                    modifier = Modifier.testTag("btn_settings"),
                )
            }
        }

        // 2. Listener Status & Kill Switch Card
        ZincGroupedCard {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        val dotColor = when {
                            !ui.running -> ZincColors.TextMuted
                            ui.paused -> ZincColors.DestructiveText
                            else -> ZincColors.SuccessEmerald
                        }
                        ZincStatusDot(color = dotColor)
                        Text(
                            text = when {
                                !ui.running -> "Companion Stopped"
                                ui.paused -> "Paused (Kill Switch)"
                                else -> "Listening on"
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = ZincColors.TextSecondary,
                        )
                    }

                    val badgeText = when {
                        !ui.running -> "STOPPED"
                        ui.paused -> "PAUSED"
                        else -> "ACTIVE"
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = ZincColors.Control,
                        border = BorderStroke(1.dp, ZincColors.BorderCard),
                    ) {
                        Text(
                            text = badgeText,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = if (ui.paused) ZincColors.DestructiveText else ZincColors.TextPrimary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                }

                Text(
                    text = "${ui.wifiIp ?: "Wi-Fi"}:${CompanionServer.DEFAULT_PORT}",
                    style = MaterialTheme.typography.titleMedium,
                    fontFamily = ZincCodeFamily,
                    fontWeight = FontWeight.SemiBold,
                    color = ZincColors.TextPrimary,
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    ZincMonoPill("TLS ${ui.tlsFingerprint.take(10).ifEmpty { "-" }}")
                    ZincMonoPill("ADB ${ui.adbConnectPort?.toString() ?: "waiting"}")
                }

                ui.serviceError?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = ZincColors.DestructiveText,
                    )
                }

                if (ui.running) {
                    Button(
                        onClick = { CompanionState.setPaused(!ui.paused) },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (ui.paused) ZincColors.PrimaryBlue else ZincColors.DestructiveRed,
                            contentColor = ZincColors.OnDestructive,
                        ),
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("btn_kill_switch"),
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
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
                        ),
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("btn_start_service"),
                    ) {
                        Text("Start Service", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // 3. On-Device Pending Requests (clean blue-bordered Zinc card)
        for (req in openRequests) {
            ZincGroupedCard(borderColor = ZincColors.BorderHighlight) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(Icons.Outlined.Fingerprint, contentDescription = null, tint = ZincColors.AccentBlue, modifier = Modifier.size(18.dp))
                            Text("Pending approval", color = ZincColors.AccentBlue, fontWeight = FontWeight.Medium)
                        }
                        Text(
                            text = "${req.scope.uppercase()} · ${req.ttlSecs / 60}m",
                            style = MaterialTheme.typography.labelSmall.withTabularNumbers(),
                            color = ZincColors.TextMuted,
                        )
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("${req.hostName} (${req.peerIp})", fontWeight = FontWeight.SemiBold, color = ZincColors.TextPrimary)
                        Text("\"${req.reason}\"", style = MaterialTheme.typography.bodySmall, color = ZincColors.TextMuted)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { approveLeaseOnDevice(activity, ui.deviceId, req, req.ttlSecs) },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = ZincColors.PrimaryBlue,
                                contentColor = ZincColors.OnPrimary,
                            ),
                            modifier = Modifier.weight(1f).height(48.dp).testTag("btn_approve_lease"),
                        ) {
                            Text("Approve ${req.ttlSecs / 60}m", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = { CompanionState.denyLeaseRequest(req.requestId) },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, ZincColors.BorderCard),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = ZincColors.ButtonNeutral,
                                contentColor = ZincColors.TextPrimary,
                            ),
                            modifier = Modifier.height(48.dp).testTag("btn_deny_lease"),
                        ) {
                            Text("Deny", maxLines = 1, softWrap = false)
                        }
                    }
                }
            }
        }

        // 4. Exact Beloved QR Pair Controller Card (ZincQrPairCard)
        val active = ui.isPairingActive(nowMs)
        val secsLeft = if (active) ((ui.pairingExpiresAtMs - nowMs) / 1000L).coerceAtLeast(0L) else 0L
        val codeSpaced = if (active && ui.pairingCode != null) ui.pairingCode.chunked(3).joinToString("  ") else null
        val hostAddr = ui.wifiIp ?: "<phone-ip>"
        val cliCmd = if (ui.pairingCode != null) "papz-mobile pair-app ${ui.pairingCode} --host $hostAddr" else ""
        val pairUri = if (active && ui.pairingCode != null && ui.wifiIp != null) {
            PairDeepLink(
                hostIp = ui.wifiIp,
                port = CompanionServer.DEFAULT_PORT,
                code = ui.pairingCode,
                fpPrefix = ui.tlsFingerprint.take(16),
            ).toUriString()
        } else {
            null
        }
        val qrBitmap = remember(pairUri) { pairUri?.let { QrCodeRenderer.render(it, 480) } }

        ZincQrPairCard(
            title = "Pair Controller",
            statusRight = if (active) "${secsLeft}s · TLS-Pinned" else "TLS-Pinned",
            statusHighlight = active,
            qrBitmap = qrBitmap,
            codeSpaced = codeSpaced,
            onGenerate = {
                if (!ui.running) CompanionService.start(context)
                CompanionState.openPairingWindow(120L)
            },
            onCopyCli = { copyToClipboard(context, cliCmd, "CLI command") },
            onCopyLink = { pairUri?.let { copyToClipboard(context, it, "pairing link") } },
            onCancel = { CompanionState.cancelPairingWindow() },
            canCopyLink = pairUri != null,
        )

        // 5. Grouped Bottom Drill-Down Card (Firewall CIDRs / Paired hosts)
        ZincGroupedCard {
            ZincRow(
                title = "Firewall CIDRs",
                trailingText = ui.allowedCidrs.size.toString(),
                trailingTabular = true,
                showChevron = true,
                modifier = Modifier.testTag("row_firewall_cidrs"),
                onClick = { showFirewallSheet = true },
            )
            ZincInsetDivider()
            ZincRow(
                title = "Paired hosts",
                trailingText = ui.pairedHosts.size.toString(),
                trailingTabular = true,
                showChevron = true,
                modifier = Modifier.testTag("row_paired_hosts"),
                onClick = { showHostsSheet = true },
            )
        }
    }

    // Firewall Bottom Sheet
    if (showFirewallSheet) {
        ModalBottomSheet(
            onDismissRequest = { showFirewallSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = ZincColors.Card,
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
                    color = ZincColors.TextPrimary,
                )
                Text(
                    text = "Enforced at socket accept() before TLS handshake on port ${CompanionServer.DEFAULT_PORT}.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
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
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = ZincCodeFamily,
                                )
                            },
                            colors = AssistChipDefaults.assistChipColors(
                                containerColor = ZincColors.Control,
                                labelColor = ZincColors.TextPrimary,
                            ),
                            border = BorderStroke(1.dp, ZincColors.BorderCard),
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
                        modifier = Modifier.weight(1f).testTag("input_cidr"),
                    )
                    Button(
                        onClick = {
                            val candidate = cidrInput
                            scope.launch {
                                val validated = PapzRustBridge.validateCidrWithFallback(candidate)
                                if (!validated.valid) {
                                    cidrError = "Invalid IP or CIDR"
                                } else if (!validated.isPrivateOrLocal) {
                                    pendingPublicCidr = validated.normalized
                                } else {
                                    CompanionState.addValidatedCidr(validated.normalized)
                                    cidrInput = ""
                                }
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
                        ),
                        modifier = Modifier.height(52.dp).testTag("btn_cidr_add"),
                    ) {
                        Text("Add", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }
                cidrError?.let { Text(it, color = ZincColors.DestructiveText, style = MaterialTheme.typography.labelSmall) }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    ui.wifiIp?.let { ip ->
                        Ipv4Cidr.subnet24ForIp(ip)?.let { lan ->
                            OutlinedButton(
                                onClick = { CompanionState.addAllowedCidr(lan) },
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, ZincColors.BorderCard),
                            ) {
                                Text("Allow $lan", color = ZincColors.TextPrimary)
                            }
                        }
                    }
                    ui.lastSeenPeerIp?.takeIf { it != "127.0.0.1" }?.let { peer ->
                        OutlinedButton(
                            onClick = { CompanionState.lockToOnlyIp(peer) },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, ZincColors.BorderCard),
                        ) {
                            Text("Lock to $peer", color = ZincColors.TextPrimary)
                        }
                    }
                }
                if (ui.blockedIps.isNotEmpty()) {
                    ZincInsetDivider()
                    Text(
                        text = "Recently blocked peers (tap to allow /32):",
                        style = MaterialTheme.typography.labelSmall,
                        color = ZincColors.DestructiveText,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (ip in ui.blockedIps) {
                            AssistChip(
                                onClick = { CompanionState.addAllowedCidr("$ip/32") },
                                label = {
                                    Text(
                                        text = "+ Allow $ip",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontFamily = ZincCodeFamily,
                                    )
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    // Hosts & Approvers Bottom Sheet
    if (showHostsSheet) {
        ModalBottomSheet(
            onDismissRequest = { showHostsSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = ZincColors.Card,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Paired Hosts & Approvers",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = ZincColors.TextPrimary,
                )
                if (ui.pairedHosts.isEmpty()) {
                    Text("No paired hosts yet.", style = MaterialTheme.typography.bodySmall, color = ZincColors.TextMuted)
                } else {
                    for (h in ui.pairedHosts) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(h.hostName, fontWeight = FontWeight.Medium, color = ZincColors.TextPrimary)
                                Text(
                                    text = "${h.peerIp} · ${h.hostId}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = ZincCodeFamily,
                                    color = ZincColors.TextMuted,
                                )
                            }
                            TextButton(onClick = { CompanionState.revokeHost(h.hostId) }) {
                                Text("Revoke", color = ZincColors.DestructiveText)
                            }
                        }
                    }
                }
                if (ui.trustedApprovers.isNotEmpty()) {
                    ZincInsetDivider()
                    Text(
                        text = "Trusted Approvers (${ui.trustedApprovers.size})",
                        style = MaterialTheme.typography.labelMedium,
                        color = ZincColors.TextMuted,
                    )
                    for (a in ui.trustedApprovers) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(a.approverName, fontWeight = FontWeight.Medium, color = ZincColors.TextPrimary)
                                Text(
                                    text = a.approverId,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = ZincCodeFamily,
                                    color = ZincColors.SuccessEmerald,
                                )
                            }
                            if (a.approverId != ui.approverId) {
                                TextButton(onClick = { CompanionState.revokeApprover(a.approverId) }) {
                                    Text("Revoke", color = ZincColors.DestructiveText)
                                }
                            }
                        }
                    }
                }
                ZincInsetDivider()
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
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
                        ),
                        modifier = Modifier.height(52.dp),
                    ) {
                        Text("Save", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (ui.running) {
                    OutlinedButton(
                        onClick = {
                            CompanionService.stop(context)
                            showHostsSheet = false
                        },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, ZincColors.BorderCard),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Stop Companion Service", color = ZincColors.DestructiveText)
                    }
                }
            }
        }
    }

    pendingPublicCidr?.let { cidr ->
        AlertDialog(
            onDismissRequest = { pendingPublicCidr = null },
            containerColor = ZincColors.Card,
            title = { Text("Warning: Public IP Range", color = ZincColors.DestructiveText) },
            text = {
                Text(
                    "$cidr is NOT a private local network (RFC-1918) range. Allowing public IPs can expose your dev phone outside your LAN. Are you sure you want to add it?",
                    color = ZincColors.TextPrimary,
                )
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.DestructiveRed,
                        contentColor = ZincColors.OnDestructive,
                    ),
                    onClick = {
                        CompanionState.addValidatedCidr(cidr)
                        cidrInput = ""
                        pendingPublicCidr = null
                    },
                ) {
                    Text("Allow Anyway")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPublicCidr = null }) {
                    Text("Cancel", color = ZincColors.TextMuted)
                }
            },
        )
    }
}

@Composable
private fun ZincMonoPill(text: String) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = ZincColors.Control,
        border = BorderStroke(1.dp, ZincColors.BorderCard),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontFamily = ZincCodeFamily,
            color = ZincColors.TextSecondary,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
        )
    }
}
