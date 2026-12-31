package com.gtfostudios.papzmobile.ui

import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.LockClock
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.net.ControllerClient
import com.gtfostudios.papzmobile.net.RemoteTargetOverview
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private enum class ConsoleTab { OVERVIEW, FIREWALL, HOSTS }

/**
 * Option B — Security Console for Controller / Approver Mode (personal phone).
 * Flat slate-obsidian surfaces separated by 1dp hairlines (zero nested cards, zero brown/yellow),
 * top device selector dropdown, non-wrapping Kill Switch & Require Lease controls, inline
 * Overview / Firewall / Hosts segmented tabs, and a ModalBottomSheet for QR / code pairing.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ControllerConsole(
    activity: FragmentActivity,
    ui: CompanionUiState,
    showPairSheet: Boolean,
    onDismissPairSheet: () -> Unit,
    onOpenPairSheet: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedDeviceId by remember(ui.managedTargets) {
        mutableStateOf(ui.managedTargets.firstOrNull()?.deviceId ?: "")
    }
    val activeTarget: ManagedTargetRecord? =
        ui.managedTargets.find { it.deviceId == selectedDeviceId } ?: ui.managedTargets.firstOrNull()

    var selectedTab by remember { mutableStateOf(ConsoleTab.OVERVIEW) }
    var deviceMenuOpen by remember { mutableStateOf(false) }

    val overviews = remember { mutableStateMapOf<String, RemoteTargetOverview>() }
    val errors = remember { mutableStateMapOf<String, String>() }
    var remoteCidrDraft by remember(activeTarget?.deviceId) { mutableStateOf("") }

    // Pairing sheet state (auto-populated when scanning a papz-mobile://pair QR code).
    var targetIp by remember { mutableStateOf("") }
    var targetPort by remember { mutableIntStateOf(CompanionServer.DEFAULT_PORT) }
    var pairCode by remember { mutableStateOf("") }
    var expectedFpPrefix by remember { mutableStateOf("") }
    var pairStatus by remember { mutableStateOf<String?>(null) }
    var pairingBusy by remember { mutableStateOf(false) }

    suspend fun refreshAllTargets() {
        for (t in ui.managedTargets) {
            ControllerClient.fetchOverview(t)
                .onSuccess { ov ->
                    overviews[t.deviceId] = ov
                    errors.remove(t.deviceId)
                }
                .onFailure { err ->
                    errors[t.deviceId] = err.message ?: "unreachable"
                }
        }
    }

    LaunchedEffect(ui.pendingPairLink) {
        val link = CompanionState.consumePendingPairLink()
        if (link != null) {
            targetIp = link.hostIp
            targetPort = link.port
            pairCode = link.code
            expectedFpPrefix = link.fpPrefix
            pairStatus = "Loaded QR pairing link for ${link.hostIp}:${link.port}"
            onOpenPairSheet()
        }
    }

    LaunchedEffect(ui.managedTargets) {
        while (true) {
            if (ui.managedTargets.isNotEmpty()) {
                refreshAllTargets()
            }
            delay(3500)
        }
    }

    if (activeTarget == null) {
        // Clean flat empty state
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.VerifiedUser,
                    contentDescription = null,
                    tint = PapzColors.SuccessEmerald,
                    modifier = Modifier.size(20.dp),
                )
                Text(
                    text = "Safe for Personal Phone",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = PapzColors.TextPrimary,
                )
            }
            Text(
                text = "Port 8466 is closed. Scan a Dev Target's QR code with your camera, paste a pairing link, or tap Pair below to manage and biometrically approve AI sessions.",
                style = MaterialTheme.typography.bodyMedium,
                color = PapzColors.TextMuted,
            )
            val keyBadge = if (ui.biometricBound) "Hardware Biometric ECDSA P-256" else "Dev Unlocked ECDSA P-256"
            Text(
                text = "Approver ${ui.approverId.ifEmpty { "-" }} · $keyBadge",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = PapzColors.TextMuted,
            )
            Button(
                onClick = onOpenPairSheet,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = PapzColors.PrimaryCyan,
                    contentColor = PapzColors.OnPrimaryDark,
                ),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Icon(Icons.Outlined.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Pair a Dev Target Phone", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
            }
        }
    } else {
        val ov = overviews[activeTarget.deviceId]
        val err = errors[activeTarget.deviceId]

        // 1. Device Switcher Pill Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box {
                Surface(
                    onClick = { deviceMenuOpen = true },
                    shape = RoundedCornerShape(999.dp),
                    color = PapzColors.SurfaceHigh,
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        val dotColor = when {
                            err != null -> PapzColors.TextMuted
                            ov?.paused == true -> PapzColors.DangerSoft
                            ov != null -> PapzColors.SuccessEmerald
                            else -> PapzColors.PrimaryCyan
                        }
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(dotColor),
                        )
                        Text(
                            text = ov?.deviceName ?: activeTarget.deviceName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = PapzColors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Icon(
                            imageVector = Icons.Outlined.ExpandMore,
                            contentDescription = "Select device",
                            tint = PapzColors.TextMuted,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }

                DropdownMenu(
                    expanded = deviceMenuOpen,
                    onDismissRequest = { deviceMenuOpen = false },
                    containerColor = PapzColors.SurfaceLow,
                ) {
                    for (t in ui.managedTargets) {
                        DropdownMenuItem(
                            text = {
                                Column {
                                    Text(
                                        text = overviews[t.deviceId]?.deviceName ?: t.deviceName,
                                        color = if (t.deviceId == activeTarget.deviceId) PapzColors.PrimaryCyan else PapzColors.TextPrimary,
                                        fontWeight = if (t.deviceId == activeTarget.deviceId) FontWeight.Bold else FontWeight.Normal,
                                    )
                                    Text(
                                        text = "${t.hostIp}:${t.port}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = PapzColors.TextMuted,
                                    )
                                }
                            },
                            onClick = {
                                selectedDeviceId = t.deviceId
                                deviceMenuOpen = false
                            },
                        )
                    }
                    HorizontalDivider(color = PapzColors.Hairline)
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Refresh, contentDescription = null, tint = PapzColors.PrimaryCyan) },
                        text = { Text("Refresh status", color = PapzColors.TextPrimary) },
                        onClick = {
                            deviceMenuOpen = false
                            scope.launch { refreshAllTargets() }
                        },
                    )
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.DeleteOutline, contentDescription = null, tint = PapzColors.DangerSoft) },
                        text = { Text("Remove ${ov?.deviceName ?: activeTarget.deviceName}", color = PapzColors.DangerSoft) },
                        onClick = {
                            deviceMenuOpen = false
                            CompanionState.removeManagedTarget(activeTarget.deviceId)
                        },
                    )
                }
            }

            // Status Badge
            val (badgeText, badgeBg, badgeFg) = when {
                err != null -> Triple("OFFLINE", PapzColors.SurfaceHigh, PapzColors.TextMuted)
                ov?.paused == true -> Triple("PAUSED", PapzColors.DangerContainer, PapzColors.OnDangerContainer)
                ov != null -> Triple("ACTIVE", PapzColors.SuccessContainer, PapzColors.OnSuccessContainer)
                else -> Triple("SYNCING", PapzColors.SurfaceHigh, PapzColors.PrimaryCyan)
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(badgeBg)
                    .padding(horizontal = 10.dp, vertical = 5.dp),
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

        HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)

        // 2. Flat Telemetry Grid (2 balanced rows — zero collision on narrow phones) + Master Controls
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                TelemetryCell(
                    label = "Endpoint",
                    value = "${activeTarget.hostIp}:${activeTarget.port}",
                    modifier = Modifier.weight(1.3f),
                )
                TelemetryCell(
                    label = "TLS Pin",
                    value = activeTarget.pinnedCertSha256.take(12),
                    modifier = Modifier.weight(1f),
                )
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                TelemetryCell(
                    label = "Wireless ADB",
                    value = ov?.adbConnectPort?.toString() ?: if (err != null) "offline" else "waiting",
                    modifier = Modifier.weight(1.3f),
                )
                TelemetryCell(
                    label = "Lease Gate",
                    value = when {
                        ov == null -> "-"
                        ov.requireLease -> "REQUIRED"
                        else -> "OFF"
                    },
                    valueColor = if (ov?.requireLease == true) PapzColors.PrimaryCyan else PapzColors.TextPrimary,
                    modifier = Modifier.weight(1f),
                )
            }

            if (err != null) {
                Text(
                    text = "Unreachable: $err",
                    style = MaterialTheme.typography.bodySmall,
                    color = PapzColors.DangerSoft,
                )
            }

            // Master Non-Wrapping Action Row
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                val isPaused = ov?.paused == true
                Button(
                    enabled = ov != null,
                    onClick = {
                        sendRemoteAdminWithApproval(
                            activity = activity,
                            target = activeTarget,
                            action = if (isPaused) "resume" else "pause",
                            arg = "",
                            onDone = { scope.launch { refreshAllTargets() } },
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isPaused) PapzColors.SuccessContainer else PapzColors.DangerContainer,
                        contentColor = if (isPaused) PapzColors.OnSuccessContainer else PapzColors.OnDangerContainer,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                    modifier = Modifier.weight(1f).height(48.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.PowerSettingsNew,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (isPaused) "Resume AI" else "Kill Switch",
                        maxLines = 1,
                        softWrap = false,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp,
                    )
                }

                val leaseRequired = ov?.requireLease == true
                OutlinedButton(
                    enabled = ov != null,
                    onClick = {
                        sendRemoteAdminWithApproval(
                            activity = activity,
                            target = activeTarget,
                            action = "set_require_lease",
                            arg = (!leaseRequired).toString(),
                            onDone = { scope.launch { refreshAllTargets() } },
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(
                        1.dp,
                        if (leaseRequired) PapzColors.PrimaryCyan else PapzColors.OutlineStrong,
                    ),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (leaseRequired) PapzColors.SecondaryContainer else PapzColors.SurfaceHigh,
                        contentColor = if (leaseRequired) PapzColors.OnSecondaryContainer else PapzColors.TextPrimary,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                    modifier = Modifier.weight(1f).height(48.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.LockClock,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (leaseRequired) "Unlock Gate" else "Require Lease",
                        maxLines = 1,
                        softWrap = false,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp,
                    )
                }
            }
        }

        HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)

        // 3. Inline Segmented Tabs (Overview | Firewall (N) | Hosts (N))
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            val fwCount = ov?.allowedCidrs?.size ?: 0
            val hostsCount = ov?.pairedHosts?.size ?: ov?.pairedHostsCount ?: 0

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(999.dp))
                    .background(PapzColors.SurfaceLow)
                    .border(1.dp, PapzColors.Hairline, RoundedCornerShape(999.dp))
                    .padding(4.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                SegmentedPillTab(
                    label = "Overview",
                    selected = selectedTab == ConsoleTab.OVERVIEW,
                    onClick = { selectedTab = ConsoleTab.OVERVIEW },
                    modifier = Modifier.weight(1f),
                )
                SegmentedPillTab(
                    label = "Firewall ($fwCount)",
                    selected = selectedTab == ConsoleTab.FIREWALL,
                    onClick = { selectedTab = ConsoleTab.FIREWALL },
                    modifier = Modifier.weight(1f),
                )
                SegmentedPillTab(
                    label = "Hosts ($hostsCount)",
                    selected = selectedTab == ConsoleTab.HOSTS,
                    onClick = { selectedTab = ConsoleTab.HOSTS },
                    modifier = Modifier.weight(1f),
                )
            }

            when (selectedTab) {
                ConsoleTab.OVERVIEW -> {
                    val pending = ov?.pendingRequests.orEmpty()
                    if (pending.isNotEmpty()) {
                        for (req in pending) {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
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
                                        text = req.hostName,
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = PapzColors.TextPrimary,
                                    )
                                    Text(
                                        text = "\"${req.reason}\"",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = PapzColors.TextMuted,
                                    )
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Button(
                                        onClick = {
                                            approveRemoteLeaseWithBiometric(
                                                activity = activity,
                                                target = activeTarget,
                                                req = req,
                                                ttlSecs = req.ttlSecs,
                                                onDone = { scope.launch { refreshAllTargets() } },
                                            )
                                        },
                                        shape = RoundedCornerShape(12.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = PapzColors.PrimaryCyan,
                                            contentColor = PapzColors.OnPrimaryDark,
                                        ),
                                        modifier = Modifier.weight(1f).height(46.dp),
                                    ) {
                                        Icon(Icons.Outlined.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Approve (Biometric)", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            sendRemoteAdminWithApproval(
                                                activity = activity,
                                                target = activeTarget,
                                                action = "deny_request",
                                                arg = req.requestId,
                                                onDone = { scope.launch { refreshAllTargets() } },
                                            )
                                        },
                                        shape = RoundedCornerShape(12.dp),
                                        border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                                        colors = ButtonDefaults.outlinedButtonColors(
                                            containerColor = PapzColors.SurfaceHigh,
                                            contentColor = PapzColors.DangerSoft,
                                        ),
                                        modifier = Modifier.height(46.dp),
                                    ) {
                                        Text("Deny", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                            HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)
                        }
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.VerifiedUser,
                                    contentDescription = null,
                                    tint = PapzColors.SuccessEmerald,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "No pending AI access requests",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = PapzColors.TextPrimary,
                                )
                            }
                            val keyBadge = if (ui.biometricBound) "Hardware Biometric ECDSA P-256" else "Dev Unlocked ECDSA P-256"
                            Text(
                                text = "Approver ${ui.approverId.ifEmpty { "-" }} · $keyBadge · Active leases: ${ov?.activeLeasesCount ?: 0}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = PapzColors.TextMuted,
                            )
                        }
                    }
                }

                ConsoleTab.FIREWALL -> {
                    val cidrs = ov?.allowedCidrs.orEmpty()
                    if (cidrs.isEmpty()) {
                        Text(
                            text = if (ov == null) "Waiting for device status..." else "No CIDRs reported.",
                            style = MaterialTheme.typography.bodySmall,
                            color = PapzColors.TextMuted,
                        )
                    } else {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            for (cidr in cidrs) {
                                val isUsb = cidr == "127.0.0.1/32"
                                AssistChip(
                                    onClick = {
                                        if (!isUsb) {
                                            sendRemoteAdminWithApproval(
                                                activity = activity,
                                                target = activeTarget,
                                                action = "remove_cidr",
                                                arg = cidr,
                                                onDone = { scope.launch { refreshAllTargets() } },
                                            )
                                        }
                                    },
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
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = remoteCidrDraft,
                            onValueChange = { remoteCidrDraft = it },
                            label = { Text("Add IP or CIDR") },
                            placeholder = { Text("192.168.1.0/24") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        Button(
                            enabled = ov != null && remoteCidrDraft.isNotBlank(),
                            onClick = {
                                val parsed = Ipv4Cidr.parse(remoteCidrDraft)
                                if (parsed == null) {
                                    Toast.makeText(context, "Invalid IPv4/CIDR", Toast.LENGTH_SHORT).show()
                                } else {
                                    sendRemoteAdminWithApproval(
                                        activity = activity,
                                        target = activeTarget,
                                        action = "add_cidr",
                                        arg = parsed.canonical,
                                        onDone = {
                                            remoteCidrDraft = ""
                                            scope.launch { refreshAllTargets() }
                                        },
                                    )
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
                }

                ConsoleTab.HOSTS -> {
                    val hosts = ov?.pairedHosts.orEmpty()
                    if (hosts.isEmpty()) {
                        Text(
                            text = if (ov == null) "Waiting for device status..." else "No paired hosts reported.",
                            style = MaterialTheme.typography.bodySmall,
                            color = PapzColors.TextMuted,
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            for ((idx, h) in hosts.withIndex()) {
                                if (idx > 0) HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = h.hostName,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            color = PapzColors.TextPrimary,
                                        )
                                        Text(
                                            text = "${h.peerIp} · ${h.hostId}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = PapzColors.TextMuted,
                                        )
                                    }
                                    TextButton(
                                        onClick = {
                                            sendRemoteAdminWithApproval(
                                                activity = activity,
                                                target = activeTarget,
                                                action = "revoke_host",
                                                arg = h.hostId,
                                                onDone = { scope.launch { refreshAllTargets() } },
                                            )
                                        },
                                    ) {
                                        Text("Revoke", color = PapzColors.DangerSoft, maxLines = 1, softWrap = false)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Pair Dev Target Bottom Sheet (triggered by top-right Pair pill or QR deep link)
    if (showPairSheet) {
        ModalBottomSheet(
            onDismissRequest = onDismissPairSheet,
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
                    text = "Pair Dev Target Phone",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = PapzColors.TextPrimary,
                )
                Text(
                    text = "Point your Camera at the Dev Target's QR code, paste its pairing link, or enter its LAN IP and 6-digit code below.",
                    style = MaterialTheme.typography.bodySmall,
                    color = PapzColors.TextMuted,
                )
                OutlinedTextField(
                    value = targetIp,
                    onValueChange = {
                        targetIp = it
                        expectedFpPrefix = ""
                    },
                    label = { Text("Dev Phone IP") },
                    placeholder = { Text("192.168.1.50") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = pairCode,
                    onValueChange = { pairCode = it.filter { ch -> ch.isDigit() }.take(6) },
                    label = { Text("6-Digit Code") },
                    placeholder = { Text("482910") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (expectedFpPrefix.isNotBlank()) {
                    Text(
                        text = "QR TLS Pin Lock: $expectedFpPrefix...",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = PapzColors.SuccessEmerald,
                    )
                }
                pairStatus?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (it.startsWith("Pairing failed")) PapzColors.DangerSoft else PapzColors.PrimaryCyan,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Button(
                        enabled = !pairingBusy && targetIp.isNotBlank() && pairCode.length == 6,
                        onClick = {
                            pairingBusy = true
                            pairStatus = null
                            scope.launch {
                                val identity = ApproverCrypto.loadOrCreateIdentity(context)
                                val name = "${Build.MODEL} (Controller)"
                                ControllerClient.pairAsApprover(
                                    hostIp = targetIp.trim(),
                                    port = targetPort,
                                    code = pairCode.trim(),
                                    approverId = identity.approverId,
                                    approverName = name,
                                    pubkeySpkiB64 = identity.pubkeySpkiB64,
                                    expectedCertSha256Prefix = expectedFpPrefix.ifBlank { null },
                                ).onSuccess { rec ->
                                    CompanionState.upsertManagedTarget(rec)
                                    selectedDeviceId = rec.deviceId
                                    pairCode = ""
                                    expectedFpPrefix = ""
                                    targetPort = CompanionServer.DEFAULT_PORT
                                    pairStatus = "Paired with ${rec.deviceName} (pin ${rec.pinnedCertSha256.take(12)})"
                                    refreshAllTargets()
                                    onDismissPairSheet()
                                }.onFailure { err ->
                                    pairStatus = "Pairing failed: ${err.message}"
                                }
                                pairingBusy = false
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PapzColors.PrimaryCyan,
                            contentColor = PapzColors.OnPrimaryDark,
                        ),
                        modifier = Modifier.weight(1f).height(48.dp),
                    ) {
                        Text(
                            text = if (pairingBusy) "Pairing..." else "Pair Dev Target",
                            maxLines = 1,
                            softWrap = false,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                            val parsed = PairDeepLink.parse(clip)
                            if (parsed != null) {
                                targetIp = parsed.hostIp
                                targetPort = parsed.port
                                pairCode = parsed.code
                                expectedFpPrefix = parsed.fpPrefix
                                pairStatus = "Loaded link for ${parsed.hostIp}:${parsed.port}"
                            } else {
                                pairStatus = "Clipboard does not contain a papz-mobile://pair link"
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                        modifier = Modifier.height(48.dp),
                    ) {
                        Icon(Icons.Outlined.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Paste Link", maxLines = 1, softWrap = false, color = PapzColors.TextPrimary)
                    }
                }
            }
        }
    }
}

@Composable
private fun TelemetryCell(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    valueColor: androidx.compose.ui.graphics.Color = PapzColors.TextPrimary,
) {
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = PapzColors.TextMuted,
            maxLines = 1,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun SegmentedPillTab(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (selected) PapzColors.SecondaryContainer else androidx.compose.ui.graphics.Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 9.dp, horizontal = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) PapzColors.OnSecondaryContainer else PapzColors.TextMuted,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
