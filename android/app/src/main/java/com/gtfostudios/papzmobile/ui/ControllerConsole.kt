package com.gtfostudios.papzmobile.ui

import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.net.ControllerClient
import com.gtfostudios.papzmobile.net.RemoteTargetOverview
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import com.gtfostudios.papzmobile.service.PendingLeaseRequest
import com.gtfostudios.papzmobile.ui.zinc.ZincCircleIconButton
import com.gtfostudios.papzmobile.ui.zinc.ZincColors
import com.gtfostudios.papzmobile.ui.zinc.ZincGroupedCard
import com.gtfostudios.papzmobile.ui.zinc.ZincInsetDivider
import com.gtfostudios.papzmobile.ui.zinc.ZincRow
import com.gtfostudios.papzmobile.ui.zinc.ZincSectionHeader
import com.gtfostudios.papzmobile.ui.zinc.ZincStatusDot
import com.gtfostudios.papzmobile.ui.zinc.ZincToggleRow
import com.gtfostudios.papzmobile.ui.zinc.ZincValueRow
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Mobile Dark Zinc Controller screens:
 * - Screen 1: Controller Home (Pending biometric approvals, Connected phones grouped card,
 *   and quick Kill Switch / Require Lease controls for the active phone)
 * - Screen 2: Device Detail (Access & Safety, Connection, Firewall CIDRs, Paired hosts)
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ControllerConsole(
    activity: FragmentActivity,
    ui: CompanionUiState,
    onOpenSettings: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var activeDetailId by remember { mutableStateOf<String?>(null) }
    var selectedHomeId by remember(ui.managedTargets) {
        mutableStateOf(ui.managedTargets.firstOrNull()?.deviceId ?: "")
    }
    var showPairSheet by remember { mutableStateOf(false) }

    val overviews = remember { mutableStateMapOf<String, RemoteTargetOverview>() }
    val errors = remember { mutableStateMapOf<String, String>() }

    // Pair sheet fields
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
            showPairSheet = true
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

    val detailTarget = activeDetailId?.let { id -> ui.managedTargets.find { it.deviceId == id } }

    if (detailTarget != null) {
        DeviceDetailScreen(
            activity = activity,
            target = detailTarget,
            overview = overviews[detailTarget.deviceId],
            error = errors[detailTarget.deviceId],
            onBack = { activeDetailId = null },
            onRefresh = { scope.launch { refreshAllTargets() } },
        )
    } else {
        ControllerHomeScreen(
            activity = activity,
            ui = ui,
            selectedDeviceId = selectedHomeId,
            overviews = overviews,
            errors = errors,
            onSelectDevice = { id ->
                selectedHomeId = id
                activeDetailId = id
            },
            onOpenPair = { showPairSheet = true },
            onOpenSettings = onOpenSettings,
            onRefresh = { scope.launch { refreshAllTargets() } },
        )
    }

    if (showPairSheet) {
        ModalBottomSheet(
            onDismissRequest = { showPairSheet = false },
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
                    text = "Pair Dev Target Phone",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = ZincColors.TextPrimary,
                )
                Text(
                    text = "Scan the Dev Target QR code with your Camera, paste its pairing link, or enter its LAN IP and 6-digit code below.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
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
                        color = ZincColors.SuccessEmerald,
                    )
                }
                pairStatus?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (it.startsWith("Pairing failed")) ZincColors.DestructiveText else ZincColors.AccentBlue,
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
                                    selectedHomeId = rec.deviceId
                                    pairCode = ""
                                    expectedFpPrefix = ""
                                    targetPort = CompanionServer.DEFAULT_PORT
                                    pairStatus = "Paired with ${rec.deviceName}"
                                    refreshAllTargets()
                                    showPairSheet = false
                                }.onFailure { err ->
                                    pairStatus = "Pairing failed: ${err.message}"
                                }
                                pairingBusy = false
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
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
                        border = BorderStroke(1.dp, ZincColors.BorderCard),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = ZincColors.ButtonNeutral,
                            contentColor = ZincColors.TextPrimary,
                        ),
                        modifier = Modifier.height(48.dp),
                    ) {
                        Icon(Icons.Outlined.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Paste Link", maxLines = 1, softWrap = false)
                    }
                }
            }
        }
    }
}

@Composable
private fun ControllerHomeScreen(
    activity: FragmentActivity,
    ui: CompanionUiState,
    selectedDeviceId: String,
    overviews: Map<String, RemoteTargetOverview>,
    errors: Map<String, String>,
    onSelectDevice: (String) -> Unit,
    onOpenPair: () -> Unit,
    onOpenSettings: () -> Unit,
    onRefresh: () -> Unit,
) {
    val activeTarget = ui.managedTargets.find { it.deviceId == selectedDeviceId }
        ?: ui.managedTargets.firstOrNull()
    val activeOverview = activeTarget?.let { overviews[it.deviceId] }

    // Aggregate all pending biometric requests across paired Dev Targets
    val pendingPairs: List<Pair<ManagedTargetRecord, PendingLeaseRequest>> = ui.managedTargets.flatMap { t ->
        overviews[t.deviceId]?.pendingRequests.orEmpty().map { req -> t to req }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ZincColors.Canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        // 1. Minimal OLED Top Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Papz Mobile",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = ZincColors.TextPrimary,
                    )
                    if (BuildConfig.UPDATER_ENABLED) {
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
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    ZincStatusDot(color = ZincColors.SuccessEmerald)
                    Text(
                        text = "Controller · Inbound OFF",
                        style = MaterialTheme.typography.bodySmall,
                        color = ZincColors.TextMuted,
                    )
                }
            }

            ZincCircleIconButton(
                icon = Icons.Outlined.Settings,
                contentDescription = "Settings",
                onClick = onOpenSettings,
            )
        }

        // 2. Pending Biometric AI Requests (clean Zinc card with crisp blue accent border — zero brown/yellow!)
        for ((target, req) in pendingPairs) {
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
                            Icon(
                                imageVector = Icons.Outlined.Fingerprint,
                                contentDescription = null,
                                tint = ZincColors.AccentBlue,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "Pending approval",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Medium,
                                color = ZincColors.AccentBlue,
                            )
                        }
                        Text(
                            text = "${req.scope.uppercase()} · ${req.ttlSecs / 60}m",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = ZincColors.TextMuted,
                        )
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = req.hostName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = ZincColors.TextPrimary,
                        )
                        Text(
                            text = "\"${req.reason}\" · ${target.deviceName}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = ZincColors.TextMuted,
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
                                    target = target,
                                    req = req,
                                    ttlSecs = req.ttlSecs,
                                    onDone = onRefresh,
                                )
                            },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = ZincColors.PrimaryBlue,
                                contentColor = ZincColors.OnPrimary,
                            ),
                            modifier = Modifier.weight(1f).height(46.dp),
                        ) {
                            Text("Approve (Biometric)", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = {
                                sendRemoteAdminWithApproval(
                                    activity = activity,
                                    target = target,
                                    action = "deny_request",
                                    arg = req.requestId,
                                    onDone = onRefresh,
                                )
                            },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, ZincColors.BorderCard),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = ZincColors.ButtonNeutral,
                                contentColor = ZincColors.TextPrimary,
                            ),
                            modifier = Modifier.height(46.dp),
                        ) {
                            Text("Deny", maxLines = 1, softWrap = false, fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }
        }

        // 3. Connected Phones Section Header + QR Pair Button
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(
                title = "Connected phones",
                trailing = {
                    ZincCircleIconButton(
                        icon = Icons.Outlined.QrCode2,
                        contentDescription = "Pair new dev phone",
                        onClick = onOpenPair,
                    )
                },
            )

            if (ui.managedTargets.isEmpty()) {
                ZincGroupedCard {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.VerifiedUser,
                                contentDescription = null,
                                tint = ZincColors.SuccessEmerald,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "Safe for personal phone",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = ZincColors.TextPrimary,
                            )
                        }
                        Text(
                            text = "Port 8466 stays closed. Scan a Dev Target QR code or tap Pair below to manage and biometrically approve AI sessions.",
                            style = MaterialTheme.typography.bodySmall,
                            color = ZincColors.TextMuted,
                        )
                        Button(
                            onClick = onOpenPair,
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = ZincColors.PrimaryBlue,
                                contentColor = ZincColors.OnPrimary,
                            ),
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                        ) {
                            Icon(Icons.Outlined.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Pair Dev Target", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            } else {
                ZincGroupedCard {
                    for ((idx, target) in ui.managedTargets.withIndex()) {
                        if (idx > 0) ZincInsetDivider()
                        val ov = overviews[target.deviceId]
                        val err = errors[target.deviceId]
                        var menuOpen by remember(target.deviceId) { mutableStateOf(false) }

                        val dotColor = when {
                            err != null -> ZincColors.TextMuted
                            ov?.paused == true -> ZincColors.TextMuted
                            ov != null -> ZincColors.SuccessEmerald
                            else -> ZincColors.AccentBlue
                        }
                        val sub = when {
                            err != null -> "Offline · ${target.hostIp}"
                            ov?.paused == true -> "Paused · Kill Switch active"
                            ov != null -> "Active · ADB ${ov.adbConnectPort ?: "-"} · ${target.hostIp}"
                            else -> "Connecting · ${target.hostIp}"
                        }

                        ZincRow(
                            title = ov?.deviceName ?: target.deviceName,
                            subtitle = sub,
                            leadingDotColor = dotColor,
                            onClick = { onSelectDevice(target.deviceId) },
                            trailingContent = {
                                Box {
                                    IconButton(
                                        onClick = { menuOpen = true },
                                        modifier = Modifier.size(34.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.MoreVert,
                                            contentDescription = "Device actions",
                                            tint = ZincColors.TextMuted,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    }
                                    DropdownMenu(
                                        expanded = menuOpen,
                                        onDismissRequest = { menuOpen = false },
                                        containerColor = ZincColors.Card,
                                    ) {
                                        DropdownMenuItem(
                                            leadingIcon = { Icon(Icons.Outlined.Refresh, contentDescription = null, tint = ZincColors.TextPrimary) },
                                            text = { Text("Refresh status", color = ZincColors.TextPrimary) },
                                            onClick = {
                                                menuOpen = false
                                                onRefresh()
                                            },
                                        )
                                        DropdownMenuItem(
                                            leadingIcon = { Icon(Icons.Outlined.DeleteOutline, contentDescription = null, tint = ZincColors.DestructiveText) },
                                            text = { Text("Remove phone", color = ZincColors.DestructiveText) },
                                            onClick = {
                                                menuOpen = false
                                                CompanionState.removeManagedTarget(target.deviceId)
                                            },
                                        )
                                    }
                                }
                            },
                        )
                    }
                }
            }
        }

        // 4. Quick Master Actions for the primary connected phone (never wraps!)
        if (activeTarget != null) {
            val isPaused = activeOverview?.paused == true
            val leaseRequired = activeOverview?.requireLease == true

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Button(
                    enabled = activeOverview != null,
                    onClick = {
                        sendRemoteAdminWithApproval(
                            activity = activity,
                            target = activeTarget,
                            action = if (isPaused) "resume" else "pause",
                            arg = "",
                            onDone = onRefresh,
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isPaused) ZincColors.PrimaryBlue else ZincColors.DestructiveRed,
                        contentColor = ZincColors.OnDestructive,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                    modifier = Modifier.weight(1f).height(48.dp),
                ) {
                    Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (isPaused) "Resume AI" else "Kill Switch",
                        maxLines = 1,
                        softWrap = false,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp,
                    )
                }

                OutlinedButton(
                    enabled = activeOverview != null,
                    onClick = {
                        sendRemoteAdminWithApproval(
                            activity = activity,
                            target = activeTarget,
                            action = "set_require_lease",
                            arg = (!leaseRequired).toString(),
                            onDone = onRefresh,
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(
                        1.dp,
                        if (leaseRequired) ZincColors.AccentBlue else ZincColors.BorderCard,
                    ),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = ZincColors.ButtonNeutral,
                        contentColor = if (leaseRequired) ZincColors.AccentBlue else ZincColors.TextPrimary,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                    modifier = Modifier.weight(1f).height(48.dp),
                ) {
                    Icon(Icons.Outlined.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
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
    }
}

@Composable
private fun DeviceDetailScreen(
    activity: FragmentActivity,
    target: ManagedTargetRecord,
    overview: RemoteTargetOverview?,
    error: String?,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
) {
    val context = LocalContext.current
    var showAddCidrDialog by remember { mutableStateOf(false) }
    var cidrDraft by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ZincColors.Canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        // 1. Clean Top Bar (Back + Centered Device Name + Status Pill)
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            ZincCircleIconButton(
                icon = Icons.AutoMirrored.Outlined.ArrowBack,
                contentDescription = "Back",
                onClick = onBack,
            )

            Text(
                text = overview?.deviceName ?: target.deviceName,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = ZincColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(horizontal = 10.dp).weight(1f),
            )

            val (pillText, dotColor) = when {
                error != null -> "Offline" to ZincColors.TextMuted
                overview?.paused == true -> "Paused" to ZincColors.DestructiveText
                overview != null -> "Active" to ZincColors.SuccessEmerald
                else -> "Syncing" to ZincColors.AccentBlue
            }
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = ZincColors.Control,
                border = BorderStroke(1.dp, ZincColors.BorderCard),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    ZincStatusDot(color = dotColor)
                    Text(
                        text = pillText,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Medium,
                        color = ZincColors.TextPrimary,
                    )
                }
            }
        }

        if (error != null) {
            Text(
                text = "Device unreachable: $error",
                style = MaterialTheme.typography.bodySmall,
                color = ZincColors.DestructiveText,
            )
        }

        // 2. Access & Safety Grouped Card
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(title = "Access & Safety")
            ZincGroupedCard {
                val leaseRequired = overview?.requireLease == true
                ZincToggleRow(
                    title = "Require biometric lease",
                    description = "Ask for your fingerprint or screen lock before AI agents can control this phone.",
                    checked = leaseRequired,
                    enabled = overview != null,
                    onCheckedChange = { next ->
                        sendRemoteAdminWithApproval(
                            activity = activity,
                            target = target,
                            action = "set_require_lease",
                            arg = next.toString(),
                            onDone = onRefresh,
                        )
                    },
                )
                ZincInsetDivider()
                val isPaused = overview?.paused == true
                ZincRow(
                    title = if (isPaused) "Resume AI Access" else "Kill Switch",
                    subtitle = if (isPaused) {
                        "Device is paused — tap to restore remote status & leases"
                    } else {
                        "Pause all AI & ADB status immediately"
                    },
                    leadingIcon = Icons.Outlined.PowerSettingsNew,
                    leadingIconTint = if (isPaused) ZincColors.SuccessEmerald else ZincColors.DestructiveText,
                    destructive = !isPaused,
                    onClick = if (overview != null) {
                        {
                            sendRemoteAdminWithApproval(
                                activity = activity,
                                target = target,
                                action = if (isPaused) "resume" else "pause",
                                arg = "",
                                onDone = onRefresh,
                            )
                        }
                    } else {
                        null
                    },
                )
            }
        }

        // 3. Connection Telemetry Grouped Card
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(title = "Connection")
            ZincGroupedCard {
                ZincValueRow(label = "Endpoint", value = "${target.hostIp}:${target.port}")
                ZincInsetDivider()
                ZincValueRow(label = "TLS Pin", value = target.pinnedCertSha256.take(12))
                ZincInsetDivider()
                ZincValueRow(
                    label = "Wireless ADB",
                    value = overview?.adbConnectPort?.toString() ?: "waiting",
                )
            }
        }

        // 4. Firewall CIDRs Grouped Card
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(
                title = "Firewall CIDRs",
                trailing = {
                    TextButton(
                        enabled = overview != null,
                        onClick = { showAddCidrDialog = true },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    ) {
                        Icon(Icons.Outlined.Add, contentDescription = null, tint = ZincColors.AccentBlue, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(3.dp))
                        Text("Add", color = ZincColors.AccentBlue, fontWeight = FontWeight.Medium)
                    }
                },
            )
            ZincGroupedCard {
                val cidrs = overview?.allowedCidrs.orEmpty()
                if (cidrs.isEmpty()) {
                    ZincRow(title = "Waiting for firewall rules...", subtitle = null)
                } else {
                    for ((idx, cidr) in cidrs.withIndex()) {
                        if (idx > 0) ZincInsetDivider()
                        val isUsb = cidr == "127.0.0.1/32"
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 13.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = cidr,
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                                color = ZincColors.TextPrimary,
                            )
                            if (isUsb) {
                                Text(
                                    text = "USB",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = ZincColors.TextMuted,
                                )
                            } else {
                                IconButton(
                                    onClick = {
                                        sendRemoteAdminWithApproval(
                                            activity = activity,
                                            target = target,
                                            action = "remove_cidr",
                                            arg = cidr,
                                            onDone = onRefresh,
                                        )
                                    },
                                    modifier = Modifier.size(30.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Close,
                                        contentDescription = "Remove $cidr",
                                        tint = ZincColors.TextMuted,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Paired Hosts Grouped Card
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(title = "Paired hosts")
            ZincGroupedCard {
                val hosts = overview?.pairedHosts.orEmpty()
                if (hosts.isEmpty()) {
                    ZincRow(title = "No paired hosts reported")
                } else {
                    for ((idx, h) in hosts.withIndex()) {
                        if (idx > 0) ZincInsetDivider()
                        ZincRow(
                            title = h.hostName,
                            subtitle = "${h.peerIp} · ${h.hostId}",
                            trailingContent = {
                                TextButton(
                                    onClick = {
                                        sendRemoteAdminWithApproval(
                                            activity = activity,
                                            target = target,
                                            action = "revoke_host",
                                            arg = h.hostId,
                                            onDone = onRefresh,
                                        )
                                    },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                ) {
                                    Text("Revoke", color = ZincColors.DestructiveText, fontWeight = FontWeight.Medium)
                                }
                            },
                        )
                    }
                }
            }
        }
    }

    if (showAddCidrDialog) {
        AlertDialog(
            onDismissRequest = { showAddCidrDialog = false },
            containerColor = ZincColors.Card,
            title = { Text("Add Allowed CIDR", color = ZincColors.TextPrimary) },
            text = {
                OutlinedTextField(
                    value = cidrDraft,
                    onValueChange = { cidrDraft = it },
                    label = { Text("IPv4 or CIDR") },
                    placeholder = { Text("192.168.1.0/24") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val parsed = Ipv4Cidr.parse(cidrDraft)
                        if (parsed == null) {
                            Toast.makeText(context, "Invalid IPv4/CIDR", Toast.LENGTH_SHORT).show()
                        } else {
                            showAddCidrDialog = false
                            sendRemoteAdminWithApproval(
                                activity = activity,
                                target = target,
                                action = "add_cidr",
                                arg = parsed.canonical,
                                onDone = {
                                    cidrDraft = ""
                                    onRefresh()
                                },
                            )
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                ) {
                    Text("Add")
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddCidrDialog = false }) {
                    Text("Cancel", color = ZincColors.TextMuted)
                }
            },
        )
    }
}
