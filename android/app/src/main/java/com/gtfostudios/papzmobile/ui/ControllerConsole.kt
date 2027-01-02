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
import androidx.compose.material.icons.outlined.DeveloperMode
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.PhoneAndroid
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
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.jni.PapzRustBridge
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.net.ControllerClient
import com.gtfostudios.papzmobile.net.RemoteTargetOverview
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import com.gtfostudios.papzmobile.service.PendingLeaseRequest
import com.gtfostudios.papzmobile.ui.zinc.ZincCircleIconButton
import com.gtfostudios.papzmobile.ui.zinc.ZincCodeFamily
import com.gtfostudios.papzmobile.ui.zinc.ZincColors
import com.gtfostudios.papzmobile.ui.zinc.ZincGroupedCard
import com.gtfostudios.papzmobile.ui.zinc.ZincInsetDivider
import com.gtfostudios.papzmobile.ui.zinc.ZincQrPairCard
import com.gtfostudios.papzmobile.ui.zinc.ZincRow
import com.gtfostudios.papzmobile.ui.zinc.ZincSectionHeader
import com.gtfostudios.papzmobile.ui.zinc.ZincStatusDot
import com.gtfostudios.papzmobile.ui.zinc.ZincToggleRow
import com.gtfostudios.papzmobile.ui.zinc.ZincValueRow
import com.gtfostudios.papzmobile.ui.zinc.withTabularNumbers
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
    var showLocalTestSheet by remember { mutableStateOf(false) }
    var showLocalQrSheet by remember { mutableStateOf(false) }
    var localTtlMins by remember { mutableLongStateOf(15L) }
    var localFenceInput by remember { mutableStateOf("") }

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
            onOpenLocalTest = { showLocalTestSheet = true },
            onOpenLocalQr = {
                if (!ui.isPairingActive()) {
                    CompanionState.openPairingWindow(120L)
                }
                showLocalQrSheet = true
            },
            onOpenSettings = onOpenSettings,
            onRefresh = { scope.launch { refreshAllTargets() } },
        )
    }

    if (showLocalTestSheet) {
        ModalBottomSheet(
            onDismissRequest = { showLocalTestSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = ZincColors.Card,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Text(
                    text = if (ui.localTestActive) "Extend Local Test Session" else "Test on This Phone",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = ZincColors.TextPrimary,
                )
                Text(
                    text = "Temporarily opens port 8466 with Lease Gate forced ON and self-signs a biometric session lease. Automatically closes when the timer expires.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
                )

                // TTL Selector Pills (15m / 30m / 60m)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Session duration",
                        style = MaterialTheme.typography.labelMedium,
                        color = ZincColors.TextSecondary,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        for (mins in listOf(15L, 30L, 60L)) {
                            val selected = localTtlMins == mins
                            OutlinedButton(
                                onClick = { localTtlMins = mins },
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(
                                    1.dp,
                                    if (selected) ZincColors.AccentBlue else ZincColors.BorderCard,
                                ),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = if (selected) ZincColors.Control else ZincColors.ButtonNeutral,
                                    contentColor = if (selected) ZincColors.AccentBlue else ZincColors.TextPrimary,
                                ),
                                modifier = Modifier.weight(1f).height(46.dp).testTag("btn_local_ttl_$mins"),
                            ) {
                                Text(
                                    text = "${mins}m",
                                    maxLines = 1,
                                    softWrap = false,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }
                    }
                }

                // Optional App-Package Fence
                OutlinedTextField(
                    value = localFenceInput,
                    onValueChange = { localFenceInput = it },
                    label = { Text("App-Package Fence (optional)") },
                    placeholder = { Text("com.example.myapp (blank = any app)") },
                    supportingText = {
                        Text(
                            "Blocks screenshots & input if the screen leaves this package.",
                            color = ZincColors.TextMuted,
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("input_local_fence"),
                )

                // Wireless Debugging readiness shortcut
                ZincGroupedCard {
                    ZincRow(
                        title = "Wireless Debugging",
                        subtitle = ui.adbConnectPort?.let { "Detected on port $it" }
                            ?: "Ensure USB or Wireless Debugging is enabled",
                        leadingIcon = Icons.Outlined.DeveloperMode,
                        trailingText = "Open",
                        showChevron = true,
                        modifier = Modifier.testTag("row_local_wireless_adb"),
                        onClick = { openDeveloperOptions(context) },
                    )
                }

                Button(
                    onClick = {
                        startSelfSignedLocalTest(
                            activity = activity,
                            targetDeviceId = ui.deviceId,
                            ttlMins = localTtlMins,
                            scopePackageRaw = localFenceInput,
                            onStarted = { showLocalTestSheet = false },
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                    modifier = Modifier.fillMaxWidth().height(48.dp).testTag("btn_local_start_confirm"),
                ) {
                    Icon(Icons.Outlined.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (ui.localTestActive) "Renew Lease (${localTtlMins}m)" else "Sign & Start (${localTtlMins}m)",
                        maxLines = 1,
                        softWrap = false,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }

    if (showLocalQrSheet && ui.localTestActive) {
        val ip = ui.wifiIp ?: "<phone-ip>"
        val code = ui.pairingCode ?: "------"
        val cliCmd = "papz-mobile pair --host $ip --code $code"
        ModalBottomSheet(
            onDismissRequest = { showLocalQrSheet = false },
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
                    text = "Pair Dev Host to This Phone",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = ZincColors.TextPrimary,
                )
                Text(
                    text = "Run the CLI command below on your workstation. Your self-signed biometric lease is shared automatically after pairing.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
                )
                if (ui.isPairingActive() && ui.pairingCode != null) {
                    val fpPrefix = ui.tlsFingerprint.take(16)
                    val pairUri = PairDeepLink(ip, CompanionServer.DEFAULT_PORT, code, fpPrefix).toUriString()
                    val qrBmp = remember(pairUri) { QrCodeRenderer.render(pairUri) }
                    val remSecs = ((ui.pairingExpiresAtMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
                    ZincQrPairCard(
                        title = "TLS-Pinned Pairing",
                        statusRight = "${remSecs}s left",
                        statusHighlight = true,
                        qrBitmap = qrBmp,
                        codeSpaced = code.chunked(3).joinToString(" "),
                        onGenerate = { CompanionState.openPairingWindow(120L) },
                        onCopyCli = { copyToClipboard(context, cliCmd, "CLI command") },
                        onCopyLink = { copyToClipboard(context, pairUri, "pairing link") },
                        onCancel = {
                            CompanionState.cancelPairingWindow()
                            showLocalQrSheet = false
                        },
                        canCopyLink = ui.wifiIp != null,
                    )
                } else {
                    Button(
                        onClick = { CompanionState.openPairingWindow(120L) },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
                        ),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                    ) {
                        Text("Generate 6-Digit Pairing Code", maxLines = 1, softWrap = false)
                    }
                }
            }
        }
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
                    text = "Pair Target Device",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = ZincColors.TextPrimary,
                )
                Text(
                    text = "Scan a phone or DinkyDesk desktop QR code, paste a pairing link, or enter the LAN IP and 6-digit code below.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextMuted,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    for ((label, portVal) in listOf(
                        "Phone (8466)" to CompanionServer.DEFAULT_PORT,
                        "Desktop (9448)" to 9448,
                    )) {
                        val selected = targetPort == portVal
                        OutlinedButton(
                            onClick = { targetPort = portVal },
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            border = BorderStroke(
                                1.dp,
                                if (selected) ZincColors.AccentBlue else ZincColors.BorderCard,
                            ),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = if (selected) ZincColors.Control else ZincColors.Card,
                                contentColor = if (selected) ZincColors.AccentBlue else ZincColors.TextSecondary,
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp)
                                .testTag("btn_pair_port_$portVal"),
                        ) {
                            Text(
                                label,
                                maxLines = 1,
                                softWrap = false,
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }
                }
                OutlinedTextField(
                    value = targetIp,
                    onValueChange = {
                        targetIp = it
                        expectedFpPrefix = ""
                    },
                    label = { Text("Target IP") },
                    placeholder = { Text("192.168.1.50") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("input_pair_ip"),
                )
                OutlinedTextField(
                    value = pairCode,
                    onValueChange = { raw ->
                        pairCode = raw.filter { ch -> ch.isDigit() || ch == '-' || ch == ' ' }.take(9)
                    },
                    label = { Text("6-Digit Code") },
                    placeholder = { Text("482-910") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("input_pair_code"),
                )
                if (expectedFpPrefix.isNotBlank()) {
                    Text(
                        text = "QR TLS Pin Lock: $expectedFpPrefix...",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = ZincCodeFamily,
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
                    val pairCodeDigits = pairCode.count { it.isDigit() }
                    Button(
                        enabled = !pairingBusy && targetIp.isNotBlank() && pairCodeDigits == 6,
                        onClick = {
                            scope.launch {
                                val validated = PapzRustBridge.validatePairingCodeWithFallback(pairCode)
                                if (!validated.valid) {
                                    pairStatus = "Pairing failed: enter a valid 6-digit code"
                                    return@launch
                                }
                                val normalizedCode = validated.normalized
                                // Risk-tiered biometric gate: pairing expands trusted devices on the Controller phone.
                                ApproverCrypto.confirmActionWithBiometric(
                                    activity = activity,
                                    title = "Pair Dev Target Phone",
                                    subtitle = "Authorize pairing ${targetIp.trim()}:$targetPort",
                                    onConfirmed = {
                                        pairingBusy = true
                                        pairStatus = null
                                        scope.launch {
                                            val identity = ApproverCrypto.loadOrCreateIdentity(context)
                                            val name = "${Build.MODEL} (Controller)"
                                            ControllerClient.pairAsApprover(
                                                hostIp = targetIp.trim(),
                                                port = targetPort,
                                                code = normalizedCode,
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
                                    onError = { msg -> pairStatus = msg },
                                )
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ZincColors.PrimaryBlue,
                            contentColor = ZincColors.OnPrimary,
                        ),
                        modifier = Modifier.weight(1f).height(48.dp).testTag("btn_pair_submit"),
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
                        modifier = Modifier.height(48.dp).testTag("btn_pair_paste"),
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
    onOpenLocalTest: () -> Unit,
    onOpenLocalQr: () -> Unit,
    onOpenSettings: () -> Unit,
    onRefresh: () -> Unit,
) {
    val context = LocalContext.current
    var nowUnix by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(ui.localTestActive, ui.localTestExpiresAtUnix) {
        while (ui.localTestActive) {
            nowUnix = System.currentTimeMillis() / 1000L
            delay(1000L)
        }
        nowUnix = System.currentTimeMillis() / 1000L
    }
    val localRemSecs = (ui.localTestExpiresAtUnix - nowUnix).coerceAtLeast(0L)
    val localRemLabel = "${localRemSecs / 60L}m ${"%02d".format(localRemSecs % 60L)}s"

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
                        text = "Papz",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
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
                    ZincStatusDot(
                        color = if (ui.localTestActive) ZincColors.AccentBlue else ZincColors.SuccessEmerald,
                    )
                    Text(
                        text = if (ui.localTestActive) {
                            "Controller · Local Test ($localRemLabel)"
                        } else {
                            "Controller · Inbound OFF"
                        },
                        style = MaterialTheme.typography.bodySmall.withTabularNumbers(),
                        color = if (ui.localTestActive) ZincColors.AccentBlue else ZincColors.TextMuted,
                    )
                }
            }

            ZincCircleIconButton(
                icon = Icons.Outlined.Settings,
                contentDescription = "Settings",
                onClick = onOpenSettings,
                modifier = Modifier.testTag("btn_settings"),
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
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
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
                                text = if (target.targetKind == "desktop" || req.targetKind == "desktop") {
                                    "Desktop approval"
                                } else {
                                    "Pending approval"
                                },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Medium,
                                color = ZincColors.AccentBlue,
                            )
                        }
                        Text(
                            text = "${req.scope.uppercase()} · ${req.ttlSecs / 60}m",
                            maxLines = 1,
                            softWrap = false,
                            style = MaterialTheme.typography.labelSmall.withTabularNumbers(),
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
                            modifier = Modifier.weight(1f).height(48.dp).testTag("btn_approve_remote_lease"),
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
                            modifier = Modifier.height(48.dp).testTag("btn_deny_remote_lease"),
                        ) {
                            Text("Deny", maxLines = 1, softWrap = false, fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }
        }

        // 2b. This Phone (Opt-In Self-Signed Local Test Mode)
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(title = "This phone")
            if (ui.localTestActive) {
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
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                ZincStatusDot(color = ZincColors.AccentBlue)
                                Text(
                                    text = "Local test active",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = ZincColors.TextPrimary,
                                )
                            }
                            Text(
                                text = "$localRemLabel left",
                                style = MaterialTheme.typography.labelMedium.withTabularNumbers(),
                                color = ZincColors.AccentBlue,
                            )
                        }

                        val fenceLabel = ui.localTestScopePackage.ifBlank { "All apps" }
                        Text(
                            text = "${ui.wifiIp ?: "LAN"}:${CompanionServer.DEFAULT_PORT} · ADB ${ui.adbConnectPort ?: "waiting"} · Lease Gate ON · Fence: $fenceLabel",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = ZincCodeFamily,
                            color = ZincColors.TextMuted,
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            // Emergency stop MUST always be instant 1-tap with ZERO biometric prompt.
                            Button(
                                onClick = { CompanionState.stopLocalTest(context) },
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = ZincColors.DestructiveRed,
                                    contentColor = ZincColors.OnDestructive,
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                                modifier = Modifier.weight(1f).height(48.dp).testTag("btn_local_test_stop"),
                            ) {
                                Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Stop Test", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                            }
                            OutlinedButton(
                                onClick = onOpenLocalQr,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, ZincColors.BorderCard),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = ZincColors.ButtonNeutral,
                                    contentColor = ZincColors.TextPrimary,
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                                modifier = Modifier.height(48.dp).testTag("btn_local_test_pair"),
                            ) {
                                Icon(Icons.Outlined.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Pair", maxLines = 1, softWrap = false)
                            }
                            OutlinedButton(
                                onClick = onOpenLocalTest,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, ZincColors.BorderCard),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = ZincColors.ButtonNeutral,
                                    contentColor = ZincColors.TextPrimary,
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                                modifier = Modifier.height(48.dp).testTag("btn_local_test_extend"),
                            ) {
                                Text("Extend", maxLines = 1, softWrap = false)
                            }
                        }
                    }
                }
            } else {
                ZincGroupedCard {
                    ZincRow(
                        title = "Test on this phone",
                        subtitle = "Self-signed biometric lease · Port 8466 stays closed",
                        leadingIcon = Icons.Outlined.PhoneAndroid,
                        trailingText = "Start",
                        trailingTextColor = ZincColors.AccentBlue,
                        showChevron = true,
                        modifier = Modifier.testTag("row_local_test_start"),
                        onClick = onOpenLocalTest,
                    )
                }
            }
        }

        // 3. Connected Targets Section Header + QR Pair Button
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(
                title = "Connected targets",
                trailing = {
                    ZincCircleIconButton(
                        icon = Icons.Outlined.QrCode2,
                        contentDescription = "Pair new target device",
                        onClick = onOpenPair,
                        modifier = Modifier.testTag("btn_pair_qr"),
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
                                style = MaterialTheme.typography.titleMedium,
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
                            modifier = Modifier.fillMaxWidth().height(48.dp).testTag("btn_pair_dev_target"),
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
                        val isDesktopTarget = target.targetKind == "desktop" || ov?.targetKind == "desktop"
                        val sub = when {
                            err != null -> "Offline · ${target.hostIp}"
                            ov?.paused == true -> "Paused · Kill Switch active"
                            ov != null && isDesktopTarget -> "Active · Desktop (DinkyWire) · ${target.hostIp}"
                            ov != null -> "Active · ADB ${ov.adbConnectPort ?: "-"} · ${target.hostIp}"
                            else -> "Connecting · ${target.hostIp}"
                        }

                        ZincRow(
                            title = ov?.deviceName ?: target.deviceName,
                            subtitle = sub,
                            leadingDotColor = dotColor,
                            modifier = Modifier.testTag("row_target_${target.deviceId}"),
                            onClick = { onSelectDevice(target.deviceId) },
                            trailingContent = {
                                Box {
                                    IconButton(
                                        onClick = { menuOpen = true },
                                        modifier = Modifier.size(34.dp).testTag("btn_target_menu_${target.deviceId}"),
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
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
                    modifier = Modifier.weight(1f).height(48.dp).testTag("btn_kill_switch"),
                ) {
                    Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (isPaused) "Resume AI" else "Kill Switch",
                        maxLines = 1,
                        softWrap = false,
                        fontWeight = FontWeight.SemiBold,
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
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
                    modifier = Modifier.weight(1f).height(48.dp).testTag("btn_require_lease"),
                ) {
                    Icon(Icons.Outlined.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (leaseRequired) "Unlock Gate" else "Require Lease",
                        maxLines = 1,
                        softWrap = false,
                        fontWeight = FontWeight.SemiBold,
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
    val scope = rememberCoroutineScope()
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
                modifier = Modifier.testTag("btn_detail_back"),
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
                    switchTestTag = "toggle_detail_require_lease",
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
                    modifier = Modifier.testTag("row_detail_kill_switch"),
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
                        modifier = Modifier.testTag("btn_detail_add_cidr"),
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
                                fontFamily = ZincCodeFamily,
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
                            subtitleMonospace = true,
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
                    label = { Text("IP or CIDR") },
                    placeholder = { Text("192.168.1.0/24") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("input_detail_cidr"),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val candidate = cidrDraft
                        scope.launch {
                            val validated = PapzRustBridge.validateCidrWithFallback(candidate)
                            if (!validated.valid) {
                                Toast.makeText(context, "Invalid IP/CIDR", Toast.LENGTH_SHORT).show()
                            } else {
                                showAddCidrDialog = false
                                sendRemoteAdminWithApproval(
                                    activity = activity,
                                    target = target,
                                    action = "add_cidr",
                                    arg = validated.normalized,
                                    onDone = {
                                        cidrDraft = ""
                                        onRefresh()
                                    },
                                )
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                    modifier = Modifier.testTag("btn_detail_cidr_confirm"),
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
