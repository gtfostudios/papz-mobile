package com.gtfostudios.papzmobile.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.net.ControllerClient
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.service.ActiveLeaseRecord
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.PendingLeaseRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

internal fun startSelfSignedLocalTest(
    activity: FragmentActivity,
    targetDeviceId: String,
    ttlMins: Long,
    scopePackageRaw: String,
    onStarted: () -> Unit = {},
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val ttlSecs = (ttlMins * 60L).coerceIn(300L, 3_600L)
    val leaseId = "ls-" + ApproverCrypto.randomHex(6)
    val nonce = ApproverCrypto.randomHex(8)
    val expiresAt = now + ttlSecs
    val allowedPackages = scopePackageRaw
        .split(",", " ")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
    val canonical = ApproverCrypto.canonicalLeaseString(
        leaseId = leaseId,
        approverId = identity.approverId,
        targetDeviceId = targetDeviceId,
        hostId = "*",
        scope = "control",
        allowedPackages = allowedPackages,
        authLevel = identity.authLevel,
        issuedAt = now,
        expiresAt = expiresAt,
        nonce = nonce,
    )
    val fenceNote = if (allowedPackages.isEmpty()) "all apps" else allowedPackages.joinToString(", ")
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = "Start Local Test Session",
        subtitle = "Self-sign ${ttlMins}m lease on this phone · $fenceNote",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, level, id ->
            val claimsJson = JSONObject().apply {
                put("lease_id", leaseId)
                put("approver_id", id.approverId)
                put("target_device_id", targetDeviceId)
                put("host_id", "*")
                put("scope", "control")
                put("allowed_packages", JSONArray(allowedPackages))
                put("auth_level", id.authLevel)
                put("issued_at", now)
                put("expires_at", expiresAt)
                put("nonce", nonce)
            }
            val signedLease = JSONObject().apply {
                put("claims", claimsJson)
                put("signature_b64", sigB64)
            }
            val approverJson = JSONObject().apply {
                put("approver_id", id.approverId)
                put("approver_name", "${Build.MODEL} (Self-Signed Controller)")
                put("pubkey_spki_b64", id.pubkeySpkiB64)
                put("added_at_unix", now)
            }
            CompanionState.startLocalTest(
                context = activity,
                leaseRecord = ActiveLeaseRecord(
                    leaseId = leaseId,
                    approverId = id.approverId,
                    scope = "control",
                    authLevel = level,
                    expiresAtUnix = expiresAt,
                    allowedPackages = allowedPackages,
                ),
                signedLeaseJson = signedLease.toString(),
                approverJson = approverJson.toString(),
                scopePackage = allowedPackages.joinToString(", "),
            )
            Toast.makeText(activity, "Local test active (${ttlMins}m · self-signed)", Toast.LENGTH_SHORT).show()
            onStarted()
        },
        onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_LONG).show() },
    )
}

internal fun approveLeaseOnDevice(
    activity: FragmentActivity,
    targetDeviceId: String,
    req: PendingLeaseRequest,
    ttlSecs: Long,
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val leaseId = "ls-" + ApproverCrypto.randomHex(6)
    val nonce = ApproverCrypto.randomHex(8)
    val expiresAt = now + ttlSecs.coerceIn(60L, 28_800L)
    val canonical = ApproverCrypto.canonicalLeaseString(
        leaseId = leaseId,
        approverId = identity.approverId,
        targetDeviceId = targetDeviceId,
        hostId = "*",
        scope = req.scope,
        allowedPackages = req.allowedPackages,
        authLevel = identity.authLevel,
        issuedAt = now,
        expiresAt = expiresAt,
        nonce = nonce,
    )
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = "Approve AI Session Lease",
        subtitle = "${req.hostName} · ${req.scope} · ${ttlSecs / 60}m",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, _, id ->
            val claimsJson = JSONObject().apply {
                put("lease_id", leaseId)
                put("approver_id", id.approverId)
                put("target_device_id", targetDeviceId)
                put("host_id", "*")
                put("scope", req.scope)
                put("allowed_packages", JSONArray(req.allowedPackages))
                put("auth_level", id.authLevel)
                put("issued_at", now)
                put("expires_at", expiresAt)
                put("nonce", nonce)
            }
            val signedLease = JSONObject().apply {
                put("claims", claimsJson)
                put("signature_b64", sigB64)
            }
            val approverJson = JSONObject().apply {
                put("approver_id", id.approverId)
                put("approver_name", "${Build.MODEL} (On-Device)")
                put("pubkey_spki_b64", id.pubkeySpkiB64)
                put("added_at_unix", now)
            }
            CompanionState.recordApprovedLease(
                requestId = req.requestId,
                leaseRecord = ActiveLeaseRecord(
                    leaseId = leaseId,
                    approverId = id.approverId,
                    scope = req.scope,
                    authLevel = id.authLevel,
                    expiresAtUnix = expiresAt,
                    allowedPackages = req.allowedPackages,
                ),
                signedLeaseJson = signedLease.toString(),
                approverJson = approverJson.toString(),
            )
            Toast.makeText(activity, "Approved lease $leaseId (${ttlSecs / 60}m)", Toast.LENGTH_SHORT).show()
        },
        onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_LONG).show() },
    )
}

internal fun approveRemoteLeaseWithBiometric(
    activity: FragmentActivity,
    target: ManagedTargetRecord,
    req: PendingLeaseRequest,
    ttlSecs: Long,
    onDone: () -> Unit,
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val leaseId = "ls-" + ApproverCrypto.randomHex(6)
    val isDesktop = target.targetKind.equals("desktop", ignoreCase = true) ||
        req.targetKind.equals("desktop", ignoreCase = true)
    // Desktop `dinkydesk-lease-v2` challenges bind the host-issued nonce directly to prevent replay.
    val nonce = if (isDesktop && req.challengeNonce.isNotBlank()) {
        req.challengeNonce.trim()
    } else {
        ApproverCrypto.randomHex(8)
    }
    val expiresAt = now + ttlSecs.coerceIn(60L, 28_800L)
    val desktopScope = when (req.scope.trim().lowercase()) {
        "observe", "read_only", "readonly" -> "observe"
        "window_scoped", "window", "app" -> "window_scoped"
        "human_remote", "remote" -> "human_remote"
        "admin" -> "admin"
        else -> "desktop"
    }
    val canonical = if (isDesktop) {
        ApproverCrypto.canonicalLeaseV2String(
            leaseId = leaseId,
            approverId = identity.approverId,
            targetKind = "desktop",
            targetId = target.deviceId,
            hostId = "*",
            scope = desktopScope,
            windowFilterWire = "*",
            allowedPackages = emptyList(),
            authLevel = identity.authLevel,
            issuedAt = now,
            expiresAt = expiresAt,
            nonce = nonce,
        )
    } else {
        ApproverCrypto.canonicalLeaseString(
            leaseId = leaseId,
            approverId = identity.approverId,
            targetDeviceId = target.deviceId,
            hostId = "*",
            scope = req.scope,
            allowedPackages = req.allowedPackages,
            authLevel = identity.authLevel,
            issuedAt = now,
            expiresAt = expiresAt,
            nonce = nonce,
        )
    }
    val promptTitle = if (isDesktop) {
        "Approve Desktop Session on ${target.deviceName}"
    } else {
        "Approve AI Access on ${target.deviceName}"
    }
    val scopeLabel = if (isDesktop) desktopScope else req.scope
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = promptTitle,
        subtitle = "${req.hostName} · $scopeLabel · ${ttlSecs / 60}m",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, _, id ->
            val claimsJson = if (isDesktop) {
                JSONObject().apply {
                    put("lease_id", leaseId)
                    put("approver_id", id.approverId)
                    put("target_kind", "desktop")
                    put("target_id", target.deviceId)
                    put("host_id", "*")
                    put("scope", desktopScope)
                    put("window_filter", JSONObject())
                    put("allowed_packages", JSONArray())
                    put("auth_level", id.authLevel)
                    put("issued_at", now)
                    put("expires_at", expiresAt)
                    put("nonce", nonce)
                }
            } else {
                JSONObject().apply {
                    put("lease_id", leaseId)
                    put("approver_id", id.approverId)
                    put("target_device_id", target.deviceId)
                    put("host_id", "*")
                    put("scope", req.scope)
                    put("allowed_packages", JSONArray(req.allowedPackages))
                    put("auth_level", id.authLevel)
                    put("issued_at", now)
                    put("expires_at", expiresAt)
                    put("nonce", nonce)
                }
            }
            val signedLease = JSONObject().apply {
                put("claims", claimsJson)
                put("signature_b64", sigB64)
            }
            val approverJson = JSONObject().apply {
                put("approver_id", id.approverId)
                put("approver_name", "${Build.MODEL} (Controller)")
                put("pubkey_spki_b64", id.pubkeySpkiB64)
                put("added_at_unix", now)
            }
            CoroutineScope(Dispatchers.Main).launch {
                ControllerClient.submitApprovedLease(target, req.requestId, signedLease, approverJson)
                    .onSuccess {
                        Toast.makeText(activity, "Approved $scopeLabel on ${target.deviceName}", Toast.LENGTH_SHORT).show()
                        onDone()
                    }
                    .onFailure { err ->
                        Toast.makeText(activity, "Approval send failed: ${err.message}", Toast.LENGTH_LONG).show()
                    }
            }
        },
        onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_LONG).show() },
    )
}

internal fun sendRemoteAdminWithApproval(
    activity: FragmentActivity,
    target: ManagedTargetRecord,
    action: String,
    arg: String,
    onDone: () -> Unit,
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val expiresAt = now + 60L
    val nonce = ApproverCrypto.randomHex(8)
    val canonical = ApproverCrypto.canonicalAdminString(
        approverId = identity.approverId,
        targetDeviceId = target.deviceId,
        action = action,
        arg = arg,
        issuedAt = now,
        expiresAt = expiresAt,
        nonce = nonce,
    )
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = "Confirm Remote Action",
        subtitle = "$action on ${target.deviceName}",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, _, id ->
            val cmd = JSONObject().apply {
                put(
                    "claims",
                    JSONObject().apply {
                        put("approver_id", id.approverId)
                        put("target_device_id", target.deviceId)
                        put("action", action)
                        put("arg", arg)
                        put("issued_at", now)
                        put("expires_at", expiresAt)
                        put("nonce", nonce)
                    },
                )
                put("signature_b64", sigB64)
            }
            CoroutineScope(Dispatchers.Main).launch {
                ControllerClient.sendAdminCommand(target, cmd)
                    .onSuccess {
                        Toast.makeText(activity, "Sent '$action' to ${target.deviceName}", Toast.LENGTH_SHORT).show()
                        onDone()
                    }
                    .onFailure { err ->
                        Toast.makeText(activity, "Command failed: ${err.message}", Toast.LENGTH_LONG).show()
                    }
            }
        },
        onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_LONG).show() },
    )
}

internal fun copyToClipboard(context: Context, text: String, label: String = "CLI command") {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("papz-mobile $label", text))
    Toast.makeText(context, "Copied $label", Toast.LENGTH_SHORT).show()
}

internal fun openDeveloperOptions(context: Context) {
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
