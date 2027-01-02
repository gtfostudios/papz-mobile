package com.gtfostudios.papzmobile.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * Hardware-backed AndroidKeyStore ECDSA P-256 Approver signing & verification engine.
 *
 * Interop contract (mirrors Rust `papz-mobile-core/src/session_lease.rs`):
 * - Public keys are encoded as Base64URL (no padding) of standard 91-byte X.509 SPKI DER.
 * - Signatures are Base64URL (no padding) of ASN.1 DER `SHA256withECDSA`.
 * - When biometrics/device-credential are enrolled, keys are generated with
 *   `setUserAuthenticationRequired(true)` and unlocked per-signature via `BiometricPrompt.CryptoObject`.
 */
object ApproverCrypto {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS_BIO = "papz_mobile_approver_ec_bio_v1"
    private const val KEY_ALIAS_DEV = "papz_mobile_approver_ec_dev_v1"
    private val secureRandom = SecureRandom()

    data class ApproverIdentity(
        val approverId: String,
        val pubkeySpkiB64: String,
        val biometricBound: Boolean,
        val authLevel: String,
    )

    fun isStrongBiometricAvailable(context: Context): Boolean {
        val bm = BiometricManager.from(context)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isDeviceCredentialAvailable(context: Context): Boolean {
        val bm = BiometricManager.from(context)
        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK
        }
        return bm.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * Loads or generates the active Approver ECDSA P-256 identity.
     * Uses a biometric/credential-locked key when screen lock is enrolled; cleanly falls back
     * to a `dev_unlocked` AndroidKeyStore key on screen-lock-none dev phones.
     */
    @Synchronized
    fun loadOrCreateIdentity(context: Context): ApproverIdentity {
        val strongBio = isStrongBiometricAvailable(context)
        val anyLock = isDeviceCredentialAvailable(context)
        if (strongBio || anyLock) {
            val pub = runCatching { getOrCreatePublicKey(KEY_ALIAS_BIO, requireAuth = true, strongBio = strongBio) }
                .getOrNull()
            if (pub != null) {
                val spki = pub.encoded
                val spkiB64 = encodeB64Url(spki)
                val id = "apr-" + sha256Hex(spki).take(12)
                return ApproverIdentity(
                    approverId = id,
                    pubkeySpkiB64 = spkiB64,
                    biometricBound = true,
                    authLevel = if (strongBio) "biometric_strong" else "device_credential",
                )
            }
        }
        val pub = getOrCreatePublicKey(KEY_ALIAS_DEV, requireAuth = false, strongBio = false)
        val spki = pub.encoded
        val spkiB64 = encodeB64Url(spki)
        val id = "apr-" + sha256Hex(spki).take(12)
        return ApproverIdentity(
            approverId = id,
            pubkeySpkiB64 = spkiB64,
            biometricBound = false,
            authLevel = "dev_unlocked",
        )
    }

    /**
     * Prompts biometric / device-credential confirmation for high-risk local security actions
     * (e.g. switching Controller -> Dev Target Mode, expanding trusted networks).
     * Never used for emergency Kill Switch / Stop / Revoke actions.
     */
    fun confirmActionWithBiometric(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onConfirmed: () -> Unit,
        onError: (String) -> Unit,
    ) {
        if (!isStrongBiometricAvailable(activity) && !isDeviceCredentialAvailable(activity)) {
            onConfirmed()
            return
        }
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onConfirmed()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            },
        )
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                    )
                } else {
                    setNegativeButtonText("Cancel")
                }
            }
            .build()
        runCatching { prompt.authenticate(promptInfo) }
            .onFailure { err -> onError("Biometric confirmation failed: ${err.message}") }
    }

    /**
     * Signs `payload` with hardware ECDSA P-256, prompting via `BiometricPrompt.CryptoObject`
     * whenever a biometric/credential-bound key is active.
     */
    fun signWithApproval(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        payload: ByteArray,
        onSigned: (signatureB64: String, authLevel: String, identity: ApproverIdentity) -> Unit,
        onError: (String) -> Unit,
    ) {
        val identity = runCatching { loadOrCreateIdentity(activity) }
            .getOrElse {
                onError("Keystore identity error: ${it.message}")
                return
            }

        if (!identity.biometricBound) {
            // Dev phone with Screen Lock = None: sign directly and explicitly mark `dev_unlocked`.
            runCatching {
                val sig = Signature.getInstance("SHA256withECDSA")
                sig.initSign(loadPrivateKey(KEY_ALIAS_DEV))
                sig.update(payload)
                encodeB64Url(sig.sign())
            }.onSuccess { b64 ->
                onSigned(b64, "dev_unlocked", identity)
            }.onFailure { err ->
                onError("Signing failed: ${err.message}")
            }
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val signature = runCatching {
            Signature.getInstance("SHA256withECDSA").apply {
                initSign(loadPrivateKey(KEY_ALIAS_BIO))
            }
        }.getOrElse { err ->
            onError("Failed to initialize hardware biometric key: ${err.message}")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    runCatching {
                        val unlockedSig = result.cryptoObject?.signature ?: signature
                        unlockedSig.update(payload)
                        encodeB64Url(unlockedSig.sign())
                    }.onSuccess { b64 ->
                        val level = when (result.authenticationType) {
                            BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC -> "biometric_strong"
                            else -> "device_credential"
                        }
                        onSigned(b64, level, identity)
                    }.onFailure { err ->
                        onError("Hardware signature failed after unlock: ${err.message}")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            },
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                    )
                } else {
                    setNegativeButtonText("Cancel")
                }
            }
            .build()

        runCatching {
            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
        }.onFailure { err ->
            // On some devices DEVICE_CREDENTIAL cannot be combined with CryptoObject; retry biometric-only.
            runCatching {
                val bioOnly = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setNegativeButtonText("Cancel")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build()
                prompt.authenticate(bioOnly, BiometricPrompt.CryptoObject(signature))
            }.onFailure { err2 ->
                onError("Biometric prompt failed: ${err2.message ?: err.message}")
            }
        }
    }

    /**
     * Verifies a Base64URL ASN.1 DER `SHA256withECDSA` signature against a Base64URL X.509 SPKI public key.
     */
    fun verifySignature(pubkeySpkiB64: String, payload: ByteArray, signatureB64: String): Boolean {
        return runCatching {
            val spkiBytes = decodeB64Flexible(pubkeySpkiB64)
            val sigBytes = decodeB64Flexible(signatureB64)
            val kf = KeyFactory.getInstance("EC")
            val pub = kf.generatePublic(X509EncodedKeySpec(spkiBytes))
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(pub)
            sig.update(payload)
            sig.verify(sigBytes)
        }.getOrDefault(false)
    }

    /**
     * Deterministic `dinkydesk-lease-v2` canonical signing string (matches Rust
     * `dinkydesk_trust::LeaseClaimsV2::canonical_signing_string()` and central `GtfoLeaseSigner`).
     * Supports `mobile`, `desktop`, and `remote` target kinds plus optional `window_filter`.
     */
    fun canonicalLeaseV2String(
        leaseId: String,
        approverId: String,
        targetKind: String,
        targetId: String,
        hostId: String,
        scope: String,
        windowFilterWire: String = "*",
        allowedPackages: List<String> = emptyList(),
        authLevel: String,
        issuedAt: Long,
        expiresAt: Long,
        nonce: String,
    ): String {
        val sortedPkgs = allowedPackages.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()
        val pkgStr = if (sortedPkgs.isEmpty()) "*" else sortedPkgs.joinToString(",")
        val host = hostId.trim().ifEmpty { "*" }
        val wf = windowFilterWire.trim().ifEmpty { "*" }
        return listOf(
            "dinkydesk-lease-v2",
            "lease_id=${leaseId.trim()}",
            "approver_id=${approverId.trim()}",
            "target_kind=${targetKind.trim()}",
            "target_id=${targetId.trim()}",
            "host_id=$host",
            "scope=${scope.trim()}",
            "window_filter=$wf",
            "packages=$pkgStr",
            "auth_level=${authLevel.trim()}",
            "issued_at=$issuedAt",
            "expires_at=$expiresAt",
            "nonce=${nonce.trim()}",
        ).joinToString("\n")
    }

    /**
     * Deterministic `papz-lease-v1` canonical signing string (matches Rust `SessionLeaseClaims::canonical_signing_string`).
     */
    fun canonicalLeaseString(
        leaseId: String,
        approverId: String,
        targetDeviceId: String,
        hostId: String,
        scope: String,
        allowedPackages: List<String>,
        authLevel: String,
        issuedAt: Long,
        expiresAt: Long,
        nonce: String,
    ): String {
        val sortedPkgs = allowedPackages.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()
        val pkgStr = if (sortedPkgs.isEmpty()) "*" else sortedPkgs.joinToString(",")
        val host = hostId.trim().ifEmpty { "*" }
        return listOf(
            "papz-lease-v1",
            "lease_id=${leaseId.trim()}",
            "approver_id=${approverId.trim()}",
            "target_device_id=${targetDeviceId.trim()}",
            "host_id=$host",
            "scope=${scope.trim()}",
            "packages=$pkgStr",
            "auth_level=${authLevel.trim()}",
            "issued_at=$issuedAt",
            "expires_at=$expiresAt",
            "nonce=${nonce.trim()}",
        ).joinToString("\n")
    }

    /**
     * Deterministic `papz-admin-v1` canonical signing string (matches Rust `AdminCommandClaims::canonical_signing_string`).
     */
    fun canonicalAdminString(
        approverId: String,
        targetDeviceId: String,
        action: String,
        arg: String,
        issuedAt: Long,
        expiresAt: Long,
        nonce: String,
    ): String = listOf(
        "papz-admin-v1",
        "approver_id=${approverId.trim()}",
        "target_device_id=${targetDeviceId.trim()}",
        "action=${action.trim()}",
        "arg=${arg.trim()}",
        "issued_at=$issuedAt",
        "expires_at=$expiresAt",
        "nonce=${nonce.trim()}",
    ).joinToString("\n")

    fun randomHex(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun getOrCreatePublicKey(alias: String, requireAuth: Boolean, strongBio: Boolean): PublicKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        ks.getCertificate(alias)?.publicKey?.let { return it }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)

        if (requireAuth) {
            builder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val flags = if (strongBio) {
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                } else {
                    KeyProperties.AUTH_DEVICE_CREDENTIAL
                }
                builder.setUserAuthenticationParameters(0, flags)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        kpg.initialize(builder.build())
        return kpg.generateKeyPair().public
    }

    private fun loadPrivateKey(alias: String): PrivateKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getKey(alias, null) as PrivateKey
    }

    private fun encodeB64Url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    private fun decodeB64Flexible(raw: String): ByteArray {
        val clean = raw.trim().trimEnd('=')
        return runCatching {
            Base64.decode(clean, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        }.getOrElse {
            Base64.decode(clean, Base64.NO_WRAP)
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
