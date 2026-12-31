package com.gtfostudios.papzmobile.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class PairedHostRecord(
    val hostId: String,
    val hostName: String,
    val tokenSha256: String,
    val peerIp: String,
    val pairedAtUnix: Long,
)

data class VaultData(
    val deviceId: String,
    val allowedCidrs: List<String>,
    val pairedHosts: List<PairedHostRecord>,
)

/**
 * Hardware-backed AndroidKeyStore (StrongBox preferred, TEE fallback) AES-256-GCM vault.
 * Zero private dependencies; stores only SHA-256 hashes of issued bearer tokens.
 */
class KeystoreVault(context: Context) {
    private val vaultFile = File(context.filesDir, "papz_mobile_vault.enc")
    private val random = SecureRandom()

    @Synchronized
    fun load(defaultWifiIp: String?): VaultData {
        if (!vaultFile.exists()) {
            val initialCidrs = buildList {
                add("127.0.0.1/32")
                defaultWifiIp?.let { Ipv4Cidr.subnet24ForIp(it) }?.let { add(it) }
            }
            val fresh = VaultData(
                deviceId = generateDeviceId(),
                allowedCidrs = initialCidrs,
                pairedHosts = emptyList(),
            )
            save(fresh)
            return fresh
        }

        return runCatching {
            val raw = vaultFile.readBytes()
            val plain = decrypt(raw)
            val json = JSONObject(String(plain, Charsets.UTF_8))
            val deviceId = json.optString("device_id").ifBlank { generateDeviceId() }

            val cidrsArr = json.optJSONArray("allowed_cidrs") ?: JSONArray()
            val cidrs = buildList {
                for (i in 0 until cidrsArr.length()) {
                    val v = cidrsArr.optString(i).trim()
                    if (v.isNotEmpty()) add(v)
                }
            }

            val hostsArr = json.optJSONArray("paired_hosts") ?: JSONArray()
            val hosts = buildList {
                for (i in 0 until hostsArr.length()) {
                    val o = hostsArr.optJSONObject(i) ?: continue
                    add(
                        PairedHostRecord(
                            hostId = o.optString("host_id"),
                            hostName = o.optString("host_name"),
                            tokenSha256 = o.optString("token_sha256"),
                            peerIp = o.optString("peer_ip"),
                            pairedAtUnix = o.optLong("paired_at_unix"),
                        )
                    )
                }
            }
            VaultData(deviceId, cidrs, hosts)
        }.getOrElse {
            // Recover gracefully if keystore was wiped after device reset.
            val fallback = VaultData(
                deviceId = generateDeviceId(),
                allowedCidrs = listOfNotNull(
                    "127.0.0.1/32",
                    defaultWifiIp?.let { Ipv4Cidr.subnet24ForIp(it) },
                ),
                pairedHosts = emptyList(),
            )
            save(fallback)
            fallback
        }
    }

    @Synchronized
    fun save(data: VaultData) {
        val root = JSONObject().apply {
            put("device_id", data.deviceId)
            put("allowed_cidrs", JSONArray(data.allowedCidrs))
            val hostsJson = JSONArray()
            for (h in data.pairedHosts) {
                hostsJson.put(
                    JSONObject().apply {
                        put("host_id", h.hostId)
                        put("host_name", h.hostName)
                        put("token_sha256", h.tokenSha256)
                        put("peer_ip", h.peerIp)
                        put("paired_at_unix", h.pairedAtUnix)
                    }
                )
            }
            put("paired_hosts", hostsJson)
        }
        val encrypted = encrypt(root.toString().toByteArray(Charsets.UTF_8))
        val tmp = File(vaultFile.parentFile, "${vaultFile.name}.tmp")
        tmp.writeBytes(encrypted)
        if (!tmp.renameTo(vaultFile)) {
            vaultFile.writeBytes(encrypted)
            tmp.delete()
        }
    }

    fun generateSixDigitCode(): String {
        val n = random.nextInt(1_000_000)
        return "%06d".format(n)
    }

    fun generateBearerToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    fun generateHostId(): String {
        val bytes = ByteArray(6)
        random.nextBytes(bytes)
        return "host-" + bytes.joinToString("") { "%02x".format(it) }
    }

    private fun generateDeviceId(): String {
        val bytes = ByteArray(6)
        random.nextBytes(bytes)
        return "mob-" + bytes.joinToString("") { "%02x".format(it) }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val baseSpec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)

        // Prefer hardware StrongBox when present; cleanly fall back to TEE on devices without StrongBox.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching {
                kg.init(baseSpec.setIsStrongBoxBacked(true).build())
                return kg.generateKey()
            }
        }
        val teeSpec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        kg.init(teeSpec)
        return kg.generateKey()
    }

    private fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plain)
        return ByteArray(1 + iv.size + ciphertext.size).apply {
            this[0] = iv.size.toByte()
            System.arraycopy(iv, 0, this, 1, iv.size)
            System.arraycopy(ciphertext, 0, this, 1 + iv.size, ciphertext.size)
        }
    }

    private fun decrypt(blob: ByteArray): ByteArray {
        require(blob.size > 13) { "vault blob too short" }
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ciphertext = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "papz_mobile_vault_aes256_gcm"

        fun sha256Hex(input: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(input.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }

        fun constantTimeEquals(a: String, b: String): Boolean =
            MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))
    }
}
