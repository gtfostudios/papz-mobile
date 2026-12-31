package com.gtfostudios.papzmobile.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.security.auth.x500.X500Principal

/**
 * Hardware-backed AndroidKeyStore ECDSA P-256 self-signed X.509 identity for TLS 1.3 on :8466.
 * Zero third-party crypto dependencies; the private key never leaves AndroidKeyStore TEE.
 * Hosts pin `certSha256Hex` during the 6-digit pairing exchange to prevent LAN MITM attacks.
 */
class TlsIdentity(
    val sslContext: SSLContext,
    val certSha256Hex: String,
) {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TLS_KEY_ALIAS = "papz_mobile_tls_ec_p256_v2"

        @Synchronized
        fun loadOrCreate(): TlsIdentity {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (!ks.containsAlias(TLS_KEY_ALIAS)) {
                val now = System.currentTimeMillis()
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                // Conscrypt/BoringSSL signs TLS 1.3 transcripts via NONEwithECDSA -> requires DIGEST_NONE.
                val spec = KeyGenParameterSpec.Builder(TLS_KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(
                        KeyProperties.DIGEST_NONE,
                        KeyProperties.DIGEST_SHA256,
                        KeyProperties.DIGEST_SHA384,
                        KeyProperties.DIGEST_SHA512,
                    )
                    .setCertificateSubject(X500Principal("CN=papz-mobile-companion"))
                    .setCertificateSerialNumber(BigInteger.valueOf(now))
                    .setCertificateNotBefore(Date(now - 86_400_000L))
                    .setCertificateNotAfter(Date(now + 3650L * 86_400_000L))
                    .build()
                kpg.initialize(spec)
                kpg.generateKeyPair()
            }

            val cert = ks.getCertificate(TLS_KEY_ALIAS) as? X509Certificate
                ?: error("AndroidKeyStore missing X509Certificate for $TLS_KEY_ALIAS")
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            val fpHex = digest.joinToString("") { "%02x".format(it) }

            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, null)
            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(kmf.keyManagers, null, null)

            return TlsIdentity(sslCtx, fpHex)
        }
    }
}
