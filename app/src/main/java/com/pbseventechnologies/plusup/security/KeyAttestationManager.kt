package com.pbseventechnologies.plusup.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.Certificate
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class KeyAttestationManager @Inject constructor() {

    companion object {
        const val KEY_ALIAS = "KeyAttestationPocAlias"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    }

    /**
     * Generates an EC KeyPair in AndroidKeyStore configured with an Attestation Challenge.
     * @param challenge Dynamic nonce/challenge bytes provided by the backend server.
     * @return Pair containing List of Base64 PEM certificate strings and the public key fingerprint.
     */
    fun generateKeyWithAttestation(challenge: ByteArray): Pair<List<String>, String> {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }

        val keyPairGenerator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            KEYSTORE_PROVIDER
        )

        val specBuilder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)

        keyPairGenerator.initialize(specBuilder.build())
        keyPairGenerator.generateKeyPair()

        val pemChain = getCertificateChainPem()
        val keyFingerprint = getKeyFingerprint()

        return Pair(pemChain, keyFingerprint)
    }

    /**
     * Computes the SHA-256 fingerprint of the current Public Key.
     */
    fun getKeyFingerprint(): String {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val cert = keyStore.getCertificate(KEY_ALIAS)
            ?: throw IllegalStateException("No key found for alias $KEY_ALIAS")

        val sha256 = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        return Base64.encodeToString(sha256, Base64.NO_WRAP)
    }

    /**
     * Retrieves the certificate chain for the key alias from AndroidKeyStore as PEM formatted Base64 strings.
     */
    fun getCertificateChainPem(): List<String> {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val certChain: Array<Certificate>? = keyStore.getCertificateChain(KEY_ALIAS)

        requireNotNull(certChain) { "No certificate chain found for alias $KEY_ALIAS" }

        return certChain.map { cert ->
            val base64Cert = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
            "-----BEGIN CERTIFICATE-----\n$base64Cert\n-----END CERTIFICATE-----"
        }
    }

    /**
     * Checks if a hardware-backed key pair currently exists.
     */
    fun hasKey(): Boolean {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return keyStore.containsAlias(KEY_ALIAS)
    }

    /**
     * Signs the given payload string using SHA256withECDSA and returns Base64 encoded signature.
     * @param dataToSign String representing (Timestamp + Nonce + PayloadBody)
     */
    fun signData(dataToSign: String): String {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val privateKey = keyStore.getKey(KEY_ALIAS, null) as PrivateKey

        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
            update(dataToSign.toByteArray(Charsets.UTF_8))
        }

        return Base64.encodeToString(signature.sign(), Base64.NO_WRAP)
    }
}
