package com.pbseventechnologies.plusup.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

sealed class ApiResult<out T> {
    data class Success<T>(val data: T) : ApiResult<T>()
    data class Error(val message: String, val statusCode: Int? = null) : ApiResult<Nothing>()
}

data class ChallengeResponse(val challenge: String)
data class AttestationRegisterResponse(val message: String, val attestationToken: String)
data class SecurePostResponse(val status: String, val message: String, val verifiedTimestamp: Long)

@Singleton
class AttestationRepository @Inject constructor(
    private val keyAttestationManager: KeyAttestationManager
) {
    // 10.0.2.2 is the Android Emulator loopback host address for local dev backend
    var baseUrl: String = "http://10.0.2.2:8080"
    
    // Stateless Token issued by server after attestation
    var cachedAttestationToken: String? = null

    /**
     * Step 1: Fetch dynamic attestation challenge nonce from backend.
     */
    suspend fun fetchChallenge(): ApiResult<ChallengeResponse> = withContext(Dispatchers.IO) {
        try {
            val url = URL("$baseUrl/api/v1/attestation/challenge")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
            }

            val code = conn.responseCode
            if (code == HttpURLConnection.HTTP_OK) {
                val responseText = conn.inputStream.bufferedReader().use(BufferedReader::readText)
                val json = JSONObject(responseText)
                ApiResult.Success(ChallengeResponse(json.getString("challenge")))
            } else {
                ApiResult.Error("Failed to fetch challenge", code)
            }
        } catch (e: Exception) {
            ApiResult.Error("Network error: ${e.localizedMessage}")
        }
    }

    /**
     * Step 2: Perform Stateless Key Attestation registration with backend.
     * Obtains a server-signed Attestation Token. ZERO DB storage on server!
     */
    suspend fun registerAttestedKey(challenge: String): ApiResult<AttestationRegisterResponse> = withContext(Dispatchers.IO) {
        try {
            val (certChainPemList, _) = keyAttestationManager.generateKeyWithAttestation(challenge.toByteArray(Charsets.UTF_8))

            val payloadJson = JSONObject().apply {
                put("challenge", challenge)
                put("certificateChain", JSONArray(certChainPemList))
            }

            val url = URL("$baseUrl/api/v1/attestation/register")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                setRequestProperty("Content-Type", "application/json")
                doOutput = true
                connectTimeout = 5000
                readTimeout = 5000
            }

            OutputStreamWriter(conn.outputStream).use { it.write(payloadJson.toString()) }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val responseText = stream?.bufferedReader()?.use(BufferedReader::readText) ?: ""

            if (code == HttpURLConnection.HTTP_OK) {
                val json = JSONObject(responseText)
                val token = json.getString("attestationToken")
                cachedAttestationToken = token
                ApiResult.Success(
                    AttestationRegisterResponse(
                        message = json.optString("message", "Stateless Token issued successfully"),
                        attestationToken = token
                    )
                )
            } else {
                ApiResult.Error(responseText.ifEmpty { "Registration failed with status code $code" }, code)
            }
        } catch (e: Exception) {
            ApiResult.Error("Registration error: ${e.localizedMessage}")
        }
    }

    /**
     * Step 3: Send a Stateless Secure POST request using the Attestation Token & Hardware Signature.
     * @param tamperSignature If true, intentionally sends a corrupted signature to test backend enforcement.
     */
    suspend fun sendSecurePost(
        postContent: String,
        tamperSignature: Boolean = false
    ): ApiResult<SecurePostResponse> = withContext(Dispatchers.IO) {
        try {
            if (!keyAttestationManager.hasKey()) {
                return@withContext ApiResult.Error("No hardware key present. Please register key first.")
            }

            val token = cachedAttestationToken
                ?: return@withContext ApiResult.Error("No Stateless Attestation Token present. Perform registration first.")

            val timestamp = System.currentTimeMillis().toString()
            val nonce = UUID.randomUUID().toString()

            val bodyJson = JSONObject().apply {
                put("content", postContent)
                put("author", "AndroidAppClient")
            }.toString()

            // Canonical String To Sign: timestamp|nonce|body
            val canonicalDataToSign = "$timestamp|$nonce|$bodyJson"

            var signature = keyAttestationManager.signData(canonicalDataToSign)

            if (tamperSignature) {
                // Modify signature bytes to simulate attacker payload tampering
                signature += "_INVALID"
            }

            val url = URL("$baseUrl/api/v1/post/secure-submit")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("X-Attestation-Token", token)
                setRequestProperty("X-Timestamp", timestamp)
                setRequestProperty("X-Nonce", nonce)
                setRequestProperty("X-Signature", signature)
                doOutput = true
                connectTimeout = 5000
                readTimeout = 5000
            }

            OutputStreamWriter(conn.outputStream).use { it.write(bodyJson) }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val responseText = stream?.bufferedReader()?.use(BufferedReader::readText) ?: ""

            if (code == HttpURLConnection.HTTP_OK) {
                val json = JSONObject(responseText)
                ApiResult.Success(
                    SecurePostResponse(
                        status = json.optString("status", "SUCCESS"),
                        message = json.optString("message", "Verified"),
                        verifiedTimestamp = json.optLong("verifiedTimestamp", 0L)
                    )
                )
            } else {
                ApiResult.Error("Server Rejected ($code): $responseText", code)
            }
        } catch (e: Exception) {
            ApiResult.Error("POST Error: ${e.localizedMessage}")
        }
    }

    /**
     * Resilient wrapper around `sendSecurePost` to prevent Infinite Retry Loops.
     */
    suspend fun sendSecurePostWithRetry(
        postContent: String,
        tamperSignature: Boolean = false,
        attempt: Int = 1
    ): ApiResult<SecurePostResponse> {
        val result = sendSecurePost(postContent, tamperSignature)

        // Only attempt automatic re-attestation ONCE (when attempt == 1 and HTTP status is 401 Unauthorized)
        if (result is ApiResult.Error && result.statusCode == HttpURLConnection.HTTP_UNAUTHORIZED && attempt < 2) {
            println("--> HTTP 401 Unauthorized encountered. Attempting 1-time automatic re-attestation (Attempt $attempt/2)...")

            val challengeResult = fetchChallenge()
            if (challengeResult is ApiResult.Success) {
                val registerResult = registerAttestedKey(challengeResult.data.challenge)
                if (registerResult is ApiResult.Success) {
                    println("--> Re-attestation successful. Retrying POST request (Attempt 2/2)...")
                    // Retry ONCE with attempt = 2 (hard cap prevents infinite loops)
                    return sendSecurePostWithRetry(postContent, tamperSignature, attempt = 2)
                }
            }
        }

        // Return result if request succeeded OR if retry attempt count is exhausted
        return result
    }
}
