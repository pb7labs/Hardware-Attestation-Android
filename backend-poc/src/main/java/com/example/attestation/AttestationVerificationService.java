package com.example.attestation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AttestationVerificationService {

    public record AttestationResult(
        boolean isSuccess,
        String errorCode,
        String message,
        String attestationToken,
        String securityLevel,
        String packageName
    ) {
        public static AttestationResult success(String message, String attestationToken, String securityLevel, String packageName) {
            return new AttestationResult(true, null, message, attestationToken, securityLevel, packageName);
        }

        public static AttestationResult failure(String errorCode, String message) {
            return new AttestationResult(false, errorCode, message, null, null, null);
        }
    }

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final Set<String> usedNonces = ConcurrentHashMap.newKeySet();
    private final DynamicGoogleRootProvider dynamicRootProvider;
    private X509Certificate fallbackGoogleRootCert;

    public static final String EXPECTED_PACKAGE_NAME = "com.pbseventechnologies.plusup";
    private static final long MAX_TIMESTAMP_SKEW_MS = 60_000L; // 60 seconds
    private static final long TOKEN_VALIDITY_MS = 7 * 24 * 60 * 60 * 1000L; // 7 Days
    private static final String SERVER_SECRET = "StatelessAttestationSecretKey_2026_PlusUp_Secure_HMAC";

    public AttestationVerificationService(DynamicGoogleRootProvider dynamicRootProvider) {
        this.dynamicRootProvider = dynamicRootProvider;
    }

    @PostConstruct
    public void init() {
        try (InputStream is = getClass().getResourceAsStream("/certs/GoogleRootCA.crt")) {
            if (is != null) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                this.fallbackGoogleRootCert = (X509Certificate) cf.generateCertificate(is);
                System.out.println("=== Fallback Google Hardware Attestation Root CA loaded from classpath ===");
            }
        } catch (Exception e) {
            System.out.println("Notice: Could not load fallback GoogleRootCA.crt: " + e.getMessage());
        }
    }

    public AttestationResult verifyAndRegisterDevice(String challenge, List<String> certificateChainPemList) {
        try {
            if (certificateChainPemList == null || certificateChainPemList.isEmpty()) {
                System.out.println("--> Registration Failed: Certificate chain is empty");
                return AttestationResult.failure("EMPTY_CERT_CHAIN", "Certificate chain is empty");
            }

            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
            List<X509Certificate> certChain = new ArrayList<>();
            for (String pem : certificateChainPemList) {
                certChain.add((X509Certificate) certFactory.generateCertificate(
                    new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8))
                ));
            }

            // 0. Check for Revoked Certificates in Chain
            for (X509Certificate cert : certChain) {
                if (dynamicRootProvider.isRevoked(cert)) {
                    System.out.println("--> Registration Failed: Certificate in chain is REVOKED by Google!");
                    return AttestationResult.failure("REVOKED_CERTIFICATE", "Certificate in chain has been revoked by Google");
                }
            }

            // 1. Verify certificate chain validity (step by step)
            for (int i = 0; i < certChain.size() - 1; i++) {
                X509Certificate cert = certChain.get(i);
                X509Certificate parentCert = certChain.get(i + 1);
                try {
                    cert.verify(parentCert.getPublicKey());
                } catch (Exception e) {
                    System.out.println("--> Registration Failed: Cert chain verification failed at step " + i + ": " + e.getMessage());
                    return AttestationResult.failure("INVALID_CERT_CHAIN", "Certificate chain verification failed at step " + i + ": " + e.getMessage());
                }
            }

            // 1b. Verify top-level root certificate against Dynamic Google Roots or Fallback
            X509Certificate topCert = certChain.get(certChain.size() - 1);
            boolean isRootVerified = dynamicRootProvider.verifyRootCertificate(topCert);
            if (!isRootVerified && fallbackGoogleRootCert != null) {
                try {
                    topCert.verify(fallbackGoogleRootCert.getPublicKey());
                    isRootVerified = true;
                } catch (Exception ignored) {}
            }

            if (isRootVerified) {
                System.out.println("--> Root Certificate verified against active Google Root CA!");
            } else {
                System.out.println("--> Root Cert Verification Notice: Software or Emulator Root Certificate");
            }

            X509Certificate leafCert = certChain.get(0);

            // 2. Parse Android Key Attestation Extension
            AttestationExtensionParser.ParsedAttestationRecord attestationRecord = AttestationExtensionParser.parse(leafCert);
            if (attestationRecord == null) {
                System.out.println("--> Registration Failed: Attestation extension missing");
                return AttestationResult.failure("MISSING_ATTESTATION_EXT", "Attestation extension missing in leaf certificate");
            }

            // 3. Verify Challenge
            String actualChallenge = new String(attestationRecord.attestationChallenge(), StandardCharsets.UTF_8);
            if (!actualChallenge.equals(challenge)) {
                System.out.println("--> Registration Failed: Challenge mismatch. Expected: " + challenge + ", Got: " + actualChallenge);
                return AttestationResult.failure("CHALLENGE_MISMATCH", "Challenge mismatch. Expected: " + challenge + ", Got: " + actualChallenge);
            }

            // 4. Verify Package Name
            if (!attestationRecord.packageNames().isEmpty() && !attestationRecord.packageNames().contains(EXPECTED_PACKAGE_NAME)) {
                System.out.println("--> Registration Failed: Package name mismatch: " + attestationRecord.packageNames());
                return AttestationResult.failure("PACKAGE_NAME_MISMATCH", "Package name mismatch. Found: " + attestationRecord.packageNames() + ", Expected: " + EXPECTED_PACKAGE_NAME);
            }

            // 5. Create STATELESS Attestation Token
            PublicKey leafPublicKey = leafCert.getPublicKey();
            String publicKeyBase64 = Base64.getEncoder().encodeToString(leafPublicKey.getEncoded());

            String attestationToken = createSignedAttestationToken(
                publicKeyBase64,
                System.currentTimeMillis() + TOKEN_VALIDITY_MS
            );

            System.out.println("--> Registration SUCCESS: Attestation Token created (" + attestationToken.substring(0, Math.min(30, attestationToken.length())) + "...)");

            String packageName = attestationRecord.packageNames().isEmpty() ? EXPECTED_PACKAGE_NAME : attestationRecord.packageNames().get(0);
            return AttestationResult.success("Stateless Attestation Token successfully issued (0 DB storage used)", attestationToken, attestationRecord.attestationSecurityLevel(), packageName);

        } catch (Exception e) {
            System.out.println("--> Registration Exception: " + e.getMessage());
            return AttestationResult.failure("SERVER_ERROR", "Attestation processing error: " + e.getMessage());
        }
    }

    public AttestationResult verifyRequestSignature(
        String attestationToken,
        String timestampStr,
        String nonce,
        String canonicalDataToSign,
        String signatureBase64
    ) {
        // 1. Unpack & Verify Stateless Attestation Token
        TokenVerificationResult tokenResult = extractAndVerifyPublicKeyFromToken(attestationToken);
        if (!tokenResult.isSuccess()) {
            System.out.println("--> Verification Failed: Token error - " + tokenResult.errorCode());
            return AttestationResult.failure(tokenResult.errorCode(), tokenResult.message());
        }

        PublicKey publicKey = tokenResult.publicKey();

        // 2. Check Timestamp Skew
        Long timestamp = parseLongOrNull(timestampStr);
        if (timestamp == null) {
            System.out.println("--> Verification Failed: Invalid timestamp header format '" + timestampStr + "'");
            return AttestationResult.failure("INVALID_TIMESTAMP_FORMAT", "Invalid timestamp header format");
        }

        long currentMs = System.currentTimeMillis();
        long skew = Math.abs(currentMs - timestamp);
        if (skew > MAX_TIMESTAMP_SKEW_MS) {
            System.out.println("--> Verification Failed: Timestamp expired/skewed (skew=" + skew + "ms, max=" + MAX_TIMESTAMP_SKEW_MS + "ms)");
            return AttestationResult.failure("TIMESTAMP_EXPIRED", "Request timestamp expired or skewed beyond allowed 60s limit (skew: " + skew + "ms)");
        }

        // 3. Check Anti-Replay Nonce
        if (!usedNonces.add(nonce)) {
            System.out.println("--> Verification Failed: Replay attack detected on nonce " + nonce);
            return AttestationResult.failure("REPLAY_ATTACK", "Replay attack detected: Nonce " + nonce + " has already been used");
        }

        // 4. Verify ECDSA Signature
        try {
            byte[] sigBytes = Base64.getDecoder().decode(signatureBase64);
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initVerify(publicKey);
            signature.update(canonicalDataToSign.getBytes(StandardCharsets.UTF_8));

            boolean isValid = signature.verify(sigBytes);
            if (isValid) {
                System.out.println("--> Verification SUCCESS: Signature verified successfully!");
                return AttestationResult.success("Stateless Request Signature Verified", attestationToken, null, null);
            } else {
                System.out.println("--> Verification Failed: ECDSA signature.verify() returned false!");
                return AttestationResult.failure("INVALID_SIGNATURE", "Cryptographic signature verification failed (Tampered Request)");
            }
        } catch (Exception e) {
            System.out.println("--> Verification Exception: " + e.getMessage());
            return AttestationResult.failure("SIGNATURE_ERROR", "Signature verification exception: " + e.getMessage());
        }
    }

    private String createSignedAttestationToken(String publicKeyBase64, long expirationMs) throws Exception {
        Map<String, Object> payloadMap = new HashMap<>();
        payloadMap.put("pub", publicKeyBase64);
        payloadMap.put("exp", expirationMs);
        payloadMap.put("pkg", EXPECTED_PACKAGE_NAME);

        String payloadJson = objectMapper.writeValueAsString(payloadMap);
        String encodedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        String hmacSignature = computeHmacSha256(encodedPayload, SERVER_SECRET);

        return encodedPayload + "." + hmacSignature;
    }

    public record TokenVerificationResult(boolean isSuccess, String errorCode, String message, PublicKey publicKey) {}

    private TokenVerificationResult extractAndVerifyPublicKeyFromToken(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 2) {
                return new TokenVerificationResult(false, "TOKEN_MALFORMED", "Token format invalid (expected header.signature)", null);
            }

            String encodedPayload = parts[0];
            String providedSignature = parts[1];

            // Verify HMAC Signature using Server Secret
            String expectedSignature = computeHmacSha256(encodedPayload, SERVER_SECRET);
            if (!providedSignature.equals(expectedSignature)) {
                return new TokenVerificationResult(false, "TOKEN_TAMPERED", "Token HMAC signature mismatch", null);
            }

            byte[] decodedPayloadBytes = Base64.getUrlDecoder().decode(encodedPayload);
            String payloadJson = new String(decodedPayloadBytes, StandardCharsets.UTF_8);
            JsonNode jsonNode = objectMapper.readTree(payloadJson);

            long exp = jsonNode.get("exp").asLong();
            if (System.currentTimeMillis() > exp) {
                return new TokenVerificationResult(false, "TOKEN_EXPIRED", "Attestation Token has expired", null);
            }

            String pubBase64 = jsonNode.get("pub").asText();
            byte[] pubBytes = Base64.getDecoder().decode(pubBase64);
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(pubBytes);

            PublicKey publicKey = KeyFactory.getInstance("EC").generatePublic(keySpec);
            return new TokenVerificationResult(true, null, "Token valid", publicKey);
        } catch (Exception e) {
            return new TokenVerificationResult(false, "TOKEN_INVALID", "Failed to parse token: " + e.getMessage(), null);
        }
    }

    private String computeHmacSha256(String data, String secret) throws Exception {
        SecretKeySpec secretKeySpec = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(secretKeySpec);
        byte[] hmacBytes = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hmacBytes);
    }

    private Long parseLongOrNull(String val) {
        try {
            return Long.parseLong(val);
        } catch (Exception e) {
            return null;
        }
    }
}
