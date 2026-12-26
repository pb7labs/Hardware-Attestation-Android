package com.example.attestation;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.UUID;

public class SecurePostController {

    public record ChallengeResponse(String challenge) {}

    public record RegisterDeviceRequest(
        String challenge,
        java.util.List<String> certificateChain
    ) {}

    public record RegisterDeviceResponse(
        String status,
        String message,
        String attestationToken,
        String securityLevel,
        String packageName
    ) {}

    public record SecurePostResponse(
        String status,
        String message,
        long verifiedTimestamp
    ) {}

    @RestController
    @RequestMapping("/api/v1")
    public static class Controller {
        private final AttestationVerificationService attestationService;

        public Controller(AttestationVerificationService attestationService) {
            this.attestationService = attestationService;
        }

        @GetMapping("/attestation/challenge")
        public ResponseEntity<ChallengeResponse> getChallenge() {
            String challenge = "CHALLENGE_" + UUID.randomUUID().toString().replace("-", "");
            System.out.println("=== [GET /attestation/challenge] Generated challenge: " + challenge);
            return ResponseEntity.ok(new ChallengeResponse(challenge));
        }

        @PostMapping("/attestation/register")
        public ResponseEntity<?> registerDevice(@RequestBody RegisterDeviceRequest request) {
            System.out.println("=== [POST /attestation/register] Received registration request with challenge: " + request.challenge());
            AttestationVerificationService.AttestationResult result = attestationService.verifyAndRegisterDevice(
                request.challenge(),
                request.certificateChain()
            );

            System.out.println("=== [POST /attestation/register] Result: isSuccess=" + result.isSuccess() + ", message=" + result.message());

            if (result.isSuccess()) {
                return ResponseEntity.ok(new RegisterDeviceResponse(
                    "SUCCESS",
                    result.message(),
                    result.attestationToken(),
                    result.securityLevel(),
                    result.packageName()
                ));
            } else {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    Map.of(
                        "status", "FAILED",
                        "error_code", result.errorCode() != null ? result.errorCode() : "ATTESTATION_FAILED",
                        "message", result.message()
                    )
                );
            }
        }

        @RequestMapping(value = "/post/secure-submit", method = RequestMethod.POST)
        public ResponseEntity<?> secureSubmit(
            @RequestHeader(value = "X-Attestation-Token", required = false) String attestationTokenHeader,
            @RequestHeader(value = "X-Timestamp", required = false) String timestampHeader,
            @RequestHeader(value = "X-Nonce", required = false) String nonceHeader,
            @RequestHeader(value = "X-Signature", required = false) String signatureHeader,
            HttpServletRequest request
        ) {
            System.out.println("=== [POST /post/secure-submit] Incoming Request ===");

            if (attestationTokenHeader == null) {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error_code", "MISSING_HEADER", "message", "Missing X-Attestation-Token header"));
            }
            if (timestampHeader == null) {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error_code", "MISSING_HEADER", "message", "Missing X-Timestamp header"));
            }
            if (nonceHeader == null) {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error_code", "MISSING_HEADER", "message", "Missing X-Nonce header"));
            }
            if (signatureHeader == null) {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error_code", "MISSING_HEADER", "message", "Missing X-Signature header"));
            }

            try {
                String requestBody = request.getReader().lines().reduce("", (accumulator, actual) -> accumulator + actual);

                String canonicalDataToSign = timestampHeader + "|" + nonceHeader + "|" + requestBody;

                AttestationVerificationService.AttestationResult verificationResult = attestationService.verifyRequestSignature(
                    attestationTokenHeader,
                    timestampHeader,
                    nonceHeader,
                    canonicalDataToSign,
                    signatureHeader
                );

                System.out.println("=== [POST /post/secure-submit] Verification Result: isSuccess=" + verificationResult.isSuccess() + ", message=" + verificationResult.message());

                if (verificationResult.isSuccess()) {
                    return ResponseEntity.ok(new SecurePostResponse(
                        "SUCCESS",
                        "Stateless Request Authenticated & Verified (Zero DB Storage)",
                        System.currentTimeMillis()
                    ));
                } else {
                    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                        Map.of(
                            "status", "REJECTED",
                            "error_code", verificationResult.errorCode() != null ? verificationResult.errorCode() : "VERIFICATION_FAILED",
                            "message", verificationResult.message()
                        )
                    );
                }
            } catch (Exception e) {
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error_code", "SERVER_ERROR", "message", e.getMessage()));
            }
        }
    }
}
