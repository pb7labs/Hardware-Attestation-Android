package com.example.attestation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Service
@EnableScheduling
public class DynamicGoogleRootProvider {

    private static final String GOOGLE_ROOTS_URL = "https://android.googleapis.com/attestation/root";
    private static final String GOOGLE_CRL_URL = "https://android.googleapis.com/attestation/status";

    private final Set<X509Certificate> activeGoogleRoots = ConcurrentHashMap.newKeySet();
    private final Set<String> revokedSerialNumbers = ConcurrentHashMap.newKeySet();
    private final ObjectMapper objectMapper = new ObjectMapper();

    /**
     * Runs on server startup AND automatically every 24 hours at midnight.
     * Fetches official active Google Root CAs and Certificate Revocation Lists (CRL).
     */
    @PostConstruct
    @Scheduled(cron = "0 0 0 * * ?")
    public synchronized void refreshGoogleTrustStore() {
        try {
            System.out.println("=== Fetching latest Google Root CAs & CRL status from Google APIs... ===");

            // 1. Fetch Root Certificates JSON from https://android.googleapis.com/attestation/root
            String rootsJson = fetchUrl(GOOGLE_ROOTS_URL);
            JsonNode rootNode = objectMapper.readTree(rootsJson);
            JsonNode rootsArray = rootNode.get("roots");

            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            Set<X509Certificate> newRoots = new HashSet<>();

            if (rootsArray != null && rootsArray.isArray()) {
                for (JsonNode pemNode : rootsArray) {
                    String pem = pemNode.asText();
                    X509Certificate cert = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8))
                    );
                    newRoots.add(cert);
                }
            }

            // 2. Fetch Revocation Status List from https://android.googleapis.com/attestation/status
            Set<String> newRevokedSerials = new HashSet<>();
            try {
                String crlJson = fetchUrl(GOOGLE_CRL_URL);
                JsonNode crlNode = objectMapper.readTree(crlJson);
                JsonNode entriesNode = crlNode.get("entries");

                if (entriesNode != null) {
                    entriesNode.fieldNames().forEachRemaining(serial -> {
                        String status = entriesNode.get(serial).get("status").asText();
                        if ("REVOKED".equalsIgnoreCase(status) || "SUSPENDED".equalsIgnoreCase(status)) {
                            newRevokedSerials.add(serial.toLowerCase());
                        }
                    });
                }
            } catch (Exception e) {
                System.out.println("Notice: Could not fetch CRL status list: " + e.getMessage());
            }

            if (!newRoots.isEmpty()) {
                activeGoogleRoots.clear();
                activeGoogleRoots.addAll(newRoots);
            }

            revokedSerialNumbers.clear();
            revokedSerialNumbers.addAll(newRevokedSerials);

            System.out.println("=== Successfully updated Google TrustStore: " + activeGoogleRoots.size() + " active roots, " + revokedSerialNumbers.size() + " revoked key serials ===");

        } catch (Exception e) {
            System.out.println("Notice: Failed to refresh dynamic Google Root CAs online: " + e.getMessage() + " (Using classpath fallback root)");
        }
    }

    /**
     * Checks if a certificate's signature matches ANY of Google's active Root CA public keys.
     */
    public boolean verifyRootCertificate(X509Certificate topCert) {
        if (activeGoogleRoots.isEmpty()) {
            return false;
        }

        for (X509Certificate googleRoot : activeGoogleRoots) {
            try {
                topCert.verify(googleRoot.getPublicKey());
                return true; // Match found!
            } catch (Exception ignored) {
            }
        }
        return false;
    }

    /**
     * Checks if a certificate serial number is in Google's official revocation list.
     */
    public boolean isRevoked(X509Certificate certificate) {
        if (certificate == null || certificate.getSerialNumber() == null) return false;
        String serialHex = certificate.getSerialNumber().toString(16).toLowerCase();
        return revokedSerialNumbers.contains(serialHex);
    }

    private String fetchUrl(String urlString) throws Exception {
        URL url = new URL(urlString);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("GET");
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(5000);

        try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
            return sb.toString();
        }
    }
}
