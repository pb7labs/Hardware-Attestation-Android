package com.example.attestation;

import org.bouncycastle.asn1.*;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

public class AttestationExtensionParser {
    private static final String KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final int TAG_ATTESTATION_APPLICATION_ID = 709;

    public record ParsedAttestationRecord(
        int attestationVersion,
        String attestationSecurityLevel,
        int keymasterVersion,
        String keymasterSecurityLevel,
        byte[] attestationChallenge,
        List<String> packageNames,
        List<byte[]> signatureDigests
    ) {}

    public static ParsedAttestationRecord parse(X509Certificate cert) {
        try {
            byte[] extensionValue = cert.getExtensionValue(KEY_ATTESTATION_OID);
            if (extensionValue == null) return null;

            ASN1InputStream octetStream = new ASN1InputStream(extensionValue);
            ASN1OctetString octetString = (ASN1OctetString) octetStream.readObject();
            if (octetString == null) return null;

            ASN1InputStream recordStream = new ASN1InputStream(octetString.getOctets());
            ASN1Sequence seq = (ASN1Sequence) recordStream.readObject();
            if (seq == null || seq.size() < 8) return null;

            int attestationVersion = ((ASN1Integer) seq.getObjectAt(0)).getValue().intValue();
            int attestationSecLevelEnum = ((ASN1Enumerated) seq.getObjectAt(1)).getValue().intValue();
            int keymasterVersion = ((ASN1Integer) seq.getObjectAt(2)).getValue().intValue();
            int keymasterSecLevelEnum = ((ASN1Enumerated) seq.getObjectAt(3)).getValue().intValue();
            byte[] attestationChallenge = ((ASN1OctetString) seq.getObjectAt(4)).getOctets();

            ASN1Sequence softwareEnforced = (ASN1Sequence) seq.getObjectAt(6);
            ASN1Sequence teeEnforced = (ASN1Sequence) seq.getObjectAt(7);

            List<String> packageNames = new ArrayList<>();
            List<byte[]> signatureDigests = new ArrayList<>();

            parseAuthorizationList(softwareEnforced, packageNames, signatureDigests);
            parseAuthorizationList(teeEnforced, packageNames, signatureDigests);

            return new ParsedAttestationRecord(
                attestationVersion,
                securityLevelToString(attestationSecLevelEnum),
                keymasterVersion,
                securityLevelToString(keymasterSecLevelEnum),
                attestationChallenge,
                packageNames,
                signatureDigests
            );
        } catch (Exception e) {
            return null;
        }
    }

    private static void parseAuthorizationList(ASN1Sequence authList, List<String> packageNames, List<byte[]> signatureDigests) {
        if (authList == null) return;
        for (int i = 0; i < authList.size(); i++) {
            ASN1Encodable obj = authList.getObjectAt(i);
            if (obj instanceof ASN1TaggedObject taggedObj) {
                if (taggedObj.getTagNo() == TAG_ATTESTATION_APPLICATION_ID) {
                    ASN1OctetString appOctetString = (ASN1OctetString) taggedObj.getBaseObject();
                    if (appOctetString != null) {
                        parseAttestationApplicationId(appOctetString.getOctets(), packageNames, signatureDigests);
                    }
                }
            }
        }
    }

    private static void parseAttestationApplicationId(byte[] bytes, List<String> packageNames, List<byte[]> signatureDigests) {
        try {
            ASN1InputStream stream = new ASN1InputStream(bytes);
            ASN1Sequence seq = (ASN1Sequence) stream.readObject();
            if (seq == null || seq.size() < 2) return;

            ASN1Set packageInfoSet = (ASN1Set) seq.getObjectAt(0);
            if (packageInfoSet != null) {
                for (int i = 0; i < packageInfoSet.size(); i++) {
                    ASN1Sequence pkgSeq = (ASN1Sequence) packageInfoSet.getObjectAt(i);
                    if (pkgSeq != null && pkgSeq.size() > 0) {
                        ASN1OctetString pkgNameOctet = (ASN1OctetString) pkgSeq.getObjectAt(0);
                        if (pkgNameOctet != null) {
                            packageNames.add(new String(pkgNameOctet.getOctets(), StandardCharsets.UTF_8));
                        }
                    }
                }
            }

            ASN1Set digestsSet = (ASN1Set) seq.getObjectAt(1);
            if (digestsSet != null) {
                for (int i = 0; i < digestsSet.size(); i++) {
                    ASN1OctetString digestOctet = (ASN1OctetString) digestsSet.getObjectAt(i);
                    if (digestOctet != null) {
                        signatureDigests.add(digestOctet.getOctets());
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static String securityLevelToString(int level) {
        return switch (level) {
            case 0 -> "Software";
            case 1 -> "TrustedEnvironment (TEE)";
            case 2 -> "StrongBox";
            default -> "Unknown (" + level + ")";
        };
    }
}
