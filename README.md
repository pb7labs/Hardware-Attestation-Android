# 🛡️ Android Key Attestation & Secure POST API Authorization (POC)

An end-to-end Proof of Concept (POC) demonstrating how to secure and authorize **POST APIs without requiring user sign-in / login** in Android applications.

> 🌐 **Live Interactive Visualizer**: [Click here to view the Interactive Guide & Attack Simulator](https://htmlpreview.github.io/?https://github.com/pb7labs/Hardware-Attestation-Android/blob/main/poc-interactive.html)

By leveraging **Android Hardware Key Attestation** (`AndroidKeyStore`) and a **Stateless Token Architecture**, the server cryptographically verifies that POST request payloads originate from an authentic build of your app running on genuine Android hardware—**without requiring user accounts or storing key state on the server**.

---

## 🌟 Key Features

* **🔐 Hardware Root of Trust**: Keys are generated inside isolated hardware (TEE / StrongBox). Private keys can never be extracted or exported.
* **📱 No User Login Required**: Authorizes API requests based on app and device integrity rather than user credentials.
* **⚡ Stateless Server Architecture (Zero DB)**: The Spring Boot server stores **0 bytes** in database or RAM. Public keys are safely packaged into server-signed `Attestation-Tokens`.
* **🛡️ Comprehensive Protection**:
  * **Anti-Payload Tampering**: ECDSA signature calculated over `Timestamp + Nonce + PayloadBody`.
  * **Anti-Replay Attack**: Server enforces unique `X-Nonce` values.
  * **Anti-Time Delay**: Enforces strict 60-second timestamp drift limits (`X-Timestamp`).
  * **Infinite Loop Guard**: Single-attempt retry limit prevents loops during MitM attacks.
* **☕ Pure Java 17 Spring Boot Backend**: Containerized using Docker for zero-friction local testing.
* **📱 Jetpack Compose Android UI**: Interactive test console to trigger key generation, valid POST requests, and simulated security attacks.
* **🌐 Interactive Web Visualizer**: Includes `poc-interactive.html` for a visual step-by-step presentation of the architecture and attack simulations.

---

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                              Android App (:app)                                 │
│                                                                                 │
│  1. Request dynamic challenge nonce from /api/v1/attestation/challenge          │
│  2. KeyAttestationManager generates EC KeyPair inside AndroidKeyStore           │
│  3. Sends Certificate Chain to /api/v1/attestation/register                      │
│  4. Receives Stateless Server-Signed Attestation-Token                          │
│  5. Signs POST payload with SHA256withECDSA                                     │
│  6. Transmits request to /api/v1/post/secure-submit with security headers       │
└────────────────────────────────────────┬────────────────────────────────────────┘
                                         │ HTTP / JSON
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                      Spring Boot Java 17 Backend (Docker)                       │
│                                                                                 │
│  1. DynamicGoogleRootProvider fetches active Google Root CAs & CRL status        │
│  2. AttestationExtensionParser decodes ASN.1 OID 1.3.6.1.4.1.11129.2.1.17       │
│     - Verifies Cert Chain signatures back to Google Root CA                     │
│     - Verifies Package Name (com.pbseventechnologies.plusup)                   │
│     - Verifies Challenge Nonce                                                  │
│  3. Issues Stateless Attestation-Token containing Encrypted Public Key          │
│  4. SecurePostController validates request signature using token's Public Key   │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start Guide

### Prerequisites
* **Docker Desktop** installed and running on your computer.
* **Android Studio** with Android SDK (API Level 24+).
* Java 17 JDK (included with Docker build).

---

### Step 1: Start the Spring Boot Java Backend
Open a terminal in the root project folder and run:

```bash
cd backend-poc
docker compose up --build
```

> **Verify Backend**:
> Once started, Spring Boot will be running on port `8080`.
> Test in terminal:
> ```bash
> curl http://localhost:8080/api/v1/attestation/challenge
> ```
> Expected output: `{"challenge":"CHALLENGE_a1b2c3..."}`

---

### Step 2: Run the Android App

1. Open the project in **Android Studio**.
2. Launch the app on an **Android Emulator** or physical device connected via USB/Wi-Fi.

#### 🌐 Network Configuration Tip:
* **Android Emulator**: Leave default `http://10.0.2.2:8080` (`10.0.2.2` routes to host machine `localhost`).
* **Physical Device**: Replace `10.0.2.2` with your Mac's Wi-Fi IP address (e.g. `http://192.168.1.50:8080`).

---

### Step 3: Run Test Scenarios in the App

1. **Tap "1. Perform Hardware Key Attestation"**:
   - The app fetches a dynamic challenge from Docker.
   - Generates an EC key in `AndroidKeyStore`.
   - Sends the certificate chain to Docker.
   - Docker verifies Google Root CA and issues a server-signed **Stateless Attestation Token**.

2. **Tap "2. Send Valid Signed POST Request"**:
   - The app signs `Timestamp + Nonce + PayloadBody` using the hardware private key.
   - Docker unpacks the token, extracts the public key, and verifies the ECDSA signature.
   - Returns `200 OK: Stateless Request Authenticated & Verified`.

3. **Tap "3. Simulate Attack (Send Tampered Signature)"**:
   - The app intentionally corrupts signature bytes to simulate payload forgery.
   - Docker detects signature failure and rejects request with `401 Unauthorized`.

---

## 📊 Interactive Web Visualizer (`poc-interactive.html`)

An interactive visualizer is included in the project root:

```bash
open poc-interactive.html
```

Double-click `poc-interactive.html` or open it in any web browser (Chrome/Safari/Edge/Firefox) to explore:
* **Interactive Sequence Diagram**: Click through each phase of the authorization flow.
* **Component Deep Dives**: Learn how the Android Enclave, Certificate Chains, and HMAC Tokens function.
* **Attack Simulator**: Test simulated replay attacks, tampered payloads, and forged tokens in an interactive sandbox.

---

## 📁 Project Structure

```text
.
├── README.md                      # Complete Project Documentation
├── poc-interactive.html           # Interactive Browser-based Flow Visualizer
├── app/                           # Android Single Module Application (:app)
│   └── src/main/java/com/pbseventechnologies/plusup/
│       ├── MainActivity.kt        # App Entry Point
│       ├── security/
│       │   ├── KeyAttestationManager.kt   # AndroidKeyStore EC Key & Signing
│       │   └── AttestationRepository.kt # Network & Token Management
│       └── ui/
│           └── KeyAttestationPocScreen.kt # Jetpack Compose Interactive Console
└── backend-poc/                   # Spring Boot Java 17 Backend
    ├── Dockerfile                 # Multi-stage Docker build
    ├── docker-compose.yml         # Container configuration
    └── src/main/java/com/example/attestation/
        ├── KeyAttestationBackendApplication.java # Spring Boot Entry Point
        ├── DynamicGoogleRootProvider.java        # Dynamic Root CA & CRL Manager
        ├── AttestationExtensionParser.java       # ASN.1 Attestation Ext. Parser
        ├── AttestationVerificationService.java   # Cert Chain & Signature Verifier
        └── SecurePostController.java             # REST Controller Endpoints
```

---

## 🛡️ Threat Mitigation Matrix

| Security Threat | How it is Prevented |
| :--- | :--- |
| **API Endpoint Abuse via Postman/Scripts** | **Blocked**: Attacker lacks the hardware private key inside the Android security enclave. |
| **APK Reverse Engineering & Hardcoded Secrets** | **Blocked**: Zero hardcoded secrets in app; key generation & signing occur at runtime inside TEE/StrongBox. |
| **Man-In-The-Middle (MitM) Payload Modification** | **Blocked**: Changing any payload byte invalidates the ECDSA signature. |
| **Replay Attack (Re-sending past requests)** | **Blocked**: Server enforces single-use random UUIDs (`X-Nonce`). |
| **Delayed Attack (Re-sending later)** | **Blocked**: Server rejects requests with timestamp drift > 60 seconds (`X-Timestamp`). |
| **No User Login Requirement** | **Supported**: Authenticates app integrity and device hardware without requiring user credentials. |
