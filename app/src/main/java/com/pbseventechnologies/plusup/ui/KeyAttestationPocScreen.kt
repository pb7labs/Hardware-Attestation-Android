package com.pbseventechnologies.plusup.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.pbseventechnologies.plusup.security.ApiResult
import com.pbseventechnologies.plusup.security.AttestationRepository
import com.pbseventechnologies.plusup.security.KeyAttestationManager
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KeyAttestationPocScreen(
    attestationRepository: AttestationRepository,
    keyAttestationManager: KeyAttestationManager,
    modifier: Modifier = Modifier
) {
    val coroutineScope = rememberCoroutineScope()
    val scrollState = rememberScrollState()

    var backendUrl by remember { mutableStateOf("http://10.0.2.2:8080") }
    var currentToken by remember { mutableStateOf(attestationRepository.cachedAttestationToken ?: "No Token (Not Registered)") }
    var postContent by remember { mutableStateOf("Device Event Payload: Status Normal") }
    var logs by remember { mutableStateOf(listOf("Ready to perform Key Attestation POC.")) }
    var isLoading by remember { mutableStateOf(false) }

    fun addLog(msg: String) {
        logs = logs + "[${System.currentTimeMillis() % 100000}] $msg"
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Key Attestation Authorization POC", fontWeight = FontWeight.Bold) }
            )
        }
    ) { padding ->
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(scrollState),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Section 1: Connection & Config
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Backend & Token Status (Zero Server DB)", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)

                    OutlinedTextField(
                        value = backendUrl,
                        onValueChange = {
                            backendUrl = it
                            attestationRepository.baseUrl = it
                        },
                        label = { Text("Spring Boot Backend URL") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )

                    Text(
                        text = "Attestation Token (Signed by Server Secret):",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = currentToken,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 3
                    )
                }
            }

            // Section 2: Actions
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Attestation & POST Request Actions", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)

                    // Step 1: Perform Attestation
                    Button(
                        onClick = {
                            coroutineScope.launch {
                                isLoading = true
                                addLog("Fetching challenge from backend...")
                                when (val challengeRes = attestationRepository.fetchChallenge()) {
                                    is ApiResult.Success -> {
                                        val challenge = challengeRes.data.challenge
                                        addLog("Received Challenge: $challenge")
                                        addLog("Performing Key Attestation & Requesting Token...")
                                        when (val regRes = attestationRepository.registerAttestedKey(challenge)) {
                                            is ApiResult.Success -> {
                                                currentToken = regRes.data.attestationToken
                                                addLog("SUCCESS: ${regRes.data.message}")
                                                addLog("Issued Token: $currentToken")
                                            }
                                            is ApiResult.Error -> {
                                                addLog("ERROR: ${regRes.message}")
                                            }
                                        }
                                    }
                                    is ApiResult.Error -> {
                                        addLog("ERROR fetching challenge: ${challengeRes.message}")
                                    }
                                }
                                isLoading = false
                            }
                        },
                        enabled = !isLoading,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("1. Perform Hardware Key Attestation")
                    }

                    OutlinedTextField(
                        value = postContent,
                        onValueChange = { postContent = it },
                        label = { Text("POST Request Payload Body") },
                        modifier = Modifier.fillMaxWidth()
                    )

                    // Step 2: Send Valid Signed POST
                    Button(
                        onClick = {
                            coroutineScope.launch {
                                isLoading = true
                                addLog("Signing POST request with Hardware Key...")
                                when (val res = attestationRepository.sendSecurePostWithRetry(postContent, tamperSignature = false)) {
                                    is ApiResult.Success -> {
                                        addLog("SUCCESS (200 OK): ${res.data.message}")
                                    }
                                    is ApiResult.Error -> {
                                        addLog("REJECTED (${res.statusCode ?: "Error"}): ${res.message}")
                                    }
                                }
                                isLoading = false
                            }
                        },
                        enabled = !isLoading,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0F, 0.5f, 0.2f))
                    ) {
                        Text("2. Send Valid Signed POST Request")
                    }

                    // Step 3: Simulate Attack (Tampered Signature)
                    Button(
                        onClick = {
                            coroutineScope.launch {
                                isLoading = true
                                addLog("SIMULATING ATTACK: Tampering signature bytes...")
                                when (val res = attestationRepository.sendSecurePost(postContent, tamperSignature = true)) {
                                    is ApiResult.Success -> {
                                        addLog("UNEXPECTED SUCCESS: Backend accepted tampered request!")
                                    }
                                    is ApiResult.Error -> {
                                        addLog("EXPECTED REJECTION (${res.statusCode ?: "Denied"}): ${res.message}")
                                    }
                                }
                                isLoading = false
                            }
                        },
                        enabled = !isLoading,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                    ) {
                        Text("3. Simulate Attack (Send Tampered Signature)")
                    }
                }
            }

            // Section 3: Audit Console Log
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Audit Console Log", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                        TextButton(onClick = { logs = emptyList() }) {
                            Text("Clear")
                        }
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(200.dp)
                            .background(Color.Black, shape = RoundedCornerShape(8.dp))
                            .padding(8.dp)
                            .verticalScroll(rememberScrollState())
                    ) {
                        Column {
                            logs.forEach { log ->
                                Text(
                                    text = log,
                                    color = if (log.contains("ERROR") || log.contains("EXPECTED REJECTION")) Color.Red else if (log.contains("SUCCESS")) Color.Green else Color.Cyan,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
