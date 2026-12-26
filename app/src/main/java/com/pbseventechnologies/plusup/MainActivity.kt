package com.pbseventechnologies.plusup

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.remember
import com.pbseventechnologies.plusup.security.AttestationRepository
import com.pbseventechnologies.plusup.security.KeyAttestationManager
import com.pbseventechnologies.plusup.ui.KeyAttestationPocScreen
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val keyAttestationManager = remember { KeyAttestationManager() }
            val attestationRepository = remember { AttestationRepository(keyAttestationManager) }

            KeyAttestationPocScreen(
                attestationRepository = attestationRepository,
                keyAttestationManager = keyAttestationManager
            )
        }
    }
}
