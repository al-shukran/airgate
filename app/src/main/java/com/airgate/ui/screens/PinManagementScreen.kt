/*
 * Copyright (C) 2026 The Airgate project contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.airgate.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.airgate.R
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.ui.components.BackNavigationTopAppBar
import com.airgate.ui.components.ErrorText
import com.airgate.ui.components.HeroIconBadge
import com.airgate.ui.components.InfoIconRow
import com.airgate.ui.components.PinField
import com.airgate.ui.components.PinGateDecision
import com.airgate.ui.components.PinVerifyDialog
import com.airgate.ui.components.PrimaryActionButton
import com.airgate.ui.components.resolvePinGate
import com.airgate.ui.theme.ClearAirType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PinManagementScreen(
    repository: SecurityStateRepository,
    onBack: () -> Unit
) {
    var newPinText by remember { mutableStateOf("") }
    var confirmPinText by remember { mutableStateOf("") }
    var errorMessage by remember { mutableStateOf("") }
    var successMessage by remember { mutableStateOf("") }
    var isSubmitting by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    var verifyingCurrentPin by remember { mutableStateOf(false) }

    fun saveNewPin(currentPinVerified: Boolean) {
        // PBKDF2 (600k rounds) takes about a second; never block the UI thread.
        val newPin = newPinText
        val pinManager = PinManager()
        isSubmitting = true
        scope.launch {
            val salt = withContext(Dispatchers.Default) { pinManager.generateSalt() }
            val hash = withContext(Dispatchers.Default) { runCatching { pinManager.hashNewPin(newPin, salt, repository::isPinKeyUnused) }.getOrNull() }
            // Re-derive the hash from the typed PIN and confirm it matches
            // before anything is persisted: never commit a credential that
            // cannot verify the PIN it is meant to represent.
            // A keystore failure leaves no hash: "Could not save PIN", never a crash.
            val saved = hash != null && withContext(Dispatchers.Default) {
                pinManager.verifyPin(
                    newPin,
                    salt,
                    hash,
                    PinManager.CURRENT_ITERATIONS,
                    PinManager.KEYED_ALGORITHM
                )
            } && SecurityStateRepository.write {
                repository.savePin(
                    hash,
                    salt,
                    PinManager.CURRENT_ITERATIONS,
                    PinManager.KEYED_ALGORITHM,
                    currentPinVerified
                )
            }

            isSubmitting = false
            if (saved) {
                newPinText = ""
                confirmPinText = ""
                errorMessage = ""
                successMessage = "PIN updated successfully"
            } else {
                errorMessage = "Could not save PIN. Please try again."
                successMessage = ""
            }
        }
    }

    if (verifyingCurrentPin) {
        PinVerifyDialog(
            repository = repository,
            title = "Current PIN",
            description = "Enter your current Armed PIN to replace it.",
            confirmLabel = "Replace",
            onDismiss = { verifyingCurrentPin = false },
            onVerified = {
                verifyingCurrentPin = false
                saveNewPin(currentPinVerified = true)
            }
        )
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        topBar = {
            BackNavigationTopAppBar(
                title = "Change PIN",
                onBack = onBack
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                // The scroll region ends at the keyboard, so the button can be brought above it.
                .imePadding()
                .padding(horizontal = 24.dp, vertical = 32.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(24.dp, Alignment.CenterVertically)
        ) {
            HeroIconBadge(
                icon = ImageVector.vectorResource(R.drawable.ic_lockreset),
                modifier = Modifier.align(Alignment.CenterHorizontally)
            )

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Change Armed PIN",
                    style = ClearAirType.display,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )

                Text(
                    text = "Replace the PIN used to protect app entry, alarm disarm, streak clearing, and setting edits.",
                    style = ClearAirType.body,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                PinField(
                    value = newPinText,
                    onValueChange = { input ->
                        newPinText = input.filter { it.isDigit() }
                        errorMessage = ""
                        successMessage = ""
                    },
                    label = "New PIN (6+ digits)",
                    isError = errorMessage.isNotEmpty()
                )

                PinField(
                    value = confirmPinText,
                    onValueChange = { input ->
                        confirmPinText = input.filter { it.isDigit() }
                        errorMessage = ""
                        successMessage = ""
                    },
                    label = "Confirm New PIN",
                    isError = errorMessage.isNotEmpty()
                )

                if (errorMessage.isNotEmpty()) {
                    ErrorText(errorMessage)
                }
            }

            InfoIconRow(
                text = "Keyed by this phone's keystore, then stored as a PBKDF2-HMAC-SHA256 hash (600,000 rounds). Your old PIN stops working immediately."
            )

            if (successMessage.isNotEmpty()) {
                InfoIconRow(
                    text = successMessage,
                    icon = ImageVector.vectorResource(R.drawable.ic_check),
                    iconTint = MaterialTheme.colorScheme.secondary,
                    textColor = MaterialTheme.colorScheme.onSurface,
                    textStyle = ClearAirType.label
                )
            }

            PrimaryActionButton(
                text = "Update PIN",
                onClick = {
                    if (isSubmitting) return@PrimaryActionButton
                    if (newPinText.length < 6) {
                        errorMessage = "PIN must be at least 6 digits long."
                        successMessage = ""
                    } else if (newPinText != confirmPinText) {
                        errorMessage = "PINs do not match."
                        successMessage = ""
                    } else {
                        // Replacing a PIN needs the current one, so an unlocked
                        // screen cannot be used to take over every PIN gate.
                        if (resolvePinGate(repository) is PinGateDecision.NoPinConfigured) {
                            saveNewPin(currentPinVerified = false)
                        } else {
                            verifyingCurrentPin = true
                        }
                    }
                },
                enabled = !isSubmitting
            )
        }
    }
}
