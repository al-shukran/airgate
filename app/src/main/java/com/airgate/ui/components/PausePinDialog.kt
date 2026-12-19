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

package com.airgate.ui.components

import androidx.compose.runtime.Composable
import com.airgate.data.repository.SecurityStateRepository

/**
 * PIN gate for pausing the watchdog (the protection switches and a reset to
 * defaults while armed). [onVerified] runs the pause only after the Armed PIN
 * is verified.
 */
@Composable
fun PausePinDialog(
    repository: SecurityStateRepository,
    onDismiss: () -> Unit,
    onVerified: () -> Unit
) {
    PinVerifyDialog(
        repository = repository,
        title = "Pause Protection",
        description = "Pausing the watchdog requires your Armed PIN. A running wipe countdown keeps running; cancel it from the alarm banner.",
        confirmLabel = "Pause",
        onDismiss = onDismiss,
        onVerified = onVerified
    )
}
