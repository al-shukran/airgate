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

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import com.airgate.ui.theme.ClearAirType

/**
 * PIN Security & Authentication card: explains the PIN hashing and routes to the
 * dedicated PIN management screen.
 */
@Composable
fun PinSecurityCard(onNavigateToPinManagement: () -> Unit) {
    SettingsCard(title = "PIN SECURITY & AUTHENTICATION") {
        Text(
            text = "Your 6+ digit Armed PIN is keyed by this phone's keystore and hashed using PBKDF2-HMAC-SHA256 (600,000 rounds), so a copy of the stored hash cannot be guessed away from this phone. It protects app entry, alarm disarm, streak clearing, and setting edits.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        PrimaryActionButton(
            text = "Manage / Reset Armed PIN",
            onClick = onNavigateToPinManagement,
            style = CapsuleStyle.Quiet,
            small = true
        )
    }
}
