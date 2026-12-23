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

import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.ResponseTier
import com.airgate.ui.theme.ClearAirType

/**
 * Hardening & wipe card: FRP wipe data and the self-tamper response tier.
 */
@Composable
fun HardeningWipeScopeCard(
    config: AppConfig,
    onConfigChange: (AppConfig) -> Unit
) {
    SettingsCard(title = "HARDENING & WIPE") {
        SettingToggleRow(
            title = "Include FRP Reset Data",
            hint = "Clears Factory Reset Protection data during device wipe.",
            checked = config.includeFRPData,
            testTag = "include_frp_switch",
            onCheckedChange = { onConfigChange(config.copy(includeFRPData = it)) }
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Text("Self-Tamper Response", style = ClearAirType.rowTitle, color = MaterialTheme.colorScheme.onSurface)
        Text("Action taken if the app signature is tampered. Lost Device Owner status raises an alarm and never wipes.", style = ClearAirType.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SegmentedControl(
            listOf(
                Segment(
                    label = "Instant Wipe",
                    selected = config.selfTamperTier == ResponseTier.INSTANT_WIPE,
                    testTag = "self_tamper_instant_wipe_chip",
                    onClick = { onConfigChange(config.copy(selfTamperTier = ResponseTier.INSTANT_WIPE)) }
                ),
                Segment(
                    label = "Alarm + Streak",
                    selected = config.selfTamperTier == ResponseTier.ALARM_STREAK,
                    testTag = "self_tamper_alarm_streak_chip",
                    onClick = { onConfigChange(config.copy(selfTamperTier = ResponseTier.ALARM_STREAK)) }
                )
            )
        )
    }
}
