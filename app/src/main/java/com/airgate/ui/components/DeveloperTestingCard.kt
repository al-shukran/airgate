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

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.testing.DryRunHarness
import com.airgate.ui.theme.ClearAirType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Developer & Offline Testing card: the dry-run switch (gated behind a confirmation
 * dialog when turning it OFF) and the one-tap simulation harness triggers.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeveloperTestingCard(
    config: AppConfig,
    onConfigChange: (AppConfig) -> Unit,
    context: Context,
    repository: SecurityStateRepository,
    onRequestDryRunDisable: () -> Unit
) {
    SettingsCard(title = "DEVELOPER & OFFLINE TESTING", style = IslandStyle.Quiet) {
        SettingToggleRow(
            title = "Dry-Run Simulation Mode",
            hint = "Changes nothing about normal operation: policy enforcement (airplane mode, ADB block, restrictions) runs for real in every mode. When ON, only the destructive factory reset / user removal is simulated — the wipe screen appears instead of the real wipe. When OFF, the real wipe executes.",
            checked = config.dryRunMode,
            testTag = "dry_run_switch",
            onCheckedChange = { enabled ->
                if (enabled) {
                    onConfigChange(config.copy(dryRunMode = true))
                } else {
                    // Turning dry-run OFF means real wipes when conditions are met.
                    // Confirm before committing; canceling leaves dry-run ON (the
                    // switch snaps back because config is untouched).
                    onRequestDryRunDisable()
                }
            }
        )

        if (config.dryRunMode) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(
                text = "Simulation Harness Triggers",
                style = ClearAirType.label,
                color = MaterialTheme.colorScheme.onSurface
            )
            // Simulated breaches run the full enforcement path (~20 Dhizuku binder
            // transactions for hardening); that must never execute on the main
            // thread, so each trigger runs on a background dispatcher.
            val simulateScope = rememberCoroutineScope()
            fun simulate(block: () -> Unit, message: String) {
                simulateScope.launch {
                    withContext(Dispatchers.Default) { block() }
                    android.widget.Toast.makeText(context, message, android.widget.Toast.LENGTH_SHORT).show()
                }
            }
            // The two share a line while the longest word of either fits half of it.
            val minButtonWidth = longestWordWidth(
                MaterialTheme.typography.labelLarge.merge(ClearAirType.button),
                "Wi-Fi (+1)",
                "Bluetooth (+1)"
            ) + SmallCapsuleSidePadding * 2
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                PrimaryActionButton(
                    text = "Wi-Fi (+1)",
                    onClick = {
                        simulate({ DryRunHarness(context, repository).simulateWifiBreach() }, "Simulated Wi-Fi breach (+1 point)")
                    },
                    modifier = Modifier.weight(1f).widthIn(min = minButtonWidth),
                    style = CapsuleStyle.Line,
                    small = true
                )
                PrimaryActionButton(
                    text = "Bluetooth (+1)",
                    onClick = {
                        simulate({ DryRunHarness(context, repository).simulateBluetoothBreach() }, "Simulated Bluetooth breach (+1 point)")
                    },
                    modifier = Modifier.weight(1f).widthIn(min = minButtonWidth),
                    style = CapsuleStyle.Line,
                    small = true
                )
            }
            PrimaryActionButton(
                text = "USB (+1)",
                onClick = {
                    simulate({ DryRunHarness(context, repository).simulateUsbHostAttach() }, "Simulated USB attach (+1 point)")
                },
                style = CapsuleStyle.Line,
                small = true
            )
        }
    }
}
