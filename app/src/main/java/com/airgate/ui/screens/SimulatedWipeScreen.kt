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

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.ui.components.PinVerifyDialog
import com.airgate.ui.components.PrimaryActionButton
import com.airgate.ui.components.ThreatScoreMeter
import com.airgate.ui.components.WipeActionsPanel
import com.airgate.ui.components.WipeBeacon
import com.airgate.ui.components.WipeStatusStrip
import com.airgate.ui.components.rememberRead
import com.airgate.ui.components.rememberStoredConfig
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.WipePalette

@Composable
fun SimulatedWipeScreen(
    repository: SecurityStateRepository,
    onResetStreakRequested: () -> Unit
) {
    var showPinDialog by remember { mutableStateOf(false) }
    val config = rememberStoredConfig(repository) ?: return
    // The mode of the wipe that ran, not the Dry-Run setting, which may have changed since.
    // While it cannot be read, the wipe is not called a simulation.
    val simulated by rememberRead(repository) {
        repository.getWipeRanLive()?.not() ?: (repository.getConfigWithoutRepair()?.dryRunMode == true)
    }
    val dryRun = simulated == true
    val streak = remember { repository.getStreak() }
    val threshold = config.wipeThreshold.coerceAtLeast(1)
    val progress = (streak.toFloat() / threshold.toFloat()).coerceIn(0f, 1f)

    LightSystemBarIcons()

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(WipePalette.backdropTop, WipePalette.backdropBottom)
                )
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            WipeStatusStrip(dryRun = dryRun)

            Spacer(modifier = Modifier.height(16.dp))

            WipeBeacon()

            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = if (dryRun) "SIMULATED WIPE" else "FACTORY RESET PENDING",
                style = ClearAirType.display,
                color = WipePalette.headline,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = if (dryRun) {
                    "Breach threat threshold reached. This simulation demonstrates the airgap wipe without destroying any data."
                } else {
                    "Breach threat threshold reached. A non-recoverable factory reset will begin immediately."
                },
                style = ClearAirType.body,
                color = WipePalette.bodyText,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(16.dp))

            ThreatScoreMeter(streak = streak, threshold = threshold, progress = progress)

            Spacer(modifier = Modifier.height(16.dp))

            WipeActionsPanel(dryRun = dryRun, includeFrpData = config.includeFRPData)

            Spacer(modifier = Modifier.height(16.dp))

            // Amber in a dry run; the light badge with deep red text for a live wipe.
            val accent = if (dryRun) WipePalette.beacon else WipePalette.badgeText
            Surface(
                shape = CircleShape,
                color = if (dryRun) WipePalette.beacon.copy(alpha = 0.14f) else WipePalette.badgeSurface,
                border = BorderStroke(
                    1.dp,
                    if (dryRun) WipePalette.beacon.copy(alpha = 0.45f) else WipePalette.detailText
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .background(accent, CircleShape)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = if (dryRun) "SIMULATION — NO DATA WILL BE DESTROYED"
                        else "LIVE WIPE — THIS DEVICE WILL BE FACTORY-RESET",
                        style = ClearAirType.label,
                        color = accent,
                        textAlign = TextAlign.Center
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            PrimaryActionButton(
                text = "Reset Threat Score",
                onClick = { showPinDialog = true },
                colors = ButtonDefaults.buttonColors(
                    containerColor = WipePalette.actionSurface,
                    contentColor = WipePalette.actionText
                )
            )

            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = if (dryRun) {
                    "Recovering from a simulated wipe requires your Armed PIN"
                } else {
                    "This device will be wiped. Recovery is not possible in live mode."
                },
                style = ClearAirType.small,
                color = WipePalette.detailText,
                textAlign = TextAlign.Center
            )

            if (showPinDialog) {
                PinVerifyDialog(
                    repository = repository,
                    title = "Reset Threat Score",
                    description = if (dryRun) {
                        "Recovering from a simulated wipe requires your Armed PIN."
                    } else {
                        "This device will be wiped. Recovery is not possible in live mode."
                    },
                    confirmLabel = "Reset",
                    onDismiss = { showPinDialog = false },
                    onVerified = {
                        showPinDialog = false
                        onResetStreakRequested()
                    }
                )
            }
        }
    }
}

/**
 * The crimson backdrop needs light system bar icons in both themes; the theme's own return after it.
 * Below API 29 enableEdgeToEdge() puts a scrim behind the navigation bar that is near white in day
 * mode, so that bar keeps the theme's appearance there.
 */
@Composable
internal fun LightSystemBarIcons(sdk: Int = Build.VERSION.SDK_INT) {
    val view = LocalView.current
    val bars = remember(view) {
        (view.context as? Activity)?.let { WindowCompat.getInsetsController(it.window, view) }
    }
    val coversNavigationBar = sdk >= Build.VERSION_CODES.Q
    DisposableEffect(bars) {
        val statusWasLight = bars?.isAppearanceLightStatusBars == true
        val navigationWasLight = bars?.isAppearanceLightNavigationBars == true
        onDispose {
            bars?.isAppearanceLightStatusBars = statusWasLight
            if (coversNavigationBar) bars?.isAppearanceLightNavigationBars = navigationWasLight
        }
    }
    // On a configuration change that keeps the activity, enableEdgeToEdge() applies the theme's
    // appearance again. Reading the configuration runs the effect below after it.
    LocalConfiguration.current
    SideEffect {
        bars?.isAppearanceLightStatusBars = false
        if (coversNavigationBar) bars?.isAppearanceLightNavigationBars = false
    }
}
