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

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.core.app.NotificationManagerCompat
import androidx.core.net.toUri
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuManager
import com.airgate.engine.AlarmNotifier
import com.airgate.ui.theme.ClearAirType

/**
 * Required Access & Permissions card. These grants are essential for correct
 * operation, so missing grants are highlighted with a rose border + warning
 * text to demand the owner's attention instead of silently degrading (alarms hidden
 * behind lockscreen, or policies unenforced because device-owner authority is missing).
 *
 * BatteryLife: requesting the battery-optimization exemption is a deliberate,
 * user-initiated action (explicit button tap) for a watchdog whose core function —
 * continuous background monitoring — is directly affected by Doze/App Standby.
 */
@SuppressLint("BatteryLife")
@Composable
fun RequiredPermissionsCard(
    context: Context,
    dhizukuManager: DhizukuManager,
    dhizukuGranted: Boolean,
    onDhizukuGrantedChange: (Boolean) -> Unit,
    overlayGranted: Boolean,
    batteryExempt: Boolean,
    notificationsGranted: Boolean,
    onNotificationsGrantedChange: (Boolean) -> Unit,
    bluetoothConnectGranted: Boolean,
    onBluetoothConnectGrantedChange: (Boolean) -> Unit,
    exactAlarmGranted: Boolean,
    onExactAlarmGrantedChange: (Boolean) -> Unit
) {
    val notificationsPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> onNotificationsGrantedChange(granted) }

    val bluetoothPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> onBluetoothConnectGrantedChange(granted) }

    val requiredGranted = dhizukuGranted && overlayGranted && notificationsGranted &&
        bluetoothConnectGranted && exactAlarmGranted
    Island(
        modifier = Modifier.fillMaxWidth(),
        style = if (requiredGranted) IslandStyle.Plain else IslandStyle.Bad
    ) {
        SectionLabel(
            text = "REQUIRED PERMISSIONS",
            color = if (requiredGranted) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error
        )

        if (!requiredGranted) {
            Text(
                text = "The app cannot function without these. Grant each below.",
                style = ClearAirType.small,
                color = MaterialTheme.colorScheme.error
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Dhizuku Access
        GrantTitle("Dhizuku Access", dhizukuGranted)
        Text(
            text = "Enables enforcement and wipe via device owner.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        PrimaryActionButton(
            text = "Authorize Dhizuku",
            onClick = {
                // The grant request is a bounded Dhizuku transaction: a wedged
                // Dhizuku server stalls this call for at most the manager's
                // timeout (default 3s, under the ANR threshold) and reports
                // "not granted" instead of blocking the UI indefinitely.
                dhizukuManager.requestPermission(context) { granted ->
                    onDhizukuGrantedChange(granted)
                }
            },
            style = CapsuleStyle.Quiet,
            small = true
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Display over other apps
        GrantTitle("Display over other apps", overlayGranted)
        Text(
            text = "Alarm must show over the lock screen.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        PrimaryActionButton(
            text = "Allow Overlay",
            onClick = {
                try {
                    context.startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                            "package:${context.packageName}".toUri()
                        )
                    )
                } catch (e: Exception) {
                    try {
                        context.startActivity(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                data = "package:${context.packageName}".toUri()
                            }
                        )
                    } catch (e2: Exception) {
                        // Best effort: nothing else to try
                    }
                }
            },
            style = CapsuleStyle.Quiet,
            small = true
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Notifications
        GrantTitle("Notifications", notificationsGranted)
        Text(
            text = "The alarm needs notifications and full-screen alerts to wake you.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        PrimaryActionButton(
            text = "Allow Notifications",
            onClick = {
                if (NotificationManagerCompat.from(context).areNotificationsEnabled() &&
                    SecurityStateRepository.isAlarmChannelLowered(context)
                ) {
                    // Only the channel's own system screen can raise it again.
                    runCatching {
                        context.startActivity(
                            Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                                .putExtra(Settings.EXTRA_CHANNEL_ID, AlarmNotifier.CHANNEL_ID)
                        )
                    }
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationsPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    onNotificationsGrantedChange(true)
                }
            },
            style = CapsuleStyle.Quiet,
            small = true
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // On Android 14+ the full-screen-intent permission is independently
            // revocable; arming requires it, so give the owner the in-app path to
            // the dedicated system setting.
            PrimaryActionButton(
                text = "Allow Full-Screen Alerts",
                onClick = {
                    runCatching {
                        context.startActivity(
                            Intent(
                                Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT,
                                "package:${context.packageName}".toUri()
                            )
                        )
                    }
                },
                style = CapsuleStyle.Quiet,
                small = true
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Bluetooth state detection
        GrantTitle("Bluetooth detection", bluetoothConnectGranted)
        Text(
            text = "The monitor must be able to read Bluetooth state to detect a live radio.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        PrimaryActionButton(
            text = "Allow Bluetooth Detection",
            onClick = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    bluetoothPermissionLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
                } else {
                    onBluetoothConnectGrantedChange(true)
                }
            },
            style = CapsuleStyle.Quiet,
            small = true
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Exact alarms (SCHEDULE_EXACT_ALARM / "Alarms & reminders" access)
        GrantTitle("Exact alarms", exactAlarmGranted)
        Text(
            text = "The precise wipe countdown is armed as an exact alarm; without this access its deadline could never be guaranteed. Grant “Alarms & reminders” in system settings.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PrimaryActionButton(
                text = "Allow Exact Alarms",
                onClick = {
                    runCatching {
                        context.startActivity(
                            Intent(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM).apply {
                                data = "package:${context.packageName}".toUri()
                            }
                        )
                    }
                },
                style = CapsuleStyle.Quiet,
                small = true
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Battery optimization exemption (recommended, not strictly required)
        TitleAndPill("Battery optimization") {
            Pill(text = if (batteryExempt) "Exempt" else "Not exempt", tone = PillTone.Neutral)
        }
        Text(
            text = "Keeps the watchdog running. Recommended.",
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        PrimaryActionButton(
            text = "Allow Exemption",
            onClick = {
                try {
                    context.startActivity(
                        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                            data = "package:${context.packageName}".toUri()
                        }
                    )
                } catch (e: Exception) {
                    // Fall back to general battery settings if unavailable
                }
            },
            style = CapsuleStyle.Quiet,
            small = true
        )
    }
}

@Composable
private fun GrantTitle(title: String, granted: Boolean) {
    TitleAndPill(title) {
        Pill(
            text = if (granted) "Granted" else "Required",
            tone = if (granted) PillTone.Confirmed else PillTone.Problem
        )
    }
}
