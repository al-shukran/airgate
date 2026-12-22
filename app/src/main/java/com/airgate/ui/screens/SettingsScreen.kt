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

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.foundation.shape.RoundedCornerShape
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.StoredPin
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.policy.DevicePolicyEnforcer
import com.airgate.service.WatchdogDisarm
import com.airgate.service.WatchdogService
import com.airgate.ui.components.BackNavigationTopAppBar
import com.airgate.ui.components.DeveloperTestingCard
import com.airgate.ui.components.HardeningWipeScopeCard
import com.airgate.ui.components.MasterControlsCard
import com.airgate.ui.components.PausePinDialog
import com.airgate.ui.components.PinSecurityCard
import com.airgate.ui.components.PinVerifyDialog
import com.airgate.ui.components.PostureTamperAlarmsCard
import com.airgate.ui.components.PrimaryActionButton
import com.airgate.ui.components.RequiredPermissionsCard
import com.airgate.ui.components.SettingToggleRow
import com.airgate.ui.components.ThresholdsTimersCard
import com.airgate.ui.components.rememberStoredConfig
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Settings hub. Owns the screen's shared state (config, permission grants, ADB-block
 * verification status) and composes one focused card per concern; each card lives in
 * its own file and renders itself from the state passed down here.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    repository: SecurityStateRepository,
    onNavigateToPinManagement: () -> Unit,
    onBack: () -> Unit,
    useSystemColors: Boolean,
    onUseSystemColorsChange: (Boolean) -> Unit
) {

    val context = LocalContext.current
    val dhizukuManager = remember { DhizukuManager(context) }
    DisposableEffect(dhizukuManager) { onDispose { dhizukuManager.close() } }
    val blockEnforcer = remember { DevicePolicyEnforcer(context, dhizukuManager) }
    val powerManager = remember {
        context.getSystemService(Context.POWER_SERVICE) as PowerManager
    }

    // Nothing is shown until the stored config is read (see rememberStoredConfig).
    val storedConfig = rememberStoredConfig(repository) ?: return
    var config by remember { mutableStateOf(storedConfig) }
    var showResetDialog by remember { mutableStateOf(false) }
    var pauseConfirm by remember { mutableStateOf<(() -> Unit)?>(null) }
    // The config the weakening change was made on, and the changed config.
    var weakeningConfirm by remember { mutableStateOf<Pair<AppConfig, AppConfig>?>(null) }
    var unblockDebuggingConfirm by remember { mutableStateOf<(() -> Unit)?>(null) }
    var showDryRunDisableDialog by remember { mutableStateOf(false) }
    var showPinRequiredDialog by remember { mutableStateOf(false) }
    var showNotificationsRequiredDialog by remember { mutableStateOf(false) }
    var showBluetoothRequiredDialog by remember { mutableStateOf(false) }
    var showExactAlarmRequiredDialog by remember { mutableStateOf(false) }
    val pinUsable by remember { mutableStateOf(repository.isPinUsable()) }
    // Dhizuku availability is a bounded transaction (DhizukuManager's executor
    // timeout, default 3s, under the ANR threshold): a wedged Dhizuku server
    // stalls this status read for at most the bound and reports "not granted".
    var dhizukuGranted by remember { mutableStateOf(dhizukuManager.isDhizukuAvailable()) }
    var overlayGranted by remember { mutableStateOf(Settings.canDrawOverlays(context)) }
    var batteryExempt by remember {
        mutableStateOf(powerManager.isIgnoringBatteryOptimizations(context.packageName))
    }
    var notificationsGranted by remember { mutableStateOf(repository.areNotificationsAllowed()) }
    var bluetoothConnectGranted by remember { mutableStateOf(repository.isBluetoothConnectAllowed()) }
    var exactAlarmGranted by remember { mutableStateOf(repository.canScheduleExactAlarms()) }
    var blockStatus by remember { mutableStateOf("") }
    var blockIsError by remember { mutableStateOf(false) }
    val settingsScope = rememberCoroutineScope()

    // Debounce config persistence: dragging a slider fires onValueChange many
    // times per second, and each repository.saveConfig() performs ~17 keystore
    // encrypts (binder round-trips). Persisting on every tick would make the
    // settings screen janky. The UI state updates immediately; the disk write is
    // coalesced into one after the user stops changing values. The write is
    // flushed on dispose so the last change is never lost. The job holder is a
    // plain remember (not a state) so re-assigning it never triggers recomposition.
    val saveJobHolder = remember { arrayOfNulls<Job>(1) }
    val dirtyHolder = remember { arrayOf(false) }
    // The last config handed to the write thread, which may not have landed yet.
    val queuedHolder = remember { arrayOfNulls<AppConfig>(1) }
    fun saveConfig(newConfig: AppConfig) {
        // While armed, a change that weakens enforcement waits for the Armed
        // PIN; the config stays untouched until it is verified. A missing or lost
        // PIN cannot be verified: the change goes on to the disarm below instead.
        // One the keystore could not check now is asked for as usual.
        // Judged against the saved config and any config still on the write
        // thread (armed as shown here, since an arm or pause is saved at once),
        // so undoing a change not handed to the write thread yet needs no PIN.
        // A read that would store the live-armed marker falls back to the
        // config shown; the repository refuses an unverified weakening anyway.
        val saved = (repository.getConfigWithoutRepair() ?: config).copy(isEnabled = config.isEnabled)
        val queued = queuedHolder[0]?.copy(isEnabled = config.isEnabled)
        val weakens = saved.isWeakenedBy(newConfig) || queued?.isWeakenedBy(newConfig) == true
        val pin = repository.readPin()
        val noPin = pin is StoredPin.NotSet || pin is StoredPin.Lost
        if (weakens && !noPin) {
            weakeningConfirm = config to newConfig
            return
        }
        // The watchdog must never be enabled without an Armed PIN.
        // Coerce here so the local UI state also snaps back, mirroring the
        // central guard in SecurityStateRepository.saveConfig().
        val effective = if (newConfig.isEnabled && noPin) {
            newConfig.copy(isEnabled = false)
        } else {
            newConfig
        }
        config = effective
        dirtyHolder[0] = true
        saveJobHolder[0]?.cancel()
        saveJobHolder[0] = settingsScope.launch {
            delay(300)
            val pending = config
            queuedHolder[0] = pending
            val saved = SecurityStateRepository.write { repository.saveConfig(pending) }
            dirtyHolder[0] = false
            // A save the repository refused is not shown as made.
            if (config == pending) config = saved
        }
    }
    // Starts persisting the current config now, on the write thread. Used by
    // controls whose side effects (starting/cancelling the watchdog or safety-net
    // alarm) read back isEnabled from the repository: they run those effects with
    // SecurityStateRepository.afterWrites, so the write lands before the service is told.
    fun flushConfigNow() {
        saveJobHolder[0]?.cancel()
        val pending = config
        queuedHolder[0] = pending
        val saved = SecurityStateRepository.writeAsync { repository.saveConfig(pending) }
        dirtyHolder[0] = false
        settingsScope.launch {
            val effective = saved.await()
            if (config == pending) config = effective
        }
    }
    // Applies and persists at once a change whose Armed PIN was just verified.
    // The screen shows the saved result unless another change came in meanwhile.
    fun saveVerifiedConfig(newConfig: AppConfig) {
        saveJobHolder[0]?.cancel()
        dirtyHolder[0] = false
        config = newConfig
        queuedHolder[0] = newConfig
        val saved = SecurityStateRepository.writeAsync { repository.saveConfig(newConfig, armedPinVerified = true) }
        settingsScope.launch {
            val effective = saved.await()
            if (config == newConfig) config = effective
        }
    }
    // Hands the last change to the write thread if the debounce timer hadn't fired yet.
    fun flushIfDirty() {
        if (dirtyHolder[0]) flushConfigNow()
    }
    DisposableEffect(Unit) {
        onDispose {
            saveJobHolder[0]?.cancel()
            flushIfDirty()
        }
    }

    // Block Debugging Features: real enforcement, verified against the device, with
    // a truthful status. Status is recomputed on resume and after every toggle.
    fun refreshBlockStatus() {
        val effective = blockEnforcer.isDebuggingBlockEffective(config)
        when {
            !dhizukuGranted -> {
                blockStatus = "Requires Dhizuku grant — cannot block ADB."
                blockIsError = true
            }
            !effective -> {
                blockStatus = if (config.blockDebuggingFeatures) {
                    "ADB is NOT blocked on this device."
                } else {
                    "ADB was not restored."
                }
                blockIsError = true
            }
            else -> {
                blockStatus = if (config.blockDebuggingFeatures) {
                    "ADB blocked and verified."
                } else {
                    "ADB enabled — recovery available."
                }
                blockIsError = false
            }
        }
    }

    if (showResetDialog) {
        AlertDialog(
            onDismissRequest = { showResetDialog = false },
            title = { Text("Reset to Default Settings?", fontWeight = FontWeight.Bold) },
            text = { Text("This will restore all threshold limits, timers, and security posture choices to factory default values.") },
            confirmButton = {
                Button(
                    onClick = {
                        val reset = {
                            saveVerifiedConfig(AppConfig())
                            // Factory defaults disable the watchdog; cancel the periodic
                            // audit alarm so it stops waking the device, and lift
                            // Airgate's own blocks. The service itself keeps running
                            // (detectors remain registered).
                            SecurityStateRepository.afterWrites { WatchdogDisarm.disarm(context) }
                        }
                        showResetDialog = false
                        // Resetting pauses an armed watchdog, so it needs the PIN too.
                        if (config.isEnabled) pauseConfirm = reset else reset()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) {
                    Text("Reset Defaults")
                }
            },
            dismissButton = {
                TextButton(onClick = { showResetDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    pauseConfirm?.let { confirm ->
        PausePinDialog(
            repository = repository,
            onDismiss = { pauseConfirm = null },
            onVerified = {
                pauseConfirm = null
                confirm()
            }
        )
    }

    weakeningConfirm?.let { (base, pending) ->
        PausePinDialog(
            repository = repository,
            pauses = !pending.isEnabled,
            onDismiss = { weakeningConfirm = null },
            onVerified = {
                weakeningConfirm = null
                // Only the settings this change made: one saved while the PIN
                // was asked for (Block Debugging Features) is kept.
                saveVerifiedConfig(pending.rebase(base, onto = config))
            }
        )
    }

    unblockDebuggingConfirm?.let { confirm ->
        PinVerifyDialog(
            repository = repository,
            title = "Allow Debugging",
            description = "Turning off Block Debugging Features while the watchdog is armed requires your Armed PIN.",
            confirmLabel = "Allow",
            onDismiss = { unblockDebuggingConfirm = null },
            onVerified = {
                unblockDebuggingConfirm = null
                confirm()
            }
        )
    }

    if (showDryRunDisableDialog) {
        AlertDialog(
            onDismissRequest = { showDryRunDisableDialog = false },
            title = { Text("Turn OFF Dry-Run Mode?", fontWeight = FontWeight.Bold) },
            text = { Text("With dry-run OFF, the app will perform a REAL factory reset (or user removal) the moment the threat threshold is reached. A wipe is unrecoverable — there is no undo. Are you sure you want to go live?") },
            confirmButton = {
                Button(
                    onClick = {
                        saveConfig(config.copy(dryRunMode = false))
                        showDryRunDisableDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) {
                    Text("Yes, Go Live")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDryRunDisableDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showPinRequiredDialog) {
        AlertDialog(
            onDismissRequest = { showPinRequiredDialog = false },
            title = { Text("Armed PIN Required", fontWeight = FontWeight.Bold) },
            text = { Text("The watchdog can only be enabled after you set an Armed PIN. Set one now, then come back to arm the device.") },
            confirmButton = {
                Button(
                    onClick = {
                        showPinRequiredDialog = false
                        onNavigateToPinManagement()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary)
                ) {
                    Text("Set PIN")
                }
            },
            dismissButton = {
                TextButton(onClick = { showPinRequiredDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showNotificationsRequiredDialog) {
        AlertDialog(
            onDismissRequest = { showNotificationsRequiredDialog = false },
            title = { Text("Notifications Required", fontWeight = FontWeight.Bold) },
            text = { Text("The watchdog can only be enabled while notifications and full-screen alerts are allowed — the wipe countdown alarm depends on them. Grant them in the Required Permissions section above, then try again.") },
            confirmButton = {
                Button(
                    onClick = { showNotificationsRequiredDialog = false },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary)
                ) {
                    Text("OK")
                }
            },
            dismissButton = {
                TextButton(onClick = { showNotificationsRequiredDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showBluetoothRequiredDialog) {
        AlertDialog(
            onDismissRequest = { showBluetoothRequiredDialog = false },
            title = { Text("Bluetooth Detection Required", fontWeight = FontWeight.Bold) },
            text = { Text("The watchdog can only be enabled while Bluetooth detection is allowed — the monitor must be able to read Bluetooth state to catch a live radio. Grant it in the Required Permissions section above, then try again.") },
            confirmButton = {
                Button(
                    onClick = { showBluetoothRequiredDialog = false },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary)
                ) {
                    Text("OK")
                }
            },
            dismissButton = {
                TextButton(onClick = { showBluetoothRequiredDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showExactAlarmRequiredDialog) {
        AlertDialog(
            onDismissRequest = { showExactAlarmRequiredDialog = false },
            title = { Text("Exact Alarms Required", fontWeight = FontWeight.Bold) },
            text = { Text("The precise wipe countdown depends on an exact alarm, so arming is refused until “Alarms & reminders” access is granted (Android 12+). You will be taken to the system setting to allow it, then you can arm the watchdog.") },
            confirmButton = {
                Button(
                    onClick = {
                        showExactAlarmRequiredDialog = false
                        runCatching {
                            context.startActivity(
                                Intent(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM).apply {
                                    data = Uri.parse("package:${context.packageName}")
                                }
                            )
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary)
                ) {
                    Text("Allow Exact Alarms")
                }
            },
            dismissButton = {
                TextButton(onClick = { showExactAlarmRequiredDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    // Refresh statuses whenever this screen resumes (e.g. after returning
    // from the Dhizuku grant dialog or the system permission page).
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            // Leaving the app pauses the screen without disposing it, and the
            // process can end before a later dispose: the last change is saved now.
            if (event == Lifecycle.Event.ON_PAUSE) flushIfDirty()
            if (event == Lifecycle.Event.ON_RESUME) {
                // Bounded Dhizuku availability read (see the initial value above).
                dhizukuGranted = dhizukuManager.isDhizukuAvailable()
                overlayGranted = Settings.canDrawOverlays(context)
                batteryExempt = powerManager.isIgnoringBatteryOptimizations(context.packageName)
                notificationsGranted = repository.areNotificationsAllowed()
                bluetoothConnectGranted = repository.isBluetoothConnectAllowed()
                exactAlarmGranted = repository.canScheduleExactAlarms()
                refreshBlockStatus()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),

        topBar = {
            BackNavigationTopAppBar(
                title = "Security Settings",
                onBack = onBack
            )
        }
    ) { innerPadding ->

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(24.dp)
        ) {
            Spacer(modifier = Modifier.height(8.dp))

            RequiredPermissionsCard(
                context = context,
                dhizukuManager = dhizukuManager,
                dhizukuGranted = dhizukuGranted,
                onDhizukuGrantedChange = { dhizukuGranted = it },
                overlayGranted = overlayGranted,
                batteryExempt = batteryExempt,
                notificationsGranted = notificationsGranted,
                onNotificationsGrantedChange = { notificationsGranted = it },
                bluetoothConnectGranted = bluetoothConnectGranted,
                onBluetoothConnectGrantedChange = { bluetoothConnectGranted = it },
                exactAlarmGranted = exactAlarmGranted,
                onExactAlarmGrantedChange = { exactAlarmGranted = it }
            )

            ElevatedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.elevatedCardColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    SettingToggleRow(
                        title = "Use System Colors (Off by Default)",
                        hint = "Keep the app's #0055EA brand accent, or follow the device theme colors (Android 12+).",
                        checked = useSystemColors,
                        onCheckedChange = onUseSystemColorsChange
                    )
                }
            }

            MasterControlsCard(
                config = config,
                onConfigChange = ::saveConfig,
                onConfigFlush = ::flushConfigNow,
                onVerifiedConfigChange = ::saveVerifiedConfig,
                context = context,
                blockEnforcer = blockEnforcer,
                dhizukuGranted = dhizukuGranted,
                blockStatus = blockStatus,
                blockIsError = blockIsError,
                onBlockStatusChange = { status, isError ->
                    blockStatus = status
                    blockIsError = isError
                },
                pinUsable = pinUsable,
                notificationsGranted = notificationsGranted,
                bluetoothConnectGranted = bluetoothConnectGranted,
                exactAlarmGranted = exactAlarmGranted,
                onEnableBlocked = { showPinRequiredDialog = true },
                onPauseRequested = { confirm -> pauseConfirm = confirm },
                onUnblockDebuggingRequested = { confirm -> unblockDebuggingConfirm = confirm },
                onNotificationsBlocked = { showNotificationsRequiredDialog = true },
                onBluetoothBlocked = { showBluetoothRequiredDialog = true },
                onExactAlarmBlocked = { showExactAlarmRequiredDialog = true }
            )

            PostureTamperAlarmsCard(
                config = config,
                onConfigChange = ::saveConfig
            )

            PinSecurityCard(onNavigateToPinManagement = onNavigateToPinManagement)

            ThresholdsTimersCard(
                config = config,
                onConfigChange = ::saveConfig
            )

            HardeningWipeScopeCard(
                config = config,
                onConfigChange = ::saveConfig
            )

            DeveloperTestingCard(
                config = config,
                onConfigChange = ::saveConfig,
                context = context,
                repository = repository,
                onRequestDryRunDisable = { showDryRunDisableDialog = true }
            )

            PrimaryActionButton(
                text = "Done",
                onClick = onBack,
                height = 54.dp,
                cornerRadius = 16.dp
            )

            TextButton(
                onClick = { showResetDialog = true },
                modifier = Modifier.fillMaxWidth().height(44.dp)
            ) {
                Text(
                    text = "Reset to factory defaults",
                    fontWeight = FontWeight.Medium,
                    fontSize = 13.sp,
                    color = MaterialTheme.colorScheme.error
                )
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
