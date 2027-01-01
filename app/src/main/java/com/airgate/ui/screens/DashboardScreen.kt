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

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.airgate.R
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.engine.ThreatEngine
import com.airgate.service.AlarmSiren
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

import com.airgate.policy.ShieldLayerStatus
import com.airgate.policy.ShieldStatusChecker
import com.airgate.ui.components.CapsuleStyle
import com.airgate.ui.components.ClearAirSnackbarHost
import com.airgate.ui.components.DashboardThreatScoreCard
import com.airgate.ui.components.MasterActivationCard
import com.airgate.ui.components.ModeLabel
import com.airgate.ui.components.PendingAlarmBanner
import com.airgate.ui.components.PinVerifyDialog
import com.airgate.ui.components.PausePinDialog
import com.airgate.ui.components.PrimaryActionButton
import com.airgate.ui.components.ShieldStatusCard
import com.airgate.ui.components.awaitStoredConfig
import com.airgate.ui.components.rememberRead
import com.airgate.ui.components.rememberStoredConfig
import com.airgate.ui.theme.ClearAirType

/**
 * [onClearStreakRequested] runs on the protected-write thread
 * ([SecurityStateRepository.writeAsync]), never on the main thread.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    repository: SecurityStateRepository,
    onNavigateToBreaches: () -> Unit,
    onClearStreakRequested: () -> Unit
) {
    val context = LocalContext.current
    // Null while it cannot be read; the strictest value is shown until then.
    var readStreak by rememberRead(repository) { repository.getStreak() }
    var readSecurityState by rememberRead(repository) { repository.getSecurityState() }
    val streak = readStreak ?: AppConfig.MAX_WIPE_THRESHOLD
    val securityState = readSecurityState ?: SecurityState.ALARM_ACTIVE
    // Null while it cannot be read.
    var liveWipePending by rememberRead(repository) { repository.isLiveWipePending() }
    // Nothing is shown until the stored config is read (see rememberStoredConfig);
    // later compositions read it again on the main thread when that stores nothing.
    val storedConfig = rememberStoredConfig(repository) ?: return
    val config = repository.getConfigWithoutRepair() ?: storedConfig
    var currentConfig by remember { mutableStateOf(config) }
    // False while the Keystore cannot read the config: it shows fallbacks then, which are never saved.
    var configRead by remember { mutableStateOf(repository.getConfigWithoutRepair() != null) }
    // The mode pill says dry only from a config that was read.
    val readConfig = repository.getConfigWithoutRepair() ?: currentConfig.takeIf { configRead }
    // A change made just before this screen opened (Settings saves on leaving)
    // may still be on the write thread: read the config again once it landed,
    // so a change made here never starts from the older copy.
    LaunchedEffect(Unit) {
        currentConfig = awaitStoredConfig(repository)
        configRead = true
    }
    val snackbarHostState = remember { SnackbarHostState() }
    val coroutineScope = rememberCoroutineScope()
    var showClearStreakPinDialog by remember { mutableStateOf(false) }
    var pauseConfirm by remember { mutableStateOf<(() -> Unit)?>(null) }
    val pinUsable by rememberRead(repository) { repository.isPinUsable() }
    var notificationsGranted by remember { mutableStateOf(repository.areNotificationsAllowed()) }
    var bluetoothConnectGranted by remember { mutableStateOf(repository.isBluetoothConnectAllowed()) }
    var exactAlarmGranted by remember { mutableStateOf(repository.canScheduleExactAlarms()) }

    // Persistent in-app alarm: raised whenever the engine escalates, it survives
    // even when the real-time surfaces were silent (notifications denied / activity
    // start blocked). It is surfaced here until the owner acknowledges it (or
    // cancels a pending wipe) with the Armed PIN.
    var pendingAlarm by remember { mutableStateOf(repository.getPendingAlarm()) }
    // Keeps the alarm shown while the Keystore cannot read it; false then.
    fun refreshPendingAlarm(): Boolean {
        val stored = repository.readNow { listOfNotNull(repository.getPendingAlarm()) } ?: return false
        pendingAlarm = stored.firstOrNull()
        return true
    }
    LaunchedEffect(Unit) { while (!refreshPendingAlarm()) delay(1_000) }
    var showAcknowledgeAlarmPinDialog by remember { mutableStateOf(false) }
    val dhizukuManager = remember { DhizukuManager(context.applicationContext) }
    DisposableEffect(dhizukuManager) { onDispose { dhizukuManager.close() } }
    val threatEngine = remember { ThreatEngine(context, repository, dhizukuManager) }

    // Live shield layer status (Dhizuku, Wireless Blockade, USB & ADB Guard).
    // The check performs several system binder reads (user restrictions, global
    // settings, USB device list), so it runs on a background dispatcher and the
    // UI renders the "Checking status…" placeholders until it resolves.
    val shieldChecker = remember { ShieldStatusChecker(context) }
    var shieldStatuses by remember { mutableStateOf<List<ShieldLayerStatus>>(emptyList()) }
    val shieldScope = rememberCoroutineScope()

    LaunchedEffect(shieldChecker) {
        shieldStatuses = withContext(Dispatchers.Default) { shieldChecker.check() }
    }

    // Re-read persisted state whenever the activity resumes. The WatchdogService
    // may have incremented streak / changed security state while the dashboard
    // was paused (e.g. an AlarmActivity was on top after a breach), so the value
    // captured at first composition cannot be relied on.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                readStreak = repository.readNow { repository.getStreak() }
                readSecurityState = repository.readNow { repository.getSecurityState() }
                liveWipePending = repository.readNow { repository.isLiveWipePending() }
                notificationsGranted = repository.areNotificationsAllowed()
                bluetoothConnectGranted = repository.isBluetoothConnectAllowed()
                exactAlarmGranted = repository.canScheduleExactAlarms()
                refreshPendingAlarm()
                shieldScope.launch {
                    shieldStatuses = withContext(Dispatchers.Default) { shieldChecker.check() }
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun reportConfigUnread() {
        coroutineScope.launch {
            snackbarHostState.showSnackbar("The settings could not be read. Try again.", duration = SnackbarDuration.Short)
        }
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        snackbarHost = { ClearAirSnackbarHost(snackbarHostState) },
        topBar = { HomeTopBar(dryRun = readConfig?.dryRunMode == true && liveWipePending == false) }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 20.dp)
                .verticalScroll(rememberScrollState())
                .padding(top = 4.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Persistent in-app alarm banner: presented until the owner
            // acknowledges with the Armed PIN. Never dismissable by navigation.
            val alarm = pendingAlarm
            if (alarm != null) {
                PendingAlarmBanner(
                    pendingAlarm = alarm,
                    onAcknowledge = { showAcknowledgeAlarmPinDialog = true }
                )
            }

            // Hero Threat Score Card — big, centered, alarm-style
            DashboardThreatScoreCard(
                streak = streak,
                wipeThreshold = config.wipeThreshold,
                securityState = securityState,
                isEnabled = currentConfig.isEnabled,
                alarmPending = alarm != null,
                onNavigateToBreaches = onNavigateToBreaches
            )

            // Master Activation Card
            MasterActivationCard(
                config = currentConfig,
                context = context,
                pinUsable = pinUsable == true,
                notificationsGranted = notificationsGranted,
                bluetoothConnectGranted = bluetoothConnectGranted,
                exactAlarmGranted = exactAlarmGranted,
                onEnableBlocked = {
                    coroutineScope.launch {
                        snackbarHostState.showSnackbar(
                            message = "Protection requires a usable Armed PIN, notifications, Bluetooth detection, and exact-alarm access enabled.",
                            duration = SnackbarDuration.Short
                        )
                    }
                },
                onPauseRequested = { confirm -> pauseConfirm = confirm },
                onConfigChange = { updated ->
                    if (!configRead) return@MasterActivationCard reportConfigUnread()
                    val saved = SecurityStateRepository.writeAsync { repository.saveConfig(updated) }
                    coroutineScope.launch { currentConfig = saved.await() }
                },
                onVerifiedConfigChange = { updated ->
                    if (!configRead) return@MasterActivationCard reportConfigUnread()
                    val saved = SecurityStateRepository.writeAsync { repository.saveConfig(updated, armedPinVerified = true) }
                    coroutineScope.launch {
                        val effective = saved.await()
                        currentConfig = effective
                        if (!updated.isEnabled && effective.isEnabled) {
                            snackbarHostState.showSnackbar(
                                message = "The pause could not be saved. Try again.",
                                duration = SnackbarDuration.Short
                            )
                        }
                    }
                }
            )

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

            // Shield Status Overview Card
            ShieldStatusCard(shieldStatuses = shieldStatuses)

            PrimaryActionButton(
                text = if (streak > 0) "Clear Threat Streak ($streak pts)" else "Streak Cleared (0 pts)",
                onClick = { showClearStreakPinDialog = true },
                enabled = streak > 0,
                style = CapsuleStyle.Danger
            )

            if (showClearStreakPinDialog) {
                PinVerifyDialog(
                    repository = repository,
                    title = "Clear Threat Streak",
                    description = "Resetting the threat score requires your Armed PIN.",
                    confirmLabel = "Clear Streak",
                    onDismiss = { showClearStreakPinDialog = false },
                    onVerified = {
                        showClearStreakPinDialog = false
                        val cleared = SecurityStateRepository.writeAsync {
                            onClearStreakRequested()
                            repository.readNow { repository.getStreak() }
                        }
                        coroutineScope.launch {
                            readStreak = cleared.await()
                            snackbarHostState.showSnackbar(
                                message = "Threat streak successfully reset to 0 points.",
                                duration = SnackbarDuration.Short
                            )
                        }
                    }
                )
            }

            if (showAcknowledgeAlarmPinDialog) {
                val alarm = pendingAlarm
                if (alarm != null) {
                    // A refused wipe waiting to run again is a pending wipe too.
                    // One that cannot be read now may be waiting.
                    val cancelsWipe = alarm.isCountdown ||
                        repository.readNow { repository.isWipeRetryPending() } != false
                    PinVerifyDialog(
                        repository = repository,
                        title = if (cancelsWipe) "Cancel Pending Wipe" else "Acknowledge Security Alarm",
                        description = if (cancelsWipe)
                            "Enter your Armed PIN to cancel the pending wipe and dismiss this alarm."
                        else
                            "Enter your Armed PIN to acknowledge this alarm and dismiss the banner.",
                        confirmLabel = if (cancelsWipe) "Cancel Wipe" else "Acknowledge",
                        onDismiss = { showAcknowledgeAlarmPinDialog = false },
                        onVerified = {
                            showAcknowledgeAlarmPinDialog = false
                            val acknowledged = SecurityStateRepository.writeAsync {
                                val saved = if (cancelsWipe) {
                                    // Cancelling a pending wipe requires the owner's PIN;
                                    // merely acknowledging never stops a scheduled wipe.
                                    threatEngine.cancelPendingWipe()
                                } else {
                                    repository.clearPendingAlarm()
                                    true
                                }
                                saved to repository.readNow { repository.getSecurityState() }
                            }
                            coroutineScope.launch {
                                val (saved, state) = acknowledged.await()
                                readSecurityState = state
                                liveWipePending = repository.readNow { repository.isLiveWipePending() }
                                // A disarm that was not stored keeps its banner.
                                if (saved) {
                                    pendingAlarm = null
                                    AlarmSiren.current()?.stop()
                                }
                                snackbarHostState.showSnackbar(
                                    message = if (!saved)
                                        ThreatEngine.CANCEL_NOT_SAVED_MESSAGE
                                    else if (cancelsWipe)
                                        "Pending wipe cancelled and alarm acknowledged."
                                    else
                                        "Alarm acknowledged.",
                                    duration = SnackbarDuration.Short
                                )
                            }
                        }
                    )
                }
            }
        }
    }
}

/**
 * A countdown keeps the mode it started in, and a refused wipe runs again as a real one,
 * whatever Dry-Run says now.
 */
private fun SecurityStateRepository.isLiveWipePending(): Boolean =
    isWipeRetryPending() || (getSecurityState() == SecurityState.COUNTDOWN_WIPE && getCountdownLive() == true)

/** Home's top bar: brand tile, name and mode pill. It grows when large text wraps. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeTopBar(dryRun: Boolean) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.background)
            .windowInsetsPadding(TopAppBarDefaults.windowInsets)
            .heightIn(min = 64.dp)
            .padding(horizontal = 20.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(colorResource(R.color.ic_launcher_background)),
            contentAlignment = Alignment.Center
        ) {
            // A launcher shows the middle 72 of the icon's 108 units.
            Image(
                painter = painterResource(R.drawable.ic_launcher_foreground),
                contentDescription = null,
                modifier = Modifier.requiredSize(54.dp)
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(text = "Airgate", style = ClearAirType.rowTitle)
            Text(
                text = "Air-Gapped Shield",
                style = ClearAirType.meta,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        ModeLabel(dryRun = dryRun)
    }
}
