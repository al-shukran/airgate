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

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.engine.AlarmNotifier
import com.airgate.policy.DevicePolicyEnforcer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.GraphicsMode
import android.content.Context

/**
 * Rendered-behavior tests for the arming gates in the UI: the protection switch
 * (dashboard) and the watchdog / paranoid-preset toggles (settings) must refuse to
 * arm without a usable Armed PIN, without notifications being allowed, or without
 * Bluetooth detection being allowed, and must arm normally when all preconditions
 * hold. The central repository gate (the actual security boundary) is covered
 * separately.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ArmingGateUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val context
        get() = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun dashboardSwitch_refusesToArm_whenNotificationsAreNotGranted() {
        var configChanged = false
        var enableBlocked = false

        composeRule.setContent {
            MasterActivationCard(
                config = AppConfig(),
                context = context,
                pinUsable = true,
                notificationsGranted = false,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = { enableBlocked = true },
                onPauseRequested = {},
                onConfigChange = { configChanged = true },
                onVerifiedConfigChange = { configChanged = true }
            )
        }

        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without notifications", enableBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun dashboardSwitch_refusesToArm_whenBluetoothConnectIsNotGranted() {
        var configChanged = false
        var enableBlocked = false

        composeRule.setContent {
            MasterActivationCard(
                config = AppConfig(),
                context = context,
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = false,
                exactAlarmGranted = true,
                onEnableBlocked = { enableBlocked = true },
                onPauseRequested = {},
                onConfigChange = { configChanged = true },
                onVerifiedConfigChange = { configChanged = true }
            )
        }

        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without bluetooth detection", enableBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun dashboardSwitch_refusesToArm_whenPinIsNotUsable() {
        var configChanged = false
        var enableBlocked = false

        composeRule.setContent {
            MasterActivationCard(
                config = AppConfig(),
                context = context,
                pinUsable = false,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = { enableBlocked = true },
                onPauseRequested = {},
                onConfigChange = { configChanged = true },
                onVerifiedConfigChange = { configChanged = true }
            )
        }

        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without a usable PIN", enableBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun dashboardSwitch_arms_whenAllPreconditionsHold() {
        var configChanged: AppConfig? = null
        var enableBlocked = false

        composeRule.setContent {
            MasterActivationCard(
                config = AppConfig(),
                context = context,
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = { enableBlocked = true },
                onPauseRequested = {},
                onConfigChange = { configChanged = it },
                onVerifiedConfigChange = { configChanged = it }
            )
        }

        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must proceed when all preconditions hold", configChanged?.isEnabled == true)
        assertFalse(enableBlocked)
    }

    @Test
    fun dashboardSwitch_refusesToArm_whenExactAlarmIsNotGranted() {
        var configChanged = false
        var enableBlocked = false

        composeRule.setContent {
            MasterActivationCard(
                config = AppConfig(),
                context = context,
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = false,
                onEnableBlocked = { enableBlocked = true },
                onPauseRequested = {},
                onConfigChange = { configChanged = true },
                onVerifiedConfigChange = { configChanged = true }
            )
        }

        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without exact-alarm access", enableBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun allowNotifications_opensTheAlarmChannel_whenItIsLowered() {
        val manager = context.getSystemService(NotificationManager::class.java)
        shadowOf(manager).setNotificationsEnabled(true)
        manager.createNotificationChannel(
            NotificationChannel(AlarmNotifier.CHANNEL_ID, "alarms", NotificationManager.IMPORTANCE_LOW)
        )
        composeRule.setContent {
            // Scrolls as on the settings screen: the button is below the fold.
            Column(Modifier.verticalScroll(rememberScrollState())) {
                RequiredPermissionsCard(
                    context = LocalContext.current,
                    dhizukuManager = DhizukuManager(context),
                    dhizukuGranted = true,
                    onDhizukuGrantedChange = {},
                    overlayGranted = true,
                    batteryExempt = true,
                    notificationsGranted = false,
                    onNotificationsGrantedChange = {},
                    bluetoothConnectGranted = true,
                    onBluetoothConnectGrantedChange = {},
                    exactAlarmGranted = true,
                    onExactAlarmGrantedChange = {}
                )
            }
        }

        composeRule.onNodeWithText("Allow Notifications").performScrollTo().performClick()
        composeRule.waitForIdle()

        val intent = shadowOf(context.applicationContext as Application).nextStartedActivity
        assertEquals(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS, intent?.action)
        assertEquals(context.packageName, intent?.getStringExtra(Settings.EXTRA_APP_PACKAGE))
        assertEquals(AlarmNotifier.CHANNEL_ID, intent?.getStringExtra(Settings.EXTRA_CHANNEL_ID))
    }

    private fun masterControlsCard(
        pinUsable: Boolean,
        notificationsGranted: Boolean,
        bluetoothConnectGranted: Boolean,
        exactAlarmGranted: Boolean = true,
        onConfigChange: (AppConfig) -> Unit,
        onNotificationsBlocked: () -> Unit = {},
        onBluetoothBlocked: () -> Unit = {},
        onExactAlarmBlocked: () -> Unit = {}
    ) {
        composeRule.setContent {
            MasterControlsCard(
                config = AppConfig(),
                onConfigChange = onConfigChange,
                onConfigFlush = {},
                onVerifiedConfigChange = onConfigChange,
                context = context,
                blockEnforcer = DevicePolicyEnforcer(context, DhizukuManager(context)),
                dhizukuGranted = false,
                blockStatus = "",
                blockIsError = false,
                onBlockStatusChange = { _, _ -> },
                pinUsable = pinUsable,
                notificationsGranted = notificationsGranted,
                bluetoothConnectGranted = bluetoothConnectGranted,
                exactAlarmGranted = exactAlarmGranted,
                onEnableBlocked = {},
                onPauseRequested = {},
                onUnblockDebuggingRequested = {},
                onNotificationsBlocked = onNotificationsBlocked,
                onBluetoothBlocked = onBluetoothBlocked,
                onExactAlarmBlocked = onExactAlarmBlocked
            )
        }
    }

    @Test
    fun settingsEnableWatchdog_refusesToArm_whenNotificationsAreNotGranted() {
        var configChanged = false
        var notificationsBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = false,
            bluetoothConnectGranted = true,
            onConfigChange = { configChanged = true },
            onNotificationsBlocked = { notificationsBlocked = true }
        )

        composeRule.onNodeWithTag("enable_watchdog_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without notifications", notificationsBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun settingsEnableWatchdog_refusesToArm_whenBluetoothConnectIsNotGranted() {
        var configChanged = false
        var bluetoothBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = true,
            bluetoothConnectGranted = false,
            onConfigChange = { configChanged = true },
            onBluetoothBlocked = { bluetoothBlocked = true }
        )

        composeRule.onNodeWithTag("enable_watchdog_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without bluetooth detection", bluetoothBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun settingsParanoidPreset_refusesToArm_whenNotificationsAreNotGranted() {
        var configChanged = false
        var notificationsBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = false,
            bluetoothConnectGranted = true,
            onConfigChange = { configChanged = true },
            onNotificationsBlocked = { notificationsBlocked = true }
        )

        composeRule.onNodeWithTag("paranoid_mode_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("the preset must be refused without notifications", notificationsBlocked)
        assertFalse("no config change may be committed when the preset is refused", configChanged)
    }

    @Test
    fun settingsParanoidPreset_refusesToArm_whenBluetoothConnectIsNotGranted() {
        var configChanged = false
        var bluetoothBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = true,
            bluetoothConnectGranted = false,
            onConfigChange = { configChanged = true },
            onBluetoothBlocked = { bluetoothBlocked = true }
        )

        composeRule.onNodeWithTag("paranoid_mode_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("the preset must be refused without bluetooth detection", bluetoothBlocked)
        assertFalse("no config change may be committed when the preset is refused", configChanged)
    }

    @Test
    fun settingsEnableWatchdog_arms_whenAllPreconditionsHold() {
        var configChanged: AppConfig? = null
        var notificationsBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = true,
            bluetoothConnectGranted = true,
            onConfigChange = { configChanged = it },
            onNotificationsBlocked = { notificationsBlocked = true }
        )

        composeRule.onNodeWithTag("enable_watchdog_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must proceed when all preconditions hold", configChanged?.isEnabled == true)
        assertFalse(notificationsBlocked)
    }

    @Test
    fun settingsEnableWatchdog_refusesToArm_whenExactAlarmIsNotGranted() {
        var configChanged = false
        var exactAlarmBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = true,
            bluetoothConnectGranted = true,
            exactAlarmGranted = false,
            onConfigChange = { configChanged = true },
            onExactAlarmBlocked = { exactAlarmBlocked = true }
        )

        composeRule.onNodeWithTag("enable_watchdog_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("arming must be refused without exact-alarm access", exactAlarmBlocked)
        assertFalse("no config change may be committed when arming is refused", configChanged)
    }

    @Test
    fun settingsParanoidPreset_refusesToArm_whenExactAlarmIsNotGranted() {
        var configChanged = false
        var exactAlarmBlocked = false

        masterControlsCard(
            pinUsable = true,
            notificationsGranted = true,
            bluetoothConnectGranted = true,
            exactAlarmGranted = false,
            onConfigChange = { configChanged = true },
            onExactAlarmBlocked = { exactAlarmBlocked = true }
        )

        composeRule.onNodeWithTag("paranoid_mode_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("the preset must be refused without exact-alarm access", exactAlarmBlocked)
        assertFalse("no config change may be committed when the preset is refused", configChanged)
    }

    @Test
    fun dashboardSwitch_pausing_waitsForThePin() {
        var configChanged: AppConfig? = null
        var confirmPause: (() -> Unit)? = null

        composeRule.setContent {
            MasterActivationCard(
                config = AppConfig(isEnabled = true),
                context = context,
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = {},
                onPauseRequested = { confirmPause = it },
                onConfigChange = { configChanged = it },
                onVerifiedConfigChange = { configChanged = it }
            )
        }

        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("pausing must ask for the PIN", confirmPause != null)
        assertTrue("nothing may change before the PIN is verified", configChanged == null)

        confirmPause!!.invoke()
        assertFalse(configChanged!!.isEnabled)
    }

    @Test
    fun settingsWatchdogToggle_pausing_waitsForThePin() {
        var configChanged: AppConfig? = null
        var confirmPause: (() -> Unit)? = null

        composeRule.setContent {
            MasterControlsCard(
                config = AppConfig(isEnabled = true),
                onConfigChange = { configChanged = it },
                onConfigFlush = {},
                onVerifiedConfigChange = { configChanged = it },
                context = context,
                blockEnforcer = DevicePolicyEnforcer(context, DhizukuManager(context)),
                dhizukuGranted = false,
                blockStatus = "",
                blockIsError = false,
                onBlockStatusChange = { _, _ -> },
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = {},
                onPauseRequested = { confirmPause = it },
                onUnblockDebuggingRequested = {},
                onNotificationsBlocked = {},
                onBluetoothBlocked = {},
                onExactAlarmBlocked = {}
            )
        }

        composeRule.onNodeWithTag("enable_watchdog_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("pausing must ask for the PIN", confirmPause != null)
        assertTrue("nothing may change before the PIN is verified", configChanged == null)

        confirmPause!!.invoke()
        assertFalse(configChanged!!.isEnabled)
    }

    private fun setBlockDebuggingCard(
        config: AppConfig,
        onConfigChange: (AppConfig) -> Unit,
        onUnblockDebuggingRequested: (() -> Unit) -> Unit,
        onBlockStatusChange: (String, Boolean) -> Unit
    ) {
        composeRule.setContent {
            MasterControlsCard(
                config = config,
                onConfigChange = onConfigChange,
                onConfigFlush = {},
                onVerifiedConfigChange = onConfigChange,
                context = context,
                blockEnforcer = DevicePolicyEnforcer(context, DhizukuManager(context)),
                dhizukuGranted = false,
                blockStatus = "",
                blockIsError = false,
                onBlockStatusChange = onBlockStatusChange,
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = {},
                onPauseRequested = {},
                onUnblockDebuggingRequested = onUnblockDebuggingRequested,
                onNotificationsBlocked = {},
                onBluetoothBlocked = {},
                onExactAlarmBlocked = {}
            )
        }
    }

    @Test
    fun blockDebuggingSwitch_turningOffWhileArmed_waitsForThePin() {
        var configChanged: AppConfig? = null
        var confirmUnblock: (() -> Unit)? = null
        var enforcementRan = false

        setBlockDebuggingCard(
            config = AppConfig(isEnabled = true, blockDebuggingFeatures = true),
            onConfigChange = { configChanged = it },
            onUnblockDebuggingRequested = { confirmUnblock = it },
            onBlockStatusChange = { _, _ -> enforcementRan = true }
        )

        composeRule.onNodeWithTag("block_debugging_switch").performClick()
        composeRule.waitForIdle()

        assertTrue("lifting the block while armed must ask for the PIN", confirmUnblock != null)
        assertFalse("no enforcement may run before the PIN is verified", enforcementRan)
        assertTrue("nothing may change before the PIN is verified", configChanged == null)
        // A cancelled PIN dialog never calls confirm: the switch stays on.
        composeRule.onNodeWithTag("block_debugging_switch").assertIsOn()

        // Verified: the enforce-and-verify path runs. Without a Device Owner it
        // cannot be verified, so the config still stays unchanged.
        composeRule.runOnIdle { confirmUnblock!!.invoke() }
        composeRule.waitUntil(5_000) { enforcementRan }
        assertTrue(configChanged == null)
    }

    @Test
    fun blockDebuggingSwitch_turningOffWhilePaused_needsNoPin() {
        var pinRequested = false
        var enforcementRan = false

        setBlockDebuggingCard(
            config = AppConfig(isEnabled = false, blockDebuggingFeatures = true),
            onConfigChange = {},
            onUnblockDebuggingRequested = { pinRequested = true },
            onBlockStatusChange = { _, _ -> enforcementRan = true }
        )

        composeRule.onNodeWithTag("block_debugging_switch").performClick()
        composeRule.waitUntil(5_000) { enforcementRan }

        assertFalse("a paused watchdog asks for no PIN", pinRequested)
    }

    @Test
    fun blockDebuggingSwitch_turningOnWhileArmed_needsNoPin() {
        var pinRequested = false
        var enforcementRan = false

        setBlockDebuggingCard(
            config = AppConfig(isEnabled = true, blockDebuggingFeatures = false),
            onConfigChange = {},
            onUnblockDebuggingRequested = { pinRequested = true },
            onBlockStatusChange = { _, _ -> enforcementRan = true }
        )

        composeRule.onNodeWithTag("block_debugging_switch").performClick()
        composeRule.waitUntil(5_000) { enforcementRan }

        assertFalse("turning the block on asks for no PIN", pinRequested)
    }
}
