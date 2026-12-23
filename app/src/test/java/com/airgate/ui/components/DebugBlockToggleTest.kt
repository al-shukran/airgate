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
import android.os.UserManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.policy.DevicePolicyEnforcer
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** Block Debugging Features while its enforcement is slow, and after it succeeds. */
@RunWith(RobolectricTestRunner::class)
class DebugBlockToggleTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()

    /** Succeeds once [release] is opened, as a slow Device Owner would. */
    private class SlowEnforcer(context: Context) :
        DevicePolicyEnforcer(context, DhizukuManager(context)) {
        val release = CountDownLatch(1)

        @Volatile
        var selfProtectionLifted = false

        override fun enforceAllPolicies(config: AppConfig): Map<String, Boolean> {
            release.await(10, TimeUnit.SECONDS)
            return mapOf(
                UserManager.DISALLOW_DEBUGGING_FEATURES to true,
                "adb_enabled" to true,
                "development_settings_enabled" to true
            )
        }

        override fun isDebuggingBlockEffective(config: AppConfig) = true

        override fun applySelfProtection(blocked: Boolean): Map<String, Boolean> {
            if (!blocked) selfProtectionLifted = true
            return emptyMap()
        }
    }

    private val enforcer = SlowEnforcer(context)
    private var config by mutableStateOf(AppConfig(isEnabled = true, blockDebuggingFeatures = true))
    private var commits = 0
    private var ordinaryCommits = 0
    private var verifiedCommits = 0
    private var pinRequests = 0
    private var confirm: (() -> Unit)? = null
    private var pauseConfirm: (() -> Unit)? = null

    private fun showCard() {
        composeRule.setContent {
            MasterControlsCard(
                config = config,
                onConfigChange = {
                    config = it
                    commits++
                    ordinaryCommits++
                },
                onConfigFlush = {},
                onVerifiedConfigChange = {
                    config = it
                    commits++
                    verifiedCommits++
                },
                context = context,
                blockEnforcer = enforcer,
                dhizukuGranted = true,
                blockStatus = "",
                blockIsError = false,
                onBlockStatusChange = { _, _ -> },
                pinUsable = true,
                notificationsGranted = true,
                bluetoothConnectGranted = true,
                exactAlarmGranted = true,
                onEnableBlocked = {},
                onPauseRequested = { pauseConfirm = it },
                onUnblockDebuggingRequested = {
                    pinRequests++
                    confirm = it
                },
                onNotificationsBlocked = {},
                onBluetoothBlocked = {},
                onExactAlarmBlocked = {}
            )
        }
    }

    private fun startUnblock() {
        composeRule.onNodeWithTag("block_debugging_switch").performClick()
        composeRule.runOnIdle { confirm!!.invoke() }
        composeRule.waitForIdle()
    }

    private fun finishEnforcement() {
        enforcer.release.countDown()
        composeRule.waitUntil(10_000) { commits > 0 }
    }

    @Test
    fun verifiedUnblock_isCommitted() {
        showCard()
        startUnblock()
        finishEnforcement()

        assertEquals(AppConfig(isEnabled = true, blockDebuggingFeatures = false), config)
        assertFalse(enforcer.selfProtectionLifted)
    }

    @Test
    fun pauseVerifiedAfterAnUnblockLanded_keepsTheUnblock() {
        showCard()
        startUnblock()
        // The pause PIN is asked while the unblock is still being enforced.
        composeRule.onNodeWithTag("enable_watchdog_switch").performClick()
        composeRule.waitForIdle()
        finishEnforcement()
        composeRule.waitForIdle()

        composeRule.runOnIdle { pauseConfirm!!.invoke() }
        composeRule.waitForIdle()

        assertFalse("paused", config.isEnabled)
        assertFalse("the unblock saved meanwhile is kept", config.blockDebuggingFeatures)
    }

    @Test
    fun verifiedUnblock_commitsOnlyThroughTheVerifiedCallback() {
        showCard()
        startUnblock()
        finishEnforcement()

        assertEquals(1, verifiedCommits)
        assertEquals(0, ordinaryCommits)
    }

    @Test
    fun tapDuringEnforcement_asksForNoPin() {
        showCard()
        startUnblock()

        composeRule.onNodeWithTag("block_debugging_switch").performClick()
        composeRule.waitForIdle()

        assertEquals(1, pinRequests)
        finishEnforcement()
    }

    @Test
    fun pauseDuringEnforcement_survivesTheCommit() {
        showCard()
        startUnblock()

        composeRule.runOnIdle { config = config.copy(isEnabled = false) }
        composeRule.waitForIdle()
        finishEnforcement()

        assertFalse("the pause must not be undone", config.isEnabled)
        assertFalse(config.blockDebuggingFeatures)
        assertTrue("a paused app keeps no self-protection", enforcer.selfProtectionLifted)
    }
}
