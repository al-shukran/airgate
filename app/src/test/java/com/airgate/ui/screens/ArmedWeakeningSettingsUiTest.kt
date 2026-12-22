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
 */package com.airgate.ui.screens

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.ResponseTier
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/**
 * While the watchdog is armed, every Settings change that weakens enforcement
 * leaves the config unchanged until the Armed PIN is verified; a change that
 * only strengthens it is saved with no PIN.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ArmedWeakeningSettingsUiTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private val armed = AppConfig(
        isEnabled = true,
        dryRunMode = false,
        deviceProtectionAlarmEnabled = true,
        includeFRPData = true
    )

    private fun showSettings(
        start: AppConfig,
        prefs: InMemorySharedPreferences = InMemorySharedPreferences(),
        crypto: PrefsCrypto = JvmPrefsCrypto()
    ): SecurityStateRepository {
        val repository = SecurityStateRepository(prefs, crypto)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        assertEquals(start, repository.saveConfig(start))
        composeRule.setContent {
            SettingsScreen(
                repository = repository,
                onNavigateToPinManagement = {},
                onBack = {},
                useSystemColors = false,
                onUseSystemColorsChange = {}
            )
        }
        return repository
    }

    private fun assertWaitsForPin(start: AppConfig, expected: (AppConfig) -> Boolean, change: () -> Unit) {
        val repository = showSettings(start)

        change()
        composeRule.waitForIdle()
        composeRule.mainClock.advanceTimeBy(1_000)

        composeRule.onNodeWithText("Weaken Protection").assertExists()
        assertEquals("nothing may change before the PIN is verified", start, repository.getConfig())

        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Apply").performClick()
        composeRule.waitUntil(15_000) { repository.getConfig() != start }
        assertTrue(repository.getConfig().toString(), expected(repository.getConfig()))
    }

    private fun click(tag: String) {
        composeRule.onNodeWithTag(tag).performScrollTo().performClick()
    }

    private fun slide(tag: String, value: Float) {
        composeRule.onNodeWithTag(tag).performScrollTo()
            .performSemanticsAction(SemanticsActions.SetProgress) { it(value) }
    }

    @Test
    fun dryRunOn_waitsForThePin() =
        assertWaitsForPin(armed, { it == armed.copy(dryRunMode = true) }) { click("dry_run_switch") }

    @Test
    fun paranoidPresetOff_waitsForThePin() {
        val paranoid = AppConfig.aggressivePreset().copy(dryRunMode = false, deviceProtectionAlarmEnabled = true)
        // Only the preset's limits go back to their defaults: a live wipe stays
        // live, and the owner's alarm and FRP choices stay as they were.
        val expected = AppConfig(isEnabled = true, dryRunMode = false, deviceProtectionAlarmEnabled = true, includeFRPData = true)
        assertWaitsForPin(paranoid, { it == expected }) { click("paranoid_mode_switch") }
    }

    @Test
    fun paranoidPresetOff_whilePaused_keepsTheOwnerChoices() {
        val start = AppConfig.aggressivePreset().copy(isEnabled = false, dryRunMode = false, deviceProtectionAlarmEnabled = true)
        val repository = showSettings(start)

        click("paranoid_mode_switch")
        composeRule.waitForIdle()
        composeRule.mainClock.advanceTimeBy(1_000)
        composeRule.onNodeWithText("Weaken Protection").assertDoesNotExist()
        composeRule.waitUntil(15_000) { repository.getConfig() != start }

        assertEquals(
            AppConfig(isEnabled = false, dryRunMode = false, deviceProtectionAlarmEnabled = true, includeFRPData = true),
            repository.getConfig()
        )
    }

    @Test
    fun threatLimitRaised_waitsForThePin() =
        assertWaitsForPin(armed, { it.wipeThreshold > armed.wipeThreshold && it.copy(wipeThreshold = armed.wipeThreshold) == armed }) { slide("threat_limit_slider", 5f) }

    @Test
    fun graceWindowRaised_waitsForThePin() =
        assertWaitsForPin(armed, { it.graceWindowSeconds > armed.graceWindowSeconds && it.copy(graceWindowSeconds = armed.graceWindowSeconds) == armed }) { slide("grace_window_slider", 120f) }

    @Test
    fun safetyNetCadenceRaised_waitsForThePin() =
        assertWaitsForPin(armed, { it.safetyNetIntervalMinutes > armed.safetyNetIntervalMinutes && it.copy(safetyNetIntervalMinutes = armed.safetyNetIntervalMinutes) == armed }) { slide("safety_net_slider", 30f) }

    @Test
    fun clockSkewToleranceRaised_waitsForThePin() =
        assertWaitsForPin(armed, { it.clockSkewToleranceMinutes > armed.clockSkewToleranceMinutes && it.copy(clockSkewToleranceMinutes = armed.clockSkewToleranceMinutes) == armed }) { slide("clock_skew_slider", 10f) }

    @Test
    fun deviceProtectionAlarmsOff_waitsForThePin() =
        assertWaitsForPin(armed, { it == armed.copy(deviceProtectionAlarmEnabled = false) }) {
            click("device_protection_alarm_switch")
        }

    @Test
    fun frpResetDataOff_waitsForThePin() =
        assertWaitsForPin(armed, { it == armed.copy(includeFRPData = false) }) { click("include_frp_switch") }

    @Test
    fun milderSelfTamperResponse_waitsForThePin() =
        assertWaitsForPin(armed, { it == armed.copy(selfTamperTier = ResponseTier.ALARM_STREAK) }) {
            click("self_tamper_alarm_streak_chip")
        }

    @Test
    fun unreadablePin_weakeningChangeDisarmsWithoutAPinPrompt() {
        val prefs = InMemorySharedPreferences()
        val repository = showSettings(armed, prefs)
        prefs.edit().putString("pin_record", "enc:broken").commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        click("dry_run_switch")
        composeRule.waitForIdle()
        composeRule.mainClock.advanceTimeBy(1_000)
        composeRule.waitUntil(15_000) { !repository.getConfig().isEnabled }

        composeRule.onNodeWithText("Weaken Protection").assertDoesNotExist()
    }

    @Test
    fun pinThatCannotBeChecked_weakeningChangeWaitsForThePin() {
        val crypto = FailingReadsCrypto()
        val repository = showSettings(armed, crypto = crypto)
        crypto.failMacFor += "pin_record"

        click("dry_run_switch")
        composeRule.waitForIdle()
        composeRule.mainClock.advanceTimeBy(1_000)
        drainProtectedWrites()

        composeRule.onNodeWithText("Weaken Protection").assertExists()
        assertEquals(armed, repository.getConfig())
    }

    @Test
    fun pinThatCannotBeChecked_stricterChangeLeavesTheWatchdogArmed() {
        val crypto = FailingReadsCrypto()
        val repository = showSettings(armed, crypto = crypto)
        crypto.failMacFor += "pin_record"

        slide("threat_limit_slider", 2f)
        composeRule.waitForIdle()
        composeRule.mainClock.advanceTimeBy(1_000)
        drainProtectedWrites()

        assertEquals(armed, repository.getConfig())
    }

    @Test
    fun cancelledPin_leavesTheConfig() {
        val repository = showSettings(armed)

        click("dry_run_switch")
        composeRule.onNodeWithText("Cancel").performClick()
        composeRule.waitForIdle()
        composeRule.mainClock.advanceTimeBy(1_000)

        composeRule.onNodeWithText("Weaken Protection").assertDoesNotExist()
        assertEquals(armed, repository.getConfig())
    }

    @Test
    fun loweringTheThreatLimit_needsNoPin() {
        val repository = showSettings(armed)

        slide("threat_limit_slider", 2f)
        composeRule.waitUntil(15_000) { repository.getConfig().wipeThreshold < armed.wipeThreshold }

        composeRule.onNodeWithText("Weaken Protection").assertDoesNotExist()
    }

    @Test
    fun restoringAChangeNotSavedYet_needsNoPin() {
        val repository = showSettings(armed)

        // Lower the limit, then put it back before the change is saved: the
        // saved config never changed, so nothing is weakened.
        val slider = composeRule.onNodeWithTag("threat_limit_slider").performScrollTo()
        composeRule.mainClock.autoAdvance = false
        slider.performSemanticsAction(SemanticsActions.SetProgress) { it(2f) }
        composeRule.mainClock.advanceTimeByFrame()
        slider.performSemanticsAction(SemanticsActions.SetProgress) { it(3f) }
        composeRule.mainClock.advanceTimeByFrame()

        composeRule.onNodeWithText("Weaken Protection").assertDoesNotExist()
        composeRule.mainClock.autoAdvance = true
        composeRule.mainClock.advanceTimeBy(1_000)
        drainProtectedWrites()
        assertEquals(armed, repository.getConfig())
    }

    @Test
    fun undoingAStricterChangeStillOnTheWriteThread_waitsForThePin() {
        val start = AppConfig(isEnabled = true)
        showSettings(start)
        val release = java.util.concurrent.CountDownLatch(1)
        SecurityStateRepository.writeAsync { release.await(10, java.util.concurrent.TimeUnit.SECONDS) }
        try {
            click("paranoid_mode_switch")
            composeRule.waitForIdle()
            composeRule.mainClock.advanceTimeBy(1_000)
            // Paranoid Mode is on its way to storage; turning it off weakens it.
            click("paranoid_mode_switch")
            composeRule.waitForIdle()

            composeRule.onNodeWithText("Weaken Protection").assertExists()
        } finally {
            release.countDown()
        }
    }

    private companion object {
        const val PIN = "246810"
    }
}
