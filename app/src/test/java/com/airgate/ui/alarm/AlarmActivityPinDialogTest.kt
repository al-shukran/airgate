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

package com.airgate.ui.alarm

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.engine.ThreatEngine
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import java.security.Key
import java.security.Provider
import java.security.ProviderException
import java.security.Security
import java.security.spec.AlgorithmParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.MacSpi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowToast

/**
 * The full-screen alarm's PIN dialog must state only what the PIN really does:
 * a plain breach alarm has no scheduled wipe, so its dialog must not promise to
 * cancel one (issue #1); a countdown alarm's dialog must say the wipe is cancelled.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AlarmActivityPinDialogTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    @Test
    fun plainAlarm_pinDialog_doesNotMentionAPendingWipe() {
        launch(isCountdown = false).use {
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()

            composeRule.onNodeWithText("Enter your Armed PIN", substring = true).assertIsDisplayed()
            composeRule.onNodeWithText("wipe", substring = true, ignoreCase = true).assertDoesNotExist()
        }
    }

    @Test
    fun countdownAlarm_pinDialog_saysThePendingWipeIsCancelled() {
        launch(isCountdown = true).use {
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()

            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
            composeRule.onNodeWithText(
                "Enter your Armed PIN to cancel the pending wipe and dismiss this alarm."
            ).assertIsDisplayed()
            composeRule.onNodeWithText("Cancel Wipe").assertIsDisplayed()
        }
    }

    /**
     * AlarmNotifier launches with CLEAR_TOP | SINGLE_TOP, so a countdown that starts while
     * a plain alarm is on screen reaches the same activity through onNewIntent. The screen
     * and its PIN dialog must then say a wipe is pending.
     */
    @Test
    fun countdownArrivingOnAPlainAlarm_pinDialogSaysThePendingWipeIsCancelled() {
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = false)).setup()
        try {
            controller.newIntent(Intent(ApplicationProvider.getApplicationContext<Context>(), AlarmActivity::class.java)
                .putExtra("is_countdown", true))
            shadowOf(Looper.getMainLooper()).idle()

            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
            // The breach that raised the alarm stays named: the countdown intent carries no category.
            composeRule.onNodeWithText("Wireless").assertIsDisplayed()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /**
     * A countdown whose launch never reached the open alarm, or that a queued disarm hid for a
     * moment while the alarm was recreated: the stored state still says a wipe is pending.
     */
    @Test
    fun countdownStartingUnderAPlainAlarm_isShownAsACountdown() {
        setState(SecurityState.ALARM_ACTIVE)

        launch(isCountdown = false).use {
            composeRule.onNodeWithText("Security Breach").assertIsDisplayed()

            setState(SecurityState.COUNTDOWN_WIPE)

            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").assertDoesNotExist()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
        }
    }

    /** A later plain alarm must not hide a running countdown. */
    @Test
    fun plainAlarmArrivingOnACountdown_staysACountdown() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true)).setup()
        try {
            controller.newIntent(
                alarmIntent(isCountdown = false)
                    .putExtra("breach_category", "USB")
                    .putExtra("breach_description", "USB data session detected")
            )
            shadowOf(Looper.getMainLooper()).idle()

            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("USB data session detected").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** A plain breach during a running countdown launches a fresh alarm with is_countdown=false. */
    @Test
    fun plainAlarmLaunchedDuringACountdown_pinDialogSaysThePendingWipeIsCancelled() {
        setState(SecurityState.COUNTDOWN_WIPE)

        launch(isCountdown = false).use {
            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
        }
    }

    /** A refused wipe ends the countdown: the alarm it raises must not offer to cancel a wipe. */
    @Test
    fun wipeFailureArrivingOnACountdown_pinDialogDoesNotOfferToCancelAWipe() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true)).setup()
        try {
            setState(SecurityState.ALARM_ACTIVE)
            controller.newIntent(
                alarmIntent(isCountdown = false)
                    .putExtra("breach_category", "WIPE FAILED")
                    .putExtra("breach_description", "The wipe was rejected by the system; device data has not been erased.")
            )
            shadowOf(Looper.getMainLooper()).idle()

            composeRule.onNodeWithText("Security Breach").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()
            composeRule.onNodeWithText("Enter your Armed PIN to disarm and dismiss this alarm.").assertIsDisplayed()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertDoesNotExist()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** A refused wipe whose marker cannot be read is still offered for cancelling. */
    @Test
    fun retryMarkerThatCannotBeRead_pinDialogOffersToCancelTheWipe() {
        setState(SecurityState.ALARM_ACTIVE)
        repository().setWipeRetryPending(true)

        launch(isCountdown = false).use {
            composeRule.waitForIdle()
            // A key stored meanwhile: the alarm has to read the list of stored keys again.
            repository().setWipeRanLive(false)
            withKeystoreDown {
                composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()

                composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
            }
        }
    }

    @Test
    fun countdownThatCannotBeReadAtLaunch_isShownOnceItCanBe() {
        setState(SecurityState.COUNTDOWN_WIPE)
        // As after a restart: the state the screens share holds no countdown yet.
        SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto()).setSecurityState(SecurityState.ARMED_COMPLIANT)
        var scenario: ActivityScenario<AlarmActivity>? = null
        try {
            withKeystoreDown {
                scenario = launch(isCountdown = false)
                composeRule.onNodeWithText("Security Breach").assertIsDisplayed()
            }

            composeRule.waitUntil(15_000) {
                composeRule.onAllNodesWithText("Wipe Imminent").fetchSemanticsNodes().isNotEmpty()
            }
        } finally {
            scenario?.close()
        }
    }

    /** A wipe that fires while the countdown alarm is open closes it: no wipe is left to cancel. */
    @Test
    fun wipeExecutedWhileTheCountdownIsShown_closesTheAlarm() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true)).setup()
        try {
            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()

            setState(SecurityState.WIPING)
            shadowOf(Looper.getMainLooper()).idle()
            composeRule.waitForIdle()

            assertTrue(controller.get().isFinishing)
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** The disarm writes run on the write thread: no keystore key is generated on the main thread. */
    @Test
    fun disarm_writesOffTheMainThreadAndClosesTheAlarm() {
        val repository = SecurityStateRepository(ApplicationProvider.getApplicationContext<Context>())
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        FakeAndroidKeyStore.clearGeneratedOn()
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = false)).setup()
        try {
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()
            composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
            composeRule.onNodeWithText("Disarm").performClick()
            composeRule.waitUntil(15_000) { controller.get().isFinishing }

            assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
            drainProtectedWrites()
            val generated = FakeAndroidKeyStore.generatedOn()
            assertTrue("no protected write ran: $generated", generated.keys.any { it.startsWith("AirgateStateGen.") })
            val onMain = generated.filterValues { it == Looper.getMainLooper().thread }.keys
            assertTrue("keys generated on the main thread: $onMain", onMain.isEmpty())
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun setState(state: SecurityState) =
        SecurityStateRepository(ApplicationProvider.getApplicationContext<Context>()).setSecurityState(state)

    @Test
    fun aRecreatedAlarmAfterAVerifiedDisarmClosesWithoutRinging() {
        val saved = android.os.Bundle().apply { putBoolean("disarm_verified", true) }
        val activity = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = false)).create(saved).get()

        assertTrue(activity.isFinishing)
    }

    /** A disarm that was not stored leaves the countdown: the recreated alarm stays and says so. */
    @Test
    fun aRecreatedAlarmStaysWhileTheStoredStateStillHasACountdown() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = recreatedAfterVerifiedDisarm()
        try {
            assertFalse(controller.get().isFinishing)
            controller.start().resume().visible()
            landQueuedWrites()

            assertFalse(controller.get().isFinishing)
            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            assertEquals(ThreatEngine.CANCEL_NOT_SAVED_MESSAGE, ShadowToast.getTextOfLatestToast())
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun aRecreatedAlarmStaysWhileARefusedWipeWaitsToRunAgain() {
        repository().setWipeRetryPending(true)
        val controller = recreatedAfterVerifiedDisarm()
        try {
            assertFalse(controller.get().isFinishing)
            landQueuedWrites()
            assertFalse(controller.get().isFinishing)
        } finally {
            controller.destroy()
        }
    }

    /** The disarm clears the pending alarm of the breach it answers, so that alarm still closes. */
    @Test
    fun aDisarmedAlarmWithAStoredPendingAlarmCloses() {
        val repository = repository()
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setPendingAlarm(pendingAlarm())
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = false)).setup()
        try {
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()
            composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
            composeRule.onNodeWithText("Disarm").performClick()

            composeRule.waitUntil(15_000) { controller.get().isFinishing }
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun aRecreatedPlainAlarmStaysWhenItsDisarmWasNotStored() {
        setState(SecurityState.ALARM_ACTIVE)
        repository().setPendingAlarm(pendingAlarm())

        assertStaysAndSaysNotSaved(NOT_DISMISSED_MESSAGE)
    }

    /** An alarm that adds no point leaves the state armed: only the pending alarm shows it stands. */
    @Test
    fun aRecreatedNoPointAlarmStaysWhenItsDisarmWasNotStored() {
        setState(SecurityState.ARMED_COMPLIANT)
        repository().setPendingAlarm(pendingAlarm())

        assertStaysAndSaysNotSaved(NOT_DISMISSED_MESSAGE)
    }

    @Test
    fun aRecreatedAlarmStaysWhenTheKeystoreFailsAtRecreation() {
        setState(SecurityState.COUNTDOWN_WIPE)

        withKeystoreDown { assertStaysAndSaysNotSaved(ThreatEngine.CANCEL_NOT_SAVED_MESSAGE) }
    }

    /** A pending alarm the Keystore cannot read reads as none, beside a cached armed state. */
    @Test
    fun aRecreatedAlarmStaysWhenThePendingAlarmCannotBeReadOnceTheWritesLand() {
        setState(SecurityState.ARMED_COMPLIANT)
        repository().setPendingAlarm(pendingAlarm())
        val controller = recreatedAfterVerifiedDisarm()
        try {
            withKeystoreDown { landQueuedWrites() }

            assertFalse(controller.get().isFinishing)
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun aDisarmStillQueuedAtRecreationClosesTheRecreatedAlarmOnceItLands() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val repository = repository()
        val release = CountDownLatch(1)
        SecurityStateRepository.writeAsync {
            release.await(10, TimeUnit.SECONDS)
            repository.setSecurityState(SecurityState.ARMED_COMPLIANT)
        }
        val controller = recreatedAfterVerifiedDisarm()
        try {
            assertFalse(controller.get().isFinishing)
            controller.start().resume().visible()
            shadowOf(Looper.getMainLooper()).idle()
            assertFalse(controller.get().isFinishing)

            release.countDown()
            landQueuedWrites()

            assertTrue(controller.get().isFinishing)
        } finally {
            release.countDown()
            controller.pause().stop().destroy()
        }
    }

    /** The countdown intent names no breach. */
    @Test
    fun aRecreatedAlarmKeepsTheBreachThatTheCountdownIntentDoesNotName() {
        val countdown = Intent(ApplicationProvider.getApplicationContext<Context>(), AlarmActivity::class.java)
            .putExtra("is_countdown", true)
        // A configuration change hands the new activity the last intent.
        val controller = recreatedAfter(later = countdown, handedBack = countdown)
        try {
            composeRule.onNodeWithText("Wireless").assertIsDisplayed()
            composeRule.onNodeWithText("Network connection detected").assertIsDisplayed()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** After process death the first intent is handed back: it is older than the saved breach. */
    @Test
    fun aRecreatedAlarmShowsTheLaterBreachNotTheLaunchBreach() {
        val later = alarmIntent(isCountdown = false)
            .putExtra("breach_category", "USB")
            .putExtra("breach_description", "USB data session detected")
        val controller = recreatedAfter(later = later, handedBack = alarmIntent(isCountdown = false))
        try {
            composeRule.onNodeWithText("USB").assertIsDisplayed()
            composeRule.onNodeWithText("USB data session detected").assertIsDisplayed()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun repository() = SecurityStateRepository(ApplicationProvider.getApplicationContext<Context>())

    /** The alarm recreated after the PIN was verified, before the disarm is known to be stored. */
    private fun recreatedAfterVerifiedDisarm(): ActivityController<AlarmActivity> =
        Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true))
            .create(Bundle().apply { putBoolean("disarm_verified", true) })

    /** The recreated alarm stays, before and after the queued writes land, and reports the disarm. */
    private fun assertStaysAndSaysNotSaved(message: String) {
        val controller = recreatedAfterVerifiedDisarm()
        try {
            assertFalse(controller.get().isFinishing)
            landQueuedWrites()

            assertFalse(controller.get().isFinishing)
            assertEquals(message, ShadowToast.getTextOfLatestToast())
            val saved = Bundle()
            controller.saveInstanceState(saved)
            assertFalse(saved.getBoolean("disarm_verified", true))
        } finally {
            controller.destroy()
        }
    }

    private fun pendingAlarm() = PendingAlarm("Wireless", "Network connection detected", 1L, false)

    /** Every Keystore MAC fails while [block] runs, so no protected value can be read or written. */
    private fun withKeystoreDown(block: () -> Unit) {
        val outage = object : Provider("KeystoreDown", 1.0, "every Keystore MAC fails") {
            init {
                put("Mac.HmacSHA256", FailingMac::class.java.name)
            }
        }
        Security.insertProviderAt(outage, 1)
        try {
            block()
        } finally {
            Security.removeProvider(outage.name)
        }
    }

    /** A "Wireless" alarm that received [later], was destroyed and then recreated with [handedBack]. */
    private fun recreatedAfter(later: Intent, handedBack: Intent): ActivityController<AlarmActivity> {
        val saved = Bundle()
        val first = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = false)).setup()
        first.newIntent(later)
        first.saveInstanceState(saved).pause().stop().destroy()
        return Robolectric.buildActivity(AlarmActivity::class.java, handedBack)
            .create(saved).start().resume().visible()
    }

    private fun landQueuedWrites() {
        drainProtectedWrites()
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun launch(isCountdown: Boolean): ActivityScenario<AlarmActivity> =
        ActivityScenario.launch(alarmIntent(isCountdown))

    private fun alarmIntent(isCountdown: Boolean): Intent {
        val context = ApplicationProvider.getApplicationContext<Context>()
        return Intent(context, AlarmActivity::class.java)
            .putExtra("breach_category", "Wireless")
            .putExtra("breach_description", "Network connection detected")
            .putExtra("is_countdown", isCountdown)
    }

    private companion object {
        const val NOT_DISMISSED_MESSAGE = "The alarm was not dismissed. Enter your Armed PIN again."
        const val PIN = "246810"
    }
}

internal class FailingMac : MacSpi() {
    override fun engineGetMacLength() = 32
    override fun engineInit(key: Key?, params: AlgorithmParameterSpec?) = Unit
    override fun engineUpdate(input: Byte) = fail()
    override fun engineUpdate(input: ByteArray?, offset: Int, len: Int) = fail()
    override fun engineDoFinal(): ByteArray = fail()
    override fun engineReset() = Unit

    private fun fail(): Nothing = throw ProviderException("Keystore operation failed")
}
