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

package com.airgate.service

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.RadioStateDetector
import com.airgate.detector.SignalListener
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.engine.AlarmNotifier
import com.airgate.engine.GraceWipeScheduler
import com.airgate.engine.ThreatEngine
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import java.security.ProviderException
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf

/**
 * A Keystore failure counts for the audit check whose own work met it, the clock
 * checkpoint included, and for no other one. Three failed checks in a row start
 * the tamper response at the third. Every test runs whole audit ticks on an armed,
 * live watchdog without a breach, once with no grace window and once with one.
 */
@RunWith(AndroidJUnit4::class)
class OutageCountPerCheckTest {

    private class Binder : DhizukuBinderWrapper {
        var wipes = 0
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }

    private class Notifier(context: Context) : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private class Sched : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()

    /** One armed, live install; [check] runs one audit tick as the watchdog does. */
    private inner class Watchdog(graceSeconds: Int, private val updated: Boolean = false) {
        val crypto = FailingReadsCrypto()
        val prefs = InMemorySharedPreferences()
        private val binder = Binder()
        private var elapsed = 5_000L
        private val config = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = graceSeconds)
        val repo: SecurityStateRepository
        private val audit: PostureAudit

        init {
            open().apply {
                assertTrue(savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
                assertEquals(config, saveConfig(config, armedPinVerified = true))
                setSecurityState(SecurityState.ARMED_COMPLIANT)
            }
            drainProtectedWrites()
            repo = open()
            val dhizuku = DhizukuManager(context, binder)
            val engine = ThreatEngine(context, repo, dhizuku, alarmNotifier = Notifier(context), graceWipeScheduler = Sched())
            audit = PostureAudit(context, repo, dhizuku, engine, expectedSignatureHash = "x")
        }

        /** Another repository of the process, as a screen or a receiver has; nothing is cached in it. */
        fun open() = SecurityStateRepository(
            prefs, crypto,
            pinKeyAvailable = { true },
            updatedInstallProvider = { updated },
            elapsedRealtimeProvider = { elapsed }
        )

        fun check(poll: () -> Unit = {}) {
            elapsed += 10_000L
            AuditLoop.tick(
                ensureNetworkRegistration = {},
                checkWifiRadioState = {},
                checkRadioState = {},
                checkSettingsState = { repo.getConfig(); poll() },
                checkTamperOnly = { audit.checkTamperOnly() },
                checkpointClock = { repo.checkpointClock() }
            )
            drainProtectedWrites()
        }

        fun responded() = binder.wipes > 0 || repo.getSecurityState() == SecurityState.COUNTDOWN_WIPE
    }

    @Before
    @After
    fun clearProcessState() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    /** The first of [CHECKS] audit checks that starts the response, per grace window; [fail] fails at [failing]. */
    private fun responseAt(
        vararg failing: Int,
        fail: FailingReadsCrypto.(Boolean) -> Unit = { failAll(it) },
        between: Watchdog.() -> Unit = {}
    ): List<Int?> = listOf(0, 60).map { grace ->
        clearProcessState()
        val watchdog = Watchdog(grace)
        (1..CHECKS).firstOrNull { check ->
            watchdog.crypto.fail(check in failing)
            if (check in failing) assertNotNull("the settings are cached", watchdog.repo.readConfig())
            watchdog.check()
            watchdog.crypto.fail(false)
            watchdog.responded().also { if (!it) watchdog.between() }
        }
    }

    private fun assertResponseAt(check: Int?, actual: List<Int?>) = assertEquals("grace 0, grace 60", listOf(check, check), actual)

    @Test
    fun twoFailedChecksInARow_startNothing() = assertResponseAt(null, responseAt(3, 4))

    @Test
    fun twoFailedChecksWithAWorkingOneBetween_startNothing() = assertResponseAt(null, responseAt(3, 5))

    @Test
    fun twoFailedChecksTwice_startNothing() = assertResponseAt(null, responseAt(3, 4, 6, 7))

    @Test
    fun everyOtherCheckFailing_startsNothing() = assertResponseAt(null, responseAt(3, 5, 7, 9))

    @Test
    fun threeFailedChecksInARow_startTheResponseAtTheThird() = assertResponseAt(5, responseAt(3, 4, 5))

    @Test
    fun aLastingFailureOfTheKeysOnly_startsTheResponseAtTheThirdCheck() =
        assertResponseAt(5, responseAt(3, 4, 5, fail = { if (it) failMacFor += "" else failMacFor.clear() }))

    @Test
    fun aLastingFailureOnlyTheClockCheckpointMeets_startsTheResponseAtTheThirdCheck() {
        assertResponseAt(5, responseAt(3, 4, 5, fail = { failWipeDeadline = it }))
        assertResponseAt(null, responseAt(3, 4, fail = { failWipeDeadline = it }))
    }

    /** [read] of a new repository while the Keystore fails. */
    private fun Watchdog.failedRead() {
        crypto.failAll()
        assertNull(open().readConfig())
        crypto.failAll(false)
    }

    /** The clock save outside any tick, while the Keystore fails. */
    private fun Watchdog.failedClockSave() {
        val failures = ProtectedPrefsStore.operationalFailures()
        crypto.failAll()
        repo.checkpointClock()
        crypto.failAll(false)
        assertTrue("the clock save met no failure", ProtectedPrefsStore.operationalFailures() > failures)
    }

    @Test
    fun aFailedClockSaveAfterTwoFailedChecks_doesNotCount() {
        val responded = listOf(0, 60).map { grace ->
            clearProcessState()
            val watchdog = Watchdog(grace)
            // The Keystore fails during a poll only, so the clock save of the same tick works.
            val failedCheck = { watchdog.check(poll = { watchdog.failedRead() }) }
            repeat(2) { failedCheck() }
            watchdog.failedClockSave()
            watchdog.check()
            val afterTwo = watchdog.responded()
            repeat(3) { failedCheck() }
            assertEquals("such checks count: three in a row respond, grace $grace", true, watchdog.responded())
            afterTwo
        }
        assertEquals("grace 0, grace 60", listOf(false, false), responded)
    }

    @Test
    fun aFailedReadBetweenChecks_doesNotCount() {
        assertResponseAt(null, responseAt(between = { failedRead() }))
        assertResponseAt(null, responseAt(3, 4, between = { failedRead() }))
        assertResponseAt(null, responseAt(3, 4, between = { thread { failedRead() }.join() }))
    }

    @Test
    fun aFailedReadOnAnotherThreadDuringACheck_doesNotCount() {
        val watchdog = Watchdog(graceSeconds = 0)
        repeat(CHECKS) { watchdog.check(poll = { thread { watchdog.failedRead() }.join() }) }
        assertEquals(false, watchdog.responded())
    }

    /**
     * [test] on an updated install that has not stored yet that NFC is off, per grace
     * window. Every check polls the radio, and each poll tries to store it.
     */
    private fun withNfcOffAfterAnUpdate(test: Watchdog.(check: () -> Unit) -> Unit) {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_NFC, true)
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 1)
        for (grace in listOf(0, 60)) {
            clearProcessState()
            val watchdog = Watchdog(grace, updated = true)
            val detector = RadioStateDetector(
                context,
                object : SignalListener {
                    override fun onBreachDetected(event: BreachEvent) = throw AssertionError("a breach: $event")
                },
                // On another thread, as the watchdog's enforcement worker runs it.
                onSeenOff = { type -> thread { watchdog.repo.endUpdateExemption(type) }.join() }
            )
            val check = { watchdog.check(poll = detector::checkRadioState) }
            repeat(RadioStateDetector.OFF_POLLS_TO_SETTLE - 1) { check() }
            watchdog.assertNoNfcRecord()
            assertEquals("still exempt", true, watchdog.open().isExemptAfterUpdate(ViolationType.NFC_ENABLED) == true)
            watchdog.test(check)
        }
    }

    private fun Watchdog.assertNoNfcRecord() {
        assertEquals("a stored record", false, prefs.contains(NFC_RECORD))
    }

    /** After an off read whose record write was refused: nothing is stored, and the seen-off stays in memory. */
    private fun Watchdog.assertNfcSeenOffNotStored() {
        assertNoNfcRecord()
        assertEquals("kept in memory", false, open().isExemptAfterUpdate(ViolationType.NFC_ENABLED) == true)
    }

    @Test
    fun sixChecksThatCannotStoreThatNfcIsOff_startNothing() = withNfcOffAfterAnUpdate { check ->
        var refused = 0
        crypto.onEncrypt = { key ->
            if (key == NFC_RECORD) refused++
            throw ProviderException("Keystore operation failed")
        }
        repeat(6) {
            check()
            assertNotNull("reads work", open().readConfig())
            assertEquals("a response", false, responded())
        }
        assertEquals("the seen-off and its audit retry each check", 12, refused)
        assertNfcSeenOffNotStored()
    }

    @Test
    fun aKeystoreThatFailsCompletelyWhileNfcIsOff_startsTheResponseAtTheThirdCheck() = withNfcOffAfterAnUpdate { check ->
        crypto.failAll()
        repeat(2) { check() }
        crypto.failAll(false)
        crypto.onEncrypt = { throw ProviderException("Keystore operation failed") }
        check()
        assertEquals("a response after two failed checks", false, responded())
        assertNfcSeenOffNotStored()

        crypto.failAll()
        repeat(2) { check() }
        crypto.failAll(false)
        assertEquals("a response before the third failed check", false, responded())
        crypto.failAll()
        check()
        crypto.failAll(false)
        assertEquals("a response at the third failed check", true, responded())
    }

    private companion object {
        const val CHECKS = 9
        const val NFC_RECORD = "update_exemption_ended_NFC_ENABLED"
    }
}