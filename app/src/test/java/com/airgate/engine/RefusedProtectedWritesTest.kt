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

package com.airgate.engine

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.AppConfigStore
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.receiver.GraceWipeReceiver
import com.airgate.service.PostureAudit
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.drainProtectedWrites
import com.airgate.ui.components.AuthPinSubmitDecision
import com.airgate.ui.components.decideAuthPinSubmit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.concurrent.thread

/**
 * A protected write that is refused, run together with the audit loop and the
 * countdown receiver: a PIN try never starts a wipe, a decided countdown ends in
 * its wipe or in a PIN disarm, and nothing acts as if the write had been made.
 */
@RunWith(AndroidJUnit4::class)
class RefusedProtectedWritesTest {

    private val context = androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
    private var prefs = FailingCommits()
    private var crypto = FailingReadsCrypto()
    private val wipes = mutableListOf<Long>()
    private val countdowns = mutableListOf<Long>()
    private var alarms = 0
    private var start = 0L
    private var elapsed = 5_000L
    private var alarmDue: Long? = null
    private var exactAlarms = true
    private var bootCount = 1
    private var bootId: String? = null
    private val seconds get() = (elapsed - start) / 1000

    private val binder = object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes += seconds; return true }
    }

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) { alarms++ }
        override fun launchCountdown() { countdowns += seconds }
        override fun launchWipeFailure() {}
    }

    private val scheduler = object : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = exactAlarms
        override fun schedule(config: AppConfig) = scheduleDelay(config.graceWindowSeconds * 1000L)
        override fun scheduleDelay(delayMs: Long): WipeScheduleResult { alarmDue = elapsed + delayMs; return WipeScheduleResult.EXACT_SCHEDULED }
        override fun cancel() { alarmDue = null }
    }

    private val receiver = GraceWipeReceiver(schedulerProvider = { scheduler }, rearmLogger = {})
    private val live = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60, wipeThreshold = 1)

    private fun clearLatches() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @Before
    fun setUp() {
        clearLatches()
        GraceWipeReceiver.managerFactory = { DhizukuManager(it, binder) }
    }

    @After
    fun tearDown() {
        GraceWipeReceiver.managerFactory = { DhizukuManager(it) }
        clearLatches()
    }

    private fun open(from: SharedPreferences = prefs, updated: Boolean = false) =
        SecurityStateRepository(
            from, crypto, bootCountProvider = { bootCount }, bootIdProvider = { bootId },
            pinKeyAvailable = { true }, updatedInstallProvider = { updated },
            elapsedRealtimeProvider = { elapsed }
        )

    private fun restarted() = open(prefs.afterRestart())

    private fun engine(repository: SecurityStateRepository) =
        ThreatEngine(context, repository, DhizukuManager(context, binder), alarmNotifier = notifier, graceWipeScheduler = scheduler)

    /** The watchdog's repository, with everything read once; time counts from here. */
    private fun provision(config: AppConfig = live, updated: Boolean = false): SecurityStateRepository {
        val first = open(updated = updated)
        assertTrue(first.savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        assertEquals(config, first.saveConfig(config, armedPinVerified = true))
        first.setSecurityState(SecurityState.ARMED_COMPLIANT)
        first.setStreak(0)
        first.checkpointClock()
        drainProtectedWrites()
        assertFalse("provisioning latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        start = elapsed
        return open(updated = updated).also { it.getConfig(); it.getSecurityState(); it.getStreak() }
    }

    /** The countdown alarm and the audit loop (every 10 s) for [forSeconds]; [each] runs before each audit check. */
    private fun run(forSeconds: Int, repository: SecurityStateRepository, each: () -> Unit = {}) {
        val audit = PostureAudit(context, repository, DhizukuManager(context, binder), engine(repository), expectedSignatureHash = "x")
        repeat(forSeconds / 10) {
            elapsed += 10_000L
            alarmDue?.takeIf { elapsed >= it }?.let { due ->
                alarmDue = null
                receiver.executeIfDeadlineReached(context, open(), due, elapsed)
            }
            each()
            audit.checkTamperOnly()
            repository.checkpointClock()
            drainProtectedWrites()
        }
    }

    private fun breach(repository: SecurityStateRepository) {
        engine(repository).processBreach(BreachEvent("id", 1L, ViolationType.USB_HOST_LINK, ResponseTier.ALARM_STREAK, 1))
        drainProtectedWrites()
    }

    /** The app, or with [reboot] the phone, starts again from [disk]; returns the repository of the new watchdog. */
    private fun restart(reboot: Boolean = true, disk: FailingCommits = prefs.afterRestart()): SecurityStateRepository {
        clearLatches()
        prefs = disk
        if (reboot) {
            alarmDue = null
            start -= elapsed - 3_000L
            elapsed = 3_000L
            bootCount++
            bootId = bootId?.let { "boot-$bootCount" }
        }
        return open().also { engine(it).reconcilePendingWipe(); drainProtectedWrites() }
    }

    private fun failKeystore(markersOnly: Boolean, failing: Boolean = true) {
        if (markersOnly) crypto.failMarkers = failing else crypto.failAll(failing)
        crypto.failWipeDeadlineWrite = failing
    }

    // --- PIN tries ---

    private fun rightPinOnAFullDisk(graceSeconds: Int) {
        val watchdog = provision(live.copy(graceWindowSeconds = graceSeconds))
        val screen = open()
        fun submit() = decideAuthPinSubmit(screen, { _, _, _, _, _ -> true }, "123456")

        prefs.failCommits = true
        run(60, watchdog) { assertEquals(AuthPinSubmitDecision.NotCounted, submit()) }
        prefs.failCommits = false
        run(120, watchdog)

        assertEquals("a refused try starts no countdown", emptyList<Long>(), countdowns)
        assertEquals("a refused try starts no wipe", emptyList<Long>(), wipes)
        assertEquals(AuthPinSubmitDecision.Unlock, submit())
    }

    @Test
    fun rightPinsThatCannotBeCounted_startNoWipe_withoutGrace() = rightPinOnAFullDisk(graceSeconds = 0)

    @Test
    fun rightPinsThatCannotBeCounted_startNoWipe_withGrace() = rightPinOnAFullDisk(graceSeconds = 60)

    @Test
    fun aResetThatCouldNotBeStored_isStoredAtTheNextAuditCheck() {
        val watchdog = provision()
        val screen = open()
        repeat(4) { screen.tryPin { false } }
        assertEquals(
            AuthPinSubmitDecision.Unlock,
            decideAuthPinSubmit(screen, { _, _, _, _, _ -> crypto.failAll(); true }, "123456")
        )
        crypto.failAll(false)
        run(10, watchdog)

        val after = restarted()
        assertEquals(0, after.getPinFailedAttempts())
        assertEquals(0L, after.getPinLockoutUntil())
    }

    // --- A wipe that waits for its decision ---

    private fun pause(repository: SecurityStateRepository) =
        assertFalse(repository.saveConfig(repository.getConfig().copy(isEnabled = false), armedPinVerified = true).isEnabled)

    @Test
    fun aPauseAndArmingWithinOneAuditCheck_dropsTheWaitingWipe() {
        val watchdog = breachWithAnUnreadableState()
        pause(open())
        assertTrue(open().saveConfig(live.copy(graceWindowSeconds = 0), armedPinVerified = true).isEnabled)
        run(60, watchdog)
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aPause_dropsTheWaitingWipe() {
        val watchdog = breachWithAnUnreadableState()
        pause(open())
        run(60, watchdog)
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aRefusedPause_keepsTheWaitingWipe() {
        val watchdog = breachWithAnUnreadableState()
        prefs.failCommits = true
        open().saveConfig(live.copy(graceWindowSeconds = 0, isEnabled = false), armedPinVerified = true)
        prefs.failCommits = false
        run(10, watchdog)
        assertEquals(1, wipes.size)
    }

    @Test
    fun anAuditCheckBeforeARefusedPauseIsPutBack_keepsTheWaitingWipe() {
        val watchdog = breachWithAnUnreadableState()
        prefs.failCommits = true
        var audit: Thread? = null
        var saves = 0
        crypto.onEncrypt = { key ->
            // The second save puts the stored settings back; the refused pause is still in memory.
            if (key == "config_is_enabled" && ++saves == 2) {
                prefs.failCommits = false
                audit = Thread { run(10, watchdog); configLock { notifyAll() } }.also { it.start() }
                // Lets the audit read the settings, as it can just before this save starts.
                configLock { wait(2_000) }
            }
        }
        open().saveConfig(live.copy(graceWindowSeconds = 0, isEnabled = false), armedPinVerified = true)
        crypto.onEncrypt = {}
        audit!!.join(10_000)

        assertEquals(1, wipes.size)
    }

    /** Runs [block] on the lock every settings read and write takes. */
    @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
    private fun configLock(block: Object.() -> Unit) {
        val lock = AppConfigStore::class.java
        synchronized(lock) { (lock as Object).block() }
    }

    @Test
    fun aPinDisarm_dropsTheWaitingWipe() {
        val watchdog = breachWithAnUnreadableState()
        assertTrue(engine(open()).cancelPendingWipe())
        run(60, watchdog)
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aDisarmDuringABreach_endsTheCountdownThatBreachStarts() {
        val watchdog = provision()
        val screen = engine(open())
        var disarm: Thread? = null
        // The owner disarms while the breach stores its threat point.
        crypto.onEncrypt = { key ->
            if (key == "streak" && disarm == null) {
                disarm = Thread { screen.cancelPendingWipe() }.also { it.start() }
                disarm!!.join(1_000)
            }
        }
        breach(watchdog)
        disarm!!.join(10_000)
        crypto.onEncrypt = {}

        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        run(120, watchdog)
        assertEquals(emptyList<Long>(), wipes)
    }

    // --- Countdowns ---

    @Test
    fun aStoredPointThatReachesTheLimit_startsTheCountdown_whenTheScoreCannotBeReadAfterTheWrite() {
        val watchdog = provision()
        crypto.onEncrypt = { key -> if (key == "streak") crypto.failDecryptFor += key }
        breach(watchdog)
        crypto.onEncrypt = {}
        assertTrue("the point was not stored", crypto.failDecryptFor.remove("streak"))

        assertEquals("one countdown, at once", listOf(0L), countdowns)
        assertEquals(1, restarted().getStreak())
    }

    private fun outageCountdownWipes(markersOnly: Boolean, outageSeconds: Int) {
        var watchdog = provision()
        failKeystore(markersOnly)
        // With only the markers failing, a store opened before the failure can still write.
        if (markersOnly) watchdog = open()
        run(outageSeconds, watchdog)
        failKeystore(markersOnly, failing = false)
        run(600, watchdog)

        assertEquals("one countdown", listOf(30L), countdowns)
        assertEquals("one wipe", 1, wipes.size)
        assertTrue("wiped at ${wipes.single()} s", wipes.single() in 90L..120L)
        assertEquals(SecurityState.WIPING, restarted().getSecurityState())
    }

    @Test
    fun countdownThatCannotBeStored_wipes_markersFail30s() = outageCountdownWipes(markersOnly = true, outageSeconds = 30)

    @Test
    fun countdownThatCannotBeStored_wipes_markersFail60s() = outageCountdownWipes(markersOnly = true, outageSeconds = 60)

    @Test
    fun countdownThatCannotBeStored_wipes_markersFail300s() = outageCountdownWipes(markersOnly = true, outageSeconds = 300)

    @Test
    fun countdownThatCannotBeStored_wipes_allFails30s() = outageCountdownWipes(markersOnly = false, outageSeconds = 30)

    @Test
    fun countdownThatCannotBeStored_wipes_allFails60s() = outageCountdownWipes(markersOnly = false, outageSeconds = 60)

    @Test
    fun countdownThatCannotBeStored_wipes_allFails300s() = outageCountdownWipes(markersOnly = false, outageSeconds = 300)

    @Test
    fun countdownThatCannotBeStored_isStoredOnRecovery_andADisarmEndsIt() {
        val watchdog = provision()
        failKeystore(markersOnly = false)
        run(30, watchdog)
        assertEquals(listOf(30L), countdowns)
        assertFalse("nothing can be stored yet", engine(open()).cancelPendingWipe())
        assertEquals("a refused disarm keeps the countdown", SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
        failKeystore(markersOnly = false, failing = false)
        run(10, watchdog)

        val after = restarted()
        assertEquals(SecurityState.COUNTDOWN_WIPE, after.getSecurityState())
        assertEquals("the deadline did not move", start + 90_000L, after.getWipeDeadline())
        assertEquals(true, after.getCountdownLive())
        assertEquals(true, after.getPendingAlarm()?.isCountdown)

        assertTrue(engine(open()).cancelPendingWipe())
        run(600, watchdog)
        assertEquals("disarmed", emptyList<Long>(), wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted().getSecurityState())

        breach(watchdog)
        run(60, watchdog)
        assertEquals("a later breach is answered", 1, wipes.size)
    }

    @Test
    fun countdownOnAFullDisk_wipes() {
        val watchdog = provision()
        engine(watchdog).processSelfDefenseBreach("not stored")
        prefs.failCommits = true
        assertFalse(engine(open()).cancelPendingWipe())
        run(300, watchdog)
        assertEquals(listOf(60L), wipes)
    }

    @Test
    fun aRefusedWriteTriedAgain_isNoOutage() {
        val watchdog = provision()
        crypto.failEncryptFor += "security_state"
        watchdog.setSecurityState(SecurityState.ALARM_ACTIVE)
        run(300, watchdog)
        assertEquals(emptyList<Long>(), countdowns)
        crypto.failEncryptFor.clear()
        run(10, watchdog)
        assertEquals(SecurityState.ALARM_ACTIVE, restarted().getSecurityState())
    }

    @Test
    fun disarmWithADeadlineThatCannotBeCleared_keepsTheGraceTimeOfALaterOutage() {
        val watchdog = provision()
        engine(watchdog).processSelfDefenseBreach("start a countdown")
        crypto.failWipeDeadlineWrite = true
        val disarmed = engine(watchdog).cancelPendingWipe()
        crypto.failWipeDeadlineWrite = false
        if (!disarmed) assertTrue(engine(watchdog).cancelPendingWipe())
        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())

        elapsed += 3_600_000L
        start = elapsed
        countdowns.clear()
        crypto.failMacFor += "security_state"
        val later = open()
        run(30, later) { later.getSecurityState() }

        assertEquals("the full grace window starts", listOf(30L), countdowns)
        assertEquals("no wipe before it ends", emptyList<Long>(), wipes)
        crypto.failMacFor.clear()
        assertTrue(engine(open()).cancelPendingWipe())
    }

    @Test
    fun aDeadlineLeftWithoutACountdown_isDroppedAtTheNextStart() {
        val watchdog = provision()
        crypto.failWipeDeadlineWrite = true
        watchdog.setWipeDeadline(elapsed + 60_000L)
        crypto.failWipeDeadlineWrite = false
        val restarted = restart(reboot = false)
        assertEquals(0L, restarted.getWipeDeadline())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
    }

    private fun outageDuringACountdown(outageSeconds: Int) {
        val watchdog = provision()
        engine(open()).processSelfDefenseBreach("start a countdown")
        failKeystore(markersOnly = false)
        run(outageSeconds, watchdog)
        failKeystore(markersOnly = false, failing = false)
        run(300, watchdog)

        assertEquals("the countdown is not started again", listOf(0L), countdowns)
        assertEquals("the wipe comes at the first deadline", listOf(60L), wipes)
    }

    @Test
    fun aPlainDeadlineOfAnEarlierVersionThatCannotBeMoved_startsNoCountdown() {
        prefs.edit().putLong("wipe_deadline", 90_000L).commit()
        crypto.failEncryptFor += "wipe_deadline_protected"
        engine(open()).reconcilePendingWipe()
        assertEquals(emptyList<Long>(), countdowns)
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aDeadlineThatCannotBeRead_keepsTheRunningCountdown() = outageDuringACountdown(outageSeconds = 30)

    @Test
    fun aDeadlineThatCannotBeRead_stillEndsInTheWipe() = outageDuringACountdown(outageSeconds = 120)

    // --- A restart from the disk copy after refused writes ---

    /** [refused] on a full disk, the stored state opened again, a restart: twice, of the app and then of the phone. */
    private fun startsNoWipe(graceSeconds: Int, enabled: Boolean = true, refused: (SecurityStateRepository) -> Unit) {
        var watchdog = provision(live.copy(isEnabled = enabled, graceWindowSeconds = graceSeconds, wipeThreshold = 3))
        prefs.failCommits = true
        for (reboot in listOf(false, true)) {
            refused(watchdog)
            open()
            watchdog = restart(reboot)
            run(120, watchdog)
        }
        prefs.failCommits = false
        run(120, watchdog)
        run(120, restart())

        assertEquals("no countdown", emptyList<Long>(), countdowns)
        assertEquals("no wipe", emptyList<Long>(), wipes)
    }

    private fun tryPin(right: Boolean) = decideAuthPinSubmit(open(), { _, _, _, _, _ -> right }, "123456")

    private fun refusedTry(right: Boolean) = assertEquals(AuthPinSubmitDecision.NotCounted, tryPin(right))

    @Test
    fun aRestartAfterARefusedRightPin_startsNoWipe_withoutGrace() = startsNoWipe(0) { refusedTry(right = true) }

    @Test
    fun aRestartAfterARefusedRightPin_startsNoWipe_withGrace() = startsNoWipe(60) { refusedTry(right = true) }

    @Test
    fun aRestartAfterARefusedWrongPin_startsNoWipe_withoutGrace() = startsNoWipe(0) { refusedTry(right = false) }

    @Test
    fun aRestartAfterARefusedWrongPin_startsNoWipe_withGrace() = startsNoWipe(60) { refusedTry(right = false) }

    @Test
    fun aRestartAfterARefusedThreatPoint_startsNoWipe_withoutGrace() = startsNoWipe(0, refused = ::breach)

    @Test
    fun aRestartAfterARefusedThreatPoint_startsNoWipe_withGrace() = startsNoWipe(60, refused = ::breach)

    @Test
    fun aRestartAfterARefusedPin_startsNoWipe_whilePaused() =
        startsNoWipe(0, enabled = false) { refusedTry(right = true) }

    @Test
    fun anOlderCopyPutBackAfterRefusedWrites_startsTheResponse() {
        provision()
        val older = prefs.afterRestart()
        assertTrue(tryPin(right = false) is AuthPinSubmitDecision.IncorrectPin)
        prefs.failCommits = true
        refusedTry(right = true)
        open()

        run(120, restart(disk = older))
        assertEquals("one countdown", 1, countdowns.size)
        assertEquals("one wipe", 1, wipes.size)
    }

    /** A breach at the limit on a full disk: its countdown starts at the next audit check and is held in memory only. */
    private fun countdownOnAFullDisk(config: AppConfig = live): SecurityStateRepository {
        val watchdog = provision(config)
        prefs.failCommits = true
        watchdog.setStreak(config.wipeThreshold - 1)
        breach(watchdog)
        run(10, watchdog)
        assertEquals(listOf(10L), countdowns)
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted().getSecurityState())
        clearLatches()
        return watchdog
    }

    /** The countdown of [countdownOnAFullDisk] is taken up again and ends at its first deadline. */
    private fun assertRunsOnToItsWipe(watchdog: SecurityStateRepository, deadline: Long = start + 70_000L) {
        assertEquals(SecurityState.COUNTDOWN_WIPE, watchdog.getSecurityState())
        assertEquals("the same deadline", deadline, watchdog.getWipeDeadline())
        assertFalse("no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        val left = watchdog.getWipeRemainingMs() / 1000
        val from = seconds
        run(120, watchdog)
        assertEquals("one wipe", 1, wipes.size)
        assertTrue("at the deadline: ${wipes.single()} s", wipes.single() in from + left until from + left + 10)
    }

    @Test
    fun aCountdownThatCouldNotBeStored_runsOnAfterAReboot() {
        countdownOnAFullDisk()
        val deadline = start + 70_000L
        assertRunsOnToItsWipe(restart(), deadline)
        assertEquals("shown again", listOf(10L, 10L), countdowns)
    }

    @Test
    fun aCountdownThatCouldNotBeStored_runsOnAfterAProcessRestart() {
        countdownOnAFullDisk()
        assertRunsOnToItsWipe(restart(reboot = false))
        assertEquals("at the first deadline", listOf(70L), wipes)
    }

    /**
     * A countdown on a full disk through [reboots] reboots, each 9 s after the last audit check
     * and after one more start of the app: each may delay the wipe by 10 s, none brings it forward.
     */
    private fun endsInTimeAcrossReboots(reboots: Int) {
        var watchdog = countdownOnAFullDisk()
        repeat(reboots) {
            watchdog = restart(reboot = false)
            run(10, watchdog)
            elapsed += 9_000L
            watchdog = restart()
            assertEquals(SecurityState.COUNTDOWN_WIPE, watchdog.getSecurityState())
        }
        run(120, watchdog)

        assertEquals("one wipe", 1, wipes.size)
        // [seconds] leaves out the 3 s each boot took before the app started; the clock counts them.
        val at = wipes.single() + 3 * reboots
        assertTrue("wiped at $at s", at in 70L..70L + 10 * reboots + 10)
        assertFalse("no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun aCountdownThatCouldNotBeStored_endsInTime_afterOneReboot() {
        bootId = "boot-1"
        endsInTimeAcrossReboots(1)
    }

    @Test
    fun aCountdownThatCouldNotBeStored_endsInTime_afterSeveralReboots() {
        bootId = "boot-1"
        endsInTimeAcrossReboots(3)
    }

    @Test
    fun aCountdownThatCouldNotBeStored_endsInTime_withoutABootId() = endsInTimeAcrossReboots(3)

    @Test
    fun aCountdownThatCouldNotBeStored_runsOn_whenTheStateWasOpenedBefore() {
        countdownOnAFullDisk()
        open()
        assertRunsOnToItsWipe(restart(reboot = false))
    }

    @Test
    fun aCountdownThatCouldNotBeStored_runsOn_whenStorageIsFreedAfterTheRestart() {
        countdownOnAFullDisk()
        val watchdog = restart(reboot = false)
        prefs.failCommits = false
        assertRunsOnToItsWipe(watchdog)
        assertEquals(SecurityState.WIPING, restarted().getSecurityState())
    }

    @Test
    fun aCountdownThatCouldNotBeStored_keepsItsDeadlineOverSeveralRestarts() {
        countdownOnAFullDisk()
        repeat(3) {
            run(10, restart(reboot = false))
            assertEquals(start + 70_000L, open().getWipeDeadline())
        }
        assertRunsOnToItsWipe(restart(reboot = false))
        assertEquals("at the first deadline", listOf(70L), wipes)
    }

    @Test
    fun aCountdownThatCouldNotBeStored_isNotLostByASecondRestartBeforeTheFirstAuditCheck() {
        countdownOnAFullDisk()
        restart(reboot = false)
        assertRunsOnToItsWipe(restart(reboot = false))
    }

    @Test
    fun aCountdownThatCouldNotBeStored_runsOn_whenTamperingOnlyAddsAPoint() {
        countdownOnAFullDisk(live.copy(wipeThreshold = 3, selfTamperTier = ResponseTier.ALARM_STREAK))
        assertRunsOnToItsWipe(restart(reboot = false))
    }

    @Test
    fun aPausedWatchdogsCountdownThatCouldNotBeStored_runsOn() {
        pausedCountdownOnAFullDisk()
        assertRunsOnToItsWipe(restart(reboot = false), deadline = start + 60_000L)
    }

    @Test
    fun aSimulatedCountdownThatCouldNotBeStored_isSimulatedAgain() {
        countdownOnAFullDisk(live.copy(dryRunMode = true))
        val watchdog = restart(reboot = false)
        assertEquals(start + 70_000L, watchdog.getWipeDeadline())
        run(50, watchdog)
        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
        run(20, watchdog)

        assertEquals("no real wipe", emptyList<Long>(), wipes)
        assertEquals(SecurityState.WIPING, open().getSecurityState())
        assertEquals(false, open().getWipeRanLive())
    }

    @Test
    fun aCountdownThatCouldNotBeStored_wipesAtAStartAfterItsDeadline() {
        countdownOnAFullDisk()
        elapsed += 120_000L
        restart(reboot = false)
        assertEquals("no new grace window", listOf(130L), wipes)
        assertEquals(listOf(10L), countdowns)
    }

    @Test
    fun aSimulatedCountdownThatCouldNotBeStored_endsAtAStartAfterItsDeadline() {
        countdownOnAFullDisk(live.copy(dryRunMode = true))
        elapsed += 120_000L
        val watchdog = restart(reboot = false)
        assertEquals(SecurityState.WIPING, watchdog.getSecurityState())
        assertEquals(false, watchdog.getWipeRanLive())
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aCountdownStoredOnceStorageIsFreed_keepsItsDeadlineAfterARestart() {
        val watchdog = countdownOnAFullDisk()
        prefs.failCommits = false
        run(10, watchdog)
        val deadline = watchdog.getWipeDeadline()
        val restarted = restart(reboot = false)

        assertEquals(deadline, restarted.getWipeDeadline())
        assertFalse("no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        run(120, restarted)
        assertEquals("the same countdown", listOf(10L), countdowns)
        assertEquals(listOf(70L), wipes)
    }

    @Test
    fun aResumedCountdown_endsInItsWipeWhileNoPinCanBeCounted() {
        countdownOnAFullDisk()
        val watchdog = restart(reboot = false)
        run(120, watchdog) {
            if (wipes.isEmpty()) assertEquals(AuthPinSubmitDecision.NotCounted, tryPin(right = true))
            assertFalse("a disarm that is not stored is refused", wipes.isEmpty() && engine(open()).cancelPendingWipe())
        }
        assertEquals(listOf(70L), wipes)
    }

    @Test
    fun aDisarmBeforeTheCountdownIsTakenUp_isRefusedOrHolds() {
        countdownOnAFullDisk()
        clearLatches()
        prefs = prefs.afterRestart()
        assertFalse("not stored", engine(open()).cancelPendingWipe())
        assertEquals("the countdown stays", SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
        assertEquals(start + 70_000L, open().getWipeDeadline())
        prefs.failCommits = false
        assertTrue(engine(open()).cancelPendingWipe())
        assertStaysDisarmed(open())
    }

    // --- The right PIN after a restart ---

    private fun pausedCountdownOnAFullDisk() {
        val watchdog = provision(live.copy(isEnabled = false))
        prefs.failCommits = true
        engine(watchdog).processStateTamperBreach("tampered while paused")
        assertEquals(listOf(0L), countdowns)
    }

    private fun assertStaysDisarmed(watchdog: SecurityStateRepository) {
        countdowns.clear()
        run(60, watchdog)
        run(60, restart(reboot = false))
        prefs.failCommits = true
        refusedTry(right = false)
        run(60, restart())
        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        assertEquals(0L, open().getWipeDeadline())
        assertEquals("no countdown", emptyList<Long>(), countdowns)
        assertEquals("no wipe", emptyList<Long>(), wipes)
    }

    private fun theRightPinEndsIt(freed: () -> Unit = {}) {
        for (reboot in listOf(false, true)) {
            if (reboot) {
                prefs.failCommits = true
                engine(open()).processSelfDefenseBreach("a second countdown")
                countdowns.clear()
            }
            val watchdog = restart(reboot)
            prefs.failCommits = false
            freed()
            assertEquals(AuthPinSubmitDecision.Unlock, tryPin(right = true))
            assertTrue(engine(open()).cancelPendingWipe())
            countdowns.clear()
            run(60, watchdog)
            run(60, restart(reboot = false))
            assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
            assertEquals("no countdown", emptyList<Long>(), countdowns)
            assertEquals("no wipe", emptyList<Long>(), wipes)
        }
    }

    @Test
    fun theRightPinAfterARestart_endsACountdownThatCouldNotBeStored() {
        countdownOnAFullDisk()
        theRightPinEndsIt()
        assertStaysDisarmed(open())
    }

    @Test
    fun theRightPinAfterARestart_endsIt_whenTamperingAddsAPoint() {
        countdownOnAFullDisk(live.copy(selfTamperTier = ResponseTier.ALARM_STREAK))
        theRightPinEndsIt()
    }

    @Test
    fun theRightPinAfterARestart_endsIt_whenTheGraceTimeWasSetToZero() {
        countdownOnAFullDisk()
        restart(reboot = false)
        prefs.failCommits = false
        assertEquals(0, open().saveConfig(live.copy(graceWindowSeconds = 0), armedPinVerified = true).graceWindowSeconds)
        assertEquals(AuthPinSubmitDecision.Unlock, tryPin(right = true))
        assertTrue(engine(open()).cancelPendingWipe())
        assertStaysDisarmed(open())
    }

    @Test
    fun theRightPinAfterARestart_endsIt_whenExactAlarmsAreLostAfterwards() {
        countdownOnAFullDisk()
        restart(reboot = false)
        prefs.failCommits = false
        assertEquals(AuthPinSubmitDecision.Unlock, tryPin(right = true))
        assertTrue(engine(open()).cancelPendingWipe())
        exactAlarms = false
        assertStaysDisarmed(open())
    }

    @Test
    fun theRightPinAfterARestart_endsIt_whilePaused() {
        pausedCountdownOnAFullDisk()
        theRightPinEndsIt()
    }

    @Test
    fun theRightPinAfterARestart_endsASimulatedOne() {
        countdownOnAFullDisk(live.copy(dryRunMode = true))
        theRightPinEndsIt()
    }

    // --- State and deadline are stored together ---

    /** What the file on disk holds for the state, the deadline and the countdown's mode. */
    private fun storedCountdown() =
        prefs.afterRestart().all.filterKeys { it in setOf("security_state", "wipe_deadline_protected", "countdown_live") }

    @Test
    fun aStartThatCannotBeStored_leavesTheStateAndTheDeadlineInTheFileAsTheyWere() {
        provision()
        for (key in listOf("security_state", "wipe_deadline_protected", "countdown_live")) {
            val before = storedCountdown()
            crypto.failEncryptFor += key
            engine(open()).processSelfDefenseBreach("start a countdown")
            assertEquals(key, before, storedCountdown())
            crypto.failEncryptFor.clear()

            val deadline = open().getWipeDeadline()
            val restarted = restart(reboot = false)
            assertEquals("$key: the countdown is not lost", SecurityState.COUNTDOWN_WIPE, restarted.getSecurityState())
            assertEquals(key, deadline, restarted.getWipeDeadline())
            assertTrue(engine(restarted).cancelPendingWipe())
        }
    }

    @Test
    fun aDisarmThatCannotBeStored_leavesTheStateAndTheDeadlineInTheFileAsTheyWere() {
        val watchdog = provision()
        engine(watchdog).processSelfDefenseBreach("start a countdown")
        val before = storedCountdown()
        val deadline = watchdog.getWipeDeadline()
        val outsideMeanwhile = mutableSetOf<Long?>()
        for (key in listOf("security_state", "wipe_deadline_protected")) {
            crypto.onEncrypt = { outsideMeanwhile += crypto.wipeDeadline() }
            crypto.failEncryptFor += key
            assertFalse(engine(open()).cancelPendingWipe())
            crypto.failEncryptFor.clear()
            crypto.onEncrypt = {}
            assertEquals(key, before, storedCountdown())
            assertEquals("the record outside the file stays meanwhile", setOf<Long?>(deadline), outsideMeanwhile)
        }
        prefs.failCommits = true
        assertFalse(engine(open()).cancelPendingWipe())
        assertEquals("full disk", before, storedCountdown())
        val restarted = restart(reboot = false)
        assertEquals(SecurityState.COUNTDOWN_WIPE, restarted.getSecurityState())
        assertEquals(deadline, restarted.getWipeDeadline())
    }

    // --- The deadline cannot be read at the start ---

    @Test
    fun aDeadlineThatCannotBeReadAtTheStart_isTakenUpAtALaterAuditCheck() {
        countdownOnAFullDisk()
        crypto.failWipeDeadline = true
        val watchdog = restart(reboot = false)
        run(10, watchdog)
        assertEquals("nothing is decided", listOf(10L), countdowns)
        crypto.failWipeDeadline = false
        run(10, watchdog)
        assertRunsOnToItsWipe(watchdog)
        assertEquals("at the first deadline", listOf(70L), wipes)
    }

    // --- An older copy of the file ---

    private fun anOlderCopyKeepsTheDeadline(readableAtStart: Boolean) {
        val watchdog = provision()
        val older = prefs.afterRestart()
        engine(watchdog).processSelfDefenseBreach("start a countdown")
        val deadline = watchdog.getWipeDeadline()
        repeat(3) {
            elapsed += 5_000L
            crypto.failWipeDeadline = !readableAtStart
            val restarted = restart(reboot = false, disk = older.afterRestart())
            crypto.failWipeDeadline = false
            assertTrue("the older copy latches tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
            ProtectedPrefsStore.markProcessTampered()
            run(10, restarted)
            assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
            assertEquals("the deadline does not move", deadline, open().getWipeDeadline())
        }
        run(120, open())
        assertEquals("one wipe at the first deadline", 1, wipes.size)
        assertTrue("${wipes.single()} s", wipes.single() in 60L until 70L)
    }

    @Test
    fun anOlderCopyDuringACountdown_latchesTamperAndKeepsTheDeadline() = anOlderCopyKeepsTheDeadline(readableAtStart = true)

    @Test
    fun anOlderCopyDuringACountdown_keepsTheDeadline_whenItCannotBeReadAtTheStart() =
        anOlderCopyKeepsTheDeadline(readableAtStart = false)

    // --- A countdown whose stored state was changed ---

    private fun aCountdownWhoseStateIsChangedStillRuns(change: (older: FailingCommits) -> Unit) {
        val watchdog = provision()
        val older = prefs.afterRestart()
        engine(watchdog).processSelfDefenseBreach("start a countdown")
        val deadline = start + 60_000L
        assertEquals(SecurityState.COUNTDOWN_WIPE, watchdog.getSecurityState())
        assertEquals(deadline, watchdog.getWipeDeadline())
        change(older)
        val restarted = restart(reboot = false)
        assertTrue("the change latches tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        assertEquals("the countdown is taken up", SecurityState.COUNTDOWN_WIPE, restarted.getSecurityState())
        assertEquals("the same deadline", deadline, restarted.getWipeDeadline())
        run(120, restarted)
        assertEquals("one wipe at the first deadline", listOf(60L), wipes)
    }

    @Test
    fun aCountdownWhoseStoredStateWasDeleted_runsOnToItsWipe() =
        aCountdownWhoseStateIsChangedStillRuns {
            prefs.edit().remove("security_state").commit()
        }

    @Test
    fun aCountdownWhoseStoredStateWasPutBackFromAnOlderCopy_runsOnToItsWipe() =
        aCountdownWhoseStateIsChangedStillRuns { older ->
            prefs.edit().putString("security_state", older.getString("security_state", null)).commit()
        }

    // --- A deadline that must not be taken up ---

    @Test
    fun aDeadlineLeftWithoutACountdown_isNotTakenUp_whenItsRecordCannotBeRemoved() {
        val watchdog = provision()
        crypto.failWipeDeadlineWrite = true
        watchdog.setWipeDeadline(elapsed + 60_000L)
        restart(reboot = false)
        val again = restart(reboot = false)
        crypto.failWipeDeadlineWrite = false
        run(120, again)
        assertEquals(0L, open().getWipeDeadline())
        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aPausedCountdownOfAnEarlierVersion_isNotTakenUp_whenItsRecordCannotBeRemoved() {
        val watchdog = provision(live.copy(isEnabled = false))
        watchdog.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        watchdog.setWipeDeadline(elapsed + 5_000L)
        elapsed += 10_000L
        crypto.failWipeDeadlineWrite = true
        restart(reboot = false)
        val again = restart(reboot = false)
        crypto.failWipeDeadlineWrite = false
        run(120, again)
        assertEquals("cancelled with an alarm", SecurityState.ALARM_ACTIVE, open().getSecurityState())
        assertEquals(0L, open().getWipeDeadline())
        assertEquals(emptyList<Long>(), wipes)
    }

    // --- A pause ---

    private fun refusedPauseStaysArmed(refuse: () -> Unit, allow: () -> Unit) {
        val watchdog = provision()
        refuse()
        val shown = open().saveConfig(live.copy(isEnabled = false), armedPinVerified = true)
        assertEquals("the pause is not reported as made", live, shown)
        assertEquals("this process stays armed too", live, watchdog.getConfig())
        allow()
        assertEquals(live, restarted().getConfig())

        assertFalse(open().saveConfig(live.copy(isEnabled = false), armedPinVerified = true).isEnabled)
        assertFalse("a pause that is stored holds", restarted().getConfig().isEnabled)
    }

    @Test
    fun aPauseOnAFullDisk_isNotReportedAsMade() =
        refusedPauseStaysArmed({ prefs.failCommits = true }, { prefs.failCommits = false })

    @Test
    fun aPauseThatCannotBeEncrypted_isNotReportedAsMade() =
        refusedPauseStaysArmed({ crypto.failEncryptFor += "config_is_enabled" }, { crypto.failEncryptFor.clear() })

    // --- The marker of a refused wipe ---

    @Test
    fun aRemovedRetryMarkerInTheFile_startsNoWipe_andADisarmIsAccepted() {
        val watchdog = provision(live.copy(graceWindowSeconds = 0))
        watchdog.setWipeRetryPending(true)
        val marker = prefs.getString("wipe_retry_pending", null)!!
        assertTrue(engine(watchdog).cancelPendingWipe())
        assertFalse(prefs.contains("wipe_retry_pending"))

        prefs.edit().putString("wipe_retry_pending", marker).commit()
        assertFalse(watchdog.isWipeRetryPending())
        run(30, watchdog)
        assertEquals(emptyList<Long>(), wipes)
        assertTrue(engine(watchdog).cancelPendingWipe())
        assertFalse("the disarm removes it from the file", prefs.contains("wipe_retry_pending"))
    }

    @Test
    fun aRefusedWipe_isStillTriedAgain() {
        val watchdog = provision(live.copy(graceWindowSeconds = 0))
        watchdog.setWipeRetryPending(true)
        run(10, watchdog)
        assertEquals(listOf(10L), wipes)
    }

    @Test
    fun aDeletedRetryMarker_stillCountsAsPending() {
        provision().setWipeRetryPending(true)
        prefs.edit().remove("wipe_retry_pending").commit()
        assertTrue(open().isWipeRetryPending())
    }

    // --- Threat points ---

    @Test
    fun aPointAtTheLimitThatCannotBeEncrypted_startsTheResponse() {
        val watchdog = provision(live.copy(graceWindowSeconds = 0, wipeThreshold = 2))
        watchdog.setStreak(1)
        crypto.failEncryptFor += "streak"
        breach(watchdog)
        assertEquals("decided at once, held in memory", listOf(0L), wipes)
        run(20, watchdog)
        assertEquals("decided once", listOf(0L), wipes)
        crypto.failEncryptFor.clear()
        run(10, watchdog)

        assertEquals("decided once", listOf(0L), wipes)
        assertEquals(2, restarted().getStreak())
    }

    @Test
    fun aPointAtTheLimitOnAFullDisk_isDecidedAtALaterAuditCheck() {
        val watchdog = provision(live.copy(graceWindowSeconds = 0))
        prefs.failCommits = true
        breach(watchdog)
        prefs.failCommits = false
        assertEquals(1, alarms)
        assertEquals(emptyList<Long>(), wipes)

        run(300, watchdog)
        assertEquals(listOf(10L), wipes)
    }

    @Test
    fun aPointBelowTheLimitThatCannotBeEncrypted_isStoredAtALaterAuditCheck() {
        val watchdog = provision(live.copy(graceWindowSeconds = 0, wipeThreshold = 3))
        crypto.failEncryptFor += "streak"
        breach(watchdog)
        assertEquals("the alarm is raised", 1, alarms)
        assertEquals(emptyList<Long>(), wipes)
        crypto.failEncryptFor.clear()
        run(60, watchdog)
        assertEquals(1, watchdog.getStreak())
        assertEquals(emptyList<Long>(), wipes)
    }

    @Test
    fun aPointThatCannotBeEncrypted_isCountedOnce() {
        val watchdog = provision(live.copy(graceWindowSeconds = 0))
        crypto.failEncryptFor += "streak"
        breach(watchdog)
        assertEquals("the kept point reaches the limit", listOf(0L), wipes)
        crypto.failEncryptFor.clear()
        run(10, watchdog)
        assertEquals("stored once at the audit check", 1, restarted().getStreak())
        assertEquals(listOf(0L), wipes)

        breach(watchdog)
        assertEquals("the group's point is not counted twice", 1, restarted().getStreak())
        assertEquals("the wipe stays final", 1, wipes.size)
    }

    /** Resets the fixture for another install in the same test. */
    private fun resetForScenarios() {
        crypto.onEncrypt = {}
        clearLatches()
        crypto = FailingReadsCrypto()
        prefs = FailingCommits()
        elapsed = 5_000L
        start = 0L
        alarmDue = null
        exactAlarms = true
        bootCount = 1
        bootId = null
        countdowns.clear()
        wipes.clear()
        alarms = 0
        ThreatEngine.countdownUnread.set(false)
    }

    private fun breachOfType(type: ViolationType) {
        engine(open()).processBreach(BreachEvent("id", 1L, type, ResponseTier.ALARM_STREAK, 1))
        drainProtectedWrites()
    }

    private fun responseStarted() = countdowns.isNotEmpty() || wipes.isNotEmpty() ||
        open().getSecurityState() == SecurityState.COUNTDOWN_WIPE ||
        open().getSecurityState() == SecurityState.WIPING

    @Test
    fun refusedThreatPointsInThreeScoringGroups_startTheTamperResponseAtTheThird() {
        val groups = listOf(
            ViolationType.VALIDATED_NETWORK,
            ViolationType.USB_HOST_LINK,
            ViolationType.SYSTEM_CLOCK_CHANGED
        )
        val refuseEncryption = {
            crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        }

        // Three scoring groups in a row, encryption refused and reads working: no response
        // below the Threat Limit, and the third point starts it.
        resetForScenarios()
        provision(live.copy(wipeThreshold = 3))
        refuseEncryption()
        groups.dropLast(1).forEach { type ->
            breachOfType(type)
            assertFalse("${type.scoringGroup} in a row: below the limit", responseStarted())
        }
        breachOfType(groups.last())
        assertEquals("in a row: one countdown at the third", 1, countdowns.size)
        assertTrue("in a row: the response held in memory", responseStarted())

        // The same three groups apart, with audit checks between the breaches while the refusal lasts.
        resetForScenarios()
        val apart = provision(live.copy(wipeThreshold = 3))
        refuseEncryption()
        groups.dropLast(1).forEach { type ->
            breachOfType(type)
            run(20, apart)
            assertFalse("${type.scoringGroup} apart: below the limit", responseStarted())
        }
        breachOfType(groups.last())
        assertTrue("apart: the third starts the response", responseStarted())
        assertEquals("apart: one countdown", 1, countdowns.size)
        run(20, apart)
        assertEquals("apart: one countdown", 1, countdowns.size)
        assertEquals("apart: no wipe yet", emptyList<Long>(), wipes)

        // A refused exemption record or clock marker written at every poll starts nothing.
        for (refusedKey in listOf("update_exemption_ended_NFC_ENABLED", "monotonic_clock_anchor_mac_on")) {
            resetForScenarios()
            var refused = 0
            crypto.onEncrypt = { key ->
                if (key == refusedKey) {
                    refused++
                    throw java.security.ProviderException("Keystore operation failed")
                }
            }
            val exemptionKey = refusedKey.startsWith("update_")
            val watchdog = provision(live.copy(wipeThreshold = 3), updated = exemptionKey)
            val each = if (exemptionKey) {
                {
                    thread { open(updated = true).endUpdateExemption(ViolationType.NFC_ENABLED) }.join(1_000)
                    assertNotNull("$refusedKey: reads work", open(updated = true).readConfig())
                }
            } else {
                { assertNotNull("$refusedKey: reads work", open().readConfig()) }
            }
            run(60, watchdog, each)
            assertTrue("$refusedKey was refused at every poll: $refused", refused >= 6)
            assertFalse("$refusedKey starts nothing", responseStarted())
            assertEquals("$refusedKey: no countdown", 0, countdowns.size)
            assertEquals("$refusedKey: no wipe", 0, wipes.size)
        }
        crypto.onEncrypt = {}
    }

    @Test
    fun refusedPointsAfterAPinDisarm_doNotStartANewResponse() {
        resetForScenarios()
        val watchdog = provision(live.copy(wipeThreshold = 3))
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        listOf(
            ViolationType.VALIDATED_NETWORK,
            ViolationType.USB_HOST_LINK,
            ViolationType.SYSTEM_CLOCK_CHANGED
        ).forEach { breachOfType(it) }
        assertEquals("three refused points start one countdown", 1, countdowns.size)

        crypto.onEncrypt = {}
        assertTrue("PIN disarm", engine(open()).cancelPendingWipe())
        drainProtectedWrites()
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        run(10, watchdog)
        assertEquals("disarm: no new countdown", 1, countdowns.size)
        assertEquals("disarm: no wipe", emptyList<Long>(), wipes)
    }

    @Test
    fun aStoredPause_dropsWaitingPoints_andAReturningRefusalStartsNothing() {
        resetForScenarios()
        val watchdog = provision(live.copy(wipeThreshold = 1))
        crypto.failMacFor += "security_state"
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        breachOfType(ViolationType.USB_HOST_LINK)
        crypto.failMacFor.clear()
        assertTrue("the response waits", countdowns.isEmpty() && wipes.isEmpty())

        crypto.onEncrypt = {}
        pause(open())
        assertTrue("armed again", open().saveConfig(live.copy(wipeThreshold = 1), armedPinVerified = true).isEnabled)
        drainProtectedWrites()
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        run(10, watchdog)
        assertEquals("pause: no countdown", 0, countdowns.size)
        assertEquals("pause: no wipe", emptyList<Long>(), wipes)
    }

    @Test
    fun aStoredStateTamperPoint_withWaitingPoints_startsTheResponseAtTheLimit() {
        resetForScenarios()
        val watchdog = provision(live.copy(wipeThreshold = 3, selfTamperTier = ResponseTier.ALARM_STREAK))
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        breachOfType(ViolationType.VALIDATED_NETWORK)
        breachOfType(ViolationType.USB_HOST_LINK)
        assertFalse("below the limit", responseStarted())

        crypto.onEncrypt = {}
        assertTrue("tamper decided", engine(watchdog).processStateTamperBreach("tampered"))
        assertEquals("tamper: one countdown at the limit", 1, countdowns.size)
        assertTrue("tamper: response started", responseStarted())
        run(10, watchdog)
        assertEquals("tamper: one countdown", 1, countdowns.size)
        assertEquals("tamper: no wipe yet", emptyList<Long>(), wipes)
    }

    @Test
    fun aStoredStateTamperPoint_forgetsAStaleWaitingPointOfItsGroup() {
        resetForScenarios()
        val watchdog = provision(live.copy(wipeThreshold = 2, selfTamperTier = ResponseTier.ALARM_STREAK))
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        breachOfType(ViolationType.SYSTEM_CLOCK_CHANGED)
        assertFalse("below the limit", responseStarted())

        crypto.onEncrypt = {}
        assertTrue("tamper decided", engine(watchdog).processStateTamperBreach("tampered"))
        assertEquals("one stored point stays below the limit", 0, countdowns.size)
        assertFalse("no response below the limit", responseStarted())
    }

    @Test
    fun aWaitingBreachKeptInMemory_dropsAtAPinDisarm() {
        resetForScenarios()
        val watchdog = provision(live.copy(wipeThreshold = 1))
        crypto.failMacFor += "security_state"
        crypto.onEncrypt = { throw java.security.ProviderException("Keystore operation failed") }
        breachOfType(ViolationType.USB_HOST_LINK)
        crypto.failMacFor.clear()
        assertEquals("waiting breach kept in memory", ViolationType.USB_HOST_LINK, open().waitingBreach)
        assertTrue("no response yet", countdowns.isEmpty() && wipes.isEmpty())

        crypto.onEncrypt = {}
        assertTrue("PIN disarm", engine(open()).cancelPendingWipe())
        drainProtectedWrites()
        run(10, watchdog)
        assertEquals("disarm: no countdown", 0, countdowns.size)
        assertEquals("disarm: no wipe", emptyList<Long>(), wipes)
    }

    @Test
    fun aStaleWaitingPoint_isPrunedBeforeTheNextBreachIsCounted() {
        resetForScenarios()
        val watchdog = provision(live.copy(wipeThreshold = 3))
        val threat = engine(watchdog)
        threat.processBreach(BreachEvent("id", 1L, ViolationType.USB_HOST_LINK, ResponseTier.ALARM_STREAK, 1))
        drainProtectedWrites()
        assertEquals("one stored point", 1, open().getStreak())

        // The scoring-group claim cannot be read; the repeat breach must keep no stale point.
        crypto.failMacFor += "protected_sg_date_${ViolationType.USB_HOST_LINK.scoringGroup.name}"
        threat.processBreach(BreachEvent("id", 2L, ViolationType.USB_HOST_LINK, ResponseTier.ALARM_STREAK, 2))
        crypto.failMacFor.clear()
        drainProtectedWrites()

        // Before any audit check, a breach in another group sees the real score of 2, below the limit.
        threat.processBreach(BreachEvent("id", 3L, ViolationType.VALIDATED_NETWORK, ResponseTier.ALARM_STREAK, 3))
        drainProtectedWrites()
        assertEquals("two stored points", 2, open().getStreak())
        assertEquals("no countdown", 0, countdowns.size)
        assertEquals("no wipe", emptyList<Long>(), wipes)
    }

    private fun breachWithAnUnreadableState(): SecurityStateRepository {
        provision(live.copy(graceWindowSeconds = 0))
        crypto.failMacFor += "security_state"
        val watchdog = open()
        breach(watchdog)
        crypto.failMacFor.clear()
        assertEquals("not decided yet", emptyList<Long>(), wipes)
        return watchdog
    }

    @Test
    fun aWipeThatCouldNotBeDecided_runsAtTheNextAuditCheck() {
        run(10, breachWithAnUnreadableState())
        assertEquals(1, wipes.size)
    }

    @Test
    fun aWipeThatCouldNotBeDecided_isDroppedWithTheStreak() {
        val watchdog = breachWithAnUnreadableState()
        open().resetStreak()
        run(60, watchdog)
        assertEquals(emptyList<Long>(), wipes)
    }
}
