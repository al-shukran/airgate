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
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.LockedBootCountdown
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
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** A wipe already decided runs in the mode it was decided in, whatever Dry-Run says when it runs. */
@RunWith(AndroidJUnit4::class)
class WipeModeTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    /** Real wipes the platform accepted. */
    private var wipes = 0
    private var ownerAnswers = true
    private var exactAlarms = true

    private inner class Binder : DhizukuBinderWrapper {
        override fun isPermissionGranted(): Boolean = true
        override fun bindUserService(componentName: ComponentName, connection: Any): Boolean = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String): Boolean = true
        override fun addUserRestriction(admin: ComponentName, key: String): Boolean = true
        override fun clearUserRestriction(admin: ComponentName, key: String): Boolean = true
        override fun wipeDevice(flags: Int): Boolean {
            if (ownerAnswers) wipes++
            return ownerAnswers
        }
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private var prefs = InMemorySharedPreferences()
    private var crypto = FailingReadsCrypto()
    private var elapsed = 1_000_000L
    private var countdown = newCountdown()
    private lateinit var repository: SecurityStateRepository

    private fun newCountdown() = LockedBootCountdown(InMemorySharedPreferences(), { 1 }, { elapsed }) { "boot" }

    private fun open() = SecurityStateRepository(
        prefs, crypto,
        bootCountProvider = { 1 },
        bootIdProvider = { "boot" },
        elapsedRealtimeProvider = { elapsed },
        lockedBootCountdown = countdown
    )

    private fun engine() = ThreatEngine(
        context, repository, DhizukuManager(context, Binder()),
        alarmNotifier = object : AlarmNotifier(context) {
            override fun launch(event: BreachEvent) = Unit
            override fun launchCountdown() = Unit
            override fun launchWipeFailure() = Unit
        },
        graceWipeScheduler = object : GraceWipeScheduler(context, { elapsed }) {
            override fun canScheduleExactAlarms() = exactAlarms
            override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
            override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
            override fun cancel() = Unit
        }
    )

    @Before
    fun setUp() {
        clearLatches()
        prefs = InMemorySharedPreferences()
        crypto = FailingReadsCrypto()
        countdown = newCountdown()
        repository = open()
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        wipes = 0
        ownerAnswers = true
        exactAlarms = true
    }

    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        ThreatEngine.countdownUnread.set(false)
        GraceWipeReceiver.managerFactory = { DhizukuManager(it) }
    }

    private fun save(dryRun: Boolean, graceSeconds: Int, enabled: Boolean = true) = repository.saveConfig(
        AppConfig(
            isEnabled = enabled, dryRunMode = dryRun, graceWindowSeconds = graceSeconds,
            wipeThreshold = 1, selfTamperTier = ResponseTier.INSTANT_WIPE
        ),
        armedPinVerified = true
    )

    private fun startAgain() {
        // A write still queued would belong to the process that ended.
        drainProtectedWrites()
        prefs = prefs.afterRestart()
        repository = open()
    }

    private fun breach(selfDefense: Boolean = false) =
        if (selfDefense) engine().processSelfDefenseBreach("signature")
        else engine().processBreach(BreachEvent("id", 1L, ViolationType.BLUETOOTH_ACTIVITY, ResponseTier.ALARM_STREAK, 1))

    private fun outage() = engine().processStateTamperBreach("outage", keystoreOutage = true)

    /** The Keystore answers again, and the next audit check runs. */
    private fun outageEnds() {
        crypto.failMacFor.clear()
        repository.storeUnstored()
        engine().reconcileUnreadCountdown()
    }

    /** The exact alarm at the deadline, then a restart. */
    private fun passDeadline() {
        elapsed += 300_000L
        engine().reconcilePendingWipe()
        startAgain()
        engine().reconcilePendingWipe()
    }

    private fun assertWiped(name: String, live: Boolean) {
        assertEquals(name, SecurityState.WIPING, repository.getSecurityState())
        assertEquals("$name: the wipe that ran", live, repository.getWipeRanLive())
        assertEquals("$name: one real wipe or none", if (live) 1 else 0, wipes)
        assertEquals("$name: nothing waits to run again", false, repository.isWipeRetryPending())
        assertNull(name, countdown.pending())
    }

    // --- A refused wipe waiting to run again ---

    /** A real wipe that the platform refused, at once or at the end of its countdown; the Device Owner answers again. */
    private fun refusedWipe(afterCountdown: Boolean = false) {
        save(dryRun = false, graceSeconds = if (afterCountdown) 60 else 0)
        ownerAnswers = false
        engine().executeWipeState()
        if (afterCountdown) {
            elapsed += 60_000L
            engine().reconcilePendingWipe()
        }
        ownerAnswers = true
        assertEquals("refused", SecurityState.ALARM_ACTIVE, repository.getSecurityState())
        assertEquals("waits to run again", true, repository.isWipeRetryPending())
    }

    private class Case(val afterCountdown: Boolean, val selfDefense: Boolean, val restart: Boolean, val graceSeconds: Int, val exactAlarms: Boolean) {
        override fun toString() = "afterCountdown=$afterCountdown selfDefense=$selfDefense restart=$restart grace=$graceSeconds exact=$exactAlarms"
    }

    private fun forEachCase(test: (Case) -> Unit) {
        val flags = listOf(false, true)
        for (afterCountdown in flags) for (selfDefense in flags) for (restart in flags) {
            for ((grace, exact) in listOf(0 to true, 60 to false, 60 to true)) {
                setUp()
                test(Case(afterCountdown, selfDefense, restart, grace, exact))
            }
        }
    }

    /** The settings of now, and the next decision's way through the wipe path. */
    private fun decide(case: Case, dryRun: Boolean) {
        save(dryRun, case.graceSeconds)
        exactAlarms = case.exactAlarms
        if (case.restart) {
            startAgain()
            engine().reconcilePendingWipe()
        }
        breach(case.selfDefense)
        engine().reconcilePendingWipe()
    }

    @Test
    fun aDecisionWhileARefusedWipeWaits_isARealWipe() = forEachCase { case ->
        refusedWipe(case.afterCountdown)

        decide(case, dryRun = true)

        if (case.graceSeconds > 0 && case.exactAlarms) {
            assertEquals("$case", SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
            assertEquals("$case: the countdown", true, repository.getCountdownLive())
            assertEquals("$case: its record", true, countdown.pending()?.live)
        }
        passDeadline()
        assertWiped("$case", live = true)
    }

    @Test
    fun aDecisionThatIsRefusedAgain_keepsWaitingToRunAgain() = forEachCase { case ->
        refusedWipe(case.afterCountdown)
        ownerAnswers = false

        decide(case, dryRun = true)
        passDeadline()

        assertEquals("$case", SecurityState.ALARM_ACTIVE, repository.getSecurityState())
        assertEquals("$case", true, repository.isWipeRetryPending())
        ownerAnswers = true
        engine().retryRejectedWipe()
        assertWiped("$case", live = true)
    }

    @Test
    fun dryRunTurnedOnAndOffAgain_leavesARealWipe() = forEachCase { case ->
        refusedWipe(case.afterCountdown)
        save(dryRun = true, graceSeconds = 0)

        decide(case, dryRun = false)
        passDeadline()

        assertWiped("$case", live = true)
    }

    @Test
    fun aDecisionAfterADisarm_runsInTheModeOfNow() = forEachCase { case ->
        refusedWipe(case.afterCountdown)
        save(dryRun = true, graceSeconds = 0)
        assertEquals("$case: disarmed", true, engine().cancelPendingWipe())
        repository.resetStreak()

        decide(case, dryRun = true)
        passDeadline()

        assertWiped("$case", live = false)
    }

    @Test
    fun aDisarmAfterTheDecision_endsTheCountdownAndTheRefusedWipe() {
        refusedWipe()
        save(dryRun = true, graceSeconds = 60)
        breach()
        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())

        assertEquals(true, engine().cancelPendingWipe())
        engine().retryRejectedWipe()
        passDeadline()

        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(false, repository.isWipeRetryPending())
        assertEquals(0, wipes)
    }

    @Test
    fun aSimulatedCountdownOfAnEarlierVersion_endsInTheRefusedWipe() {
        refusedWipe()
        save(dryRun = true, graceSeconds = 60)
        // As an earlier version started it.
        repository.setStateAndDeadline(SecurityState.COUNTDOWN_WIPE, repository.getMonotonicNow() + 60_000L, live = false)

        passDeadline()

        assertWiped("earlier version", live = true)
    }

    private fun assertRetryUnreadable(name: String) =
        assertNull("$name: the marker cannot be read", repository.readNow { repository.isWipeRetryPending() })

    @Test
    fun aDecisionWhileTheRetryMarkerCannotBeRead_waitsForIt() = forEachCase { case ->
        for (outage in listOf(false, true)) {
            setUp()
            val name = "$case outage=$outage"
            refusedWipe(case.afterCountdown)
            save(dryRun = true, case.graceSeconds)
            exactAlarms = case.exactAlarms
            if (case.restart) startAgain()
            crypto.failMacFor += "wipe_retry_pending"
            assertRetryUnreadable(name)

            if (outage) outage() else breach(case.selfDefense)
            engine().reconcileUnreadCountdown()

            assertEquals("$name: nothing is decided", SecurityState.ALARM_ACTIVE, repository.getSecurityState())
            assertEquals(name, 0, wipes)

            crypto.failMacFor.clear()
            assertEquals("$name: still waits to run again", true, repository.isWipeRetryPending())
            // The audit reports a self-defense finding, and a failure that lasts, again.
            if (outage || case.selfDefense) breach(selfDefense = true)
            engine().reconcileUnreadCountdown()
            passDeadline()
            assertWiped(name, live = true)
        }
    }

    @Test
    fun aLiveDecision_doesNotWaitForTheRetryMarker() = forEachCase { case ->
        refusedWipe(case.afterCountdown)
        save(dryRun = false, case.graceSeconds)
        exactAlarms = case.exactAlarms
        if (case.restart) startAgain()
        crypto.failMacFor += "wipe_retry_pending"
        assertRetryUnreadable("$case")

        breach(case.selfDefense)
        elapsed += 300_000L
        engine().reconcilePendingWipe()

        assertEquals("$case", SecurityState.WIPING, repository.getSecurityState())
        assertEquals("$case", 1, wipes)
    }

    // --- A lasting Keystore failure at the deadline of a countdown ---

    private val countdownKeys = listOf("security_state", "wipe_deadline_protected", "countdown_live")

    private fun assertStateUnreadable(name: String) =
        assertNull("$name: the state cannot be read", repository.readNow { repository.getSecurityState() })

    /**
     * A countdown in the mode [dryRun] that the file does not hold, after one in the other mode was
     * disarmed when [earlier]; with [modeLeft] its mode is still stored, as earlier versions left it.
     * Then the other mode is set, the app starts again and [passedMs] go by: by default the deadline passes.
     */
    private fun overdueNotTakenUp(
        dryRun: Boolean, earlier: Boolean, enabled: Boolean = true, graceSeconds: Int = 60,
        modeLeft: Boolean = false, passedMs: Long = 60_000L
    ) {
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        if (earlier) {
            save(!dryRun, graceSeconds = 60)
            engine().executeWipeState()
            assertEquals(true, engine().cancelPendingWipe())
        }
        assertNull("no mode is stored without a countdown", repository.getCountdownLive())
        if (modeLeft) repository.setCountdownLive(dryRun)
        save(dryRun, graceSeconds = 60)
        crypto.failEncryptFor += "security_state"
        engine().executeWipeState()
        crypto.failEncryptFor.clear()
        assertEquals("the recorded mode", !dryRun, countdown.pending()?.live)
        save(!dryRun, graceSeconds, enabled)
        startAgain()
        elapsed += passedMs
    }

    /** With the state one more value may be unreadable. */
    private fun aLastingOutageAfterTheDeadline(alsoUnreadable: List<String>, earlier: Boolean) {
        val flags = listOf(true, false)
        for (dryRun in flags) for (enabled in flags) for (grace in listOf(0, 60)) for (key in alsoUnreadable) {
            setUp()
            val name = "simulated=$dryRun enabled=$enabled grace=$grace unreadable=$key"
            overdueNotTakenUp(dryRun, earlier, enabled, grace, modeLeft = earlier)
            crypto.failMacFor += setOf("security_state", key)
            startAgain()
            assertStateUnreadable(name)
            engine().reconcilePendingWipe()
            assertEquals("$name: waits for the outage to last", 0, wipes)

            outage()

            outageEnds()
            passDeadline()
            assertWiped(name, live = !dryRun)
        }
    }

    @Test
    fun aLastingOutageAfterTheDeadline_endsTheCountdownInItsRecordedMode() = aLastingOutageAfterTheDeadline(
        listOf("security_state", "config_", "countdown_live", "wipe_retry_pending", "wipe_deadline_protected"), earlier = false
    )

    @Test
    fun aLastingOutageAfterTheDeadline_doesNotUseTheModeOfAnEarlierCountdown() = aLastingOutageAfterTheDeadline(
        listOf("security_state", "config_", "countdown_live", "wipe_retry_pending", "wipe_deadline_protected"), earlier = true
    )

    /** Neither the start's write nor a device-protected record holds the mode; the settings did not change since the start. */
    @Test
    fun aLastingOutageAfterTheDeadline_withoutARecordedMode_doesNotUseTheModeOfAnEarlierCountdown() {
        for (dryRun in listOf(true, false)) for (key in listOf("security_state", "wipe_deadline_protected")) for (stale in listOf(false, true)) {
            setUp()
            val name = "simulated=$dryRun unreadable=$key staleMode=$stale"
            overdueNotTakenUp(dryRun, earlier = true)
            save(dryRun, graceSeconds = 60)
            // Earlier versions left the mode of a disarmed countdown stored.
            if (stale) repository.setCountdownLive(dryRun)
            countdown.clear()
            crypto.failMacFor += setOf("security_state", key)
            startAgain()
            assertStateUnreadable(name)

            outage()

            outageEnds()
            passDeadline()
            assertWiped(name, live = !dryRun)
        }
    }

    @Test
    fun aLastingOutageOfTheStoredDeadline_keepsTheCountdownItsDeadlineAndItsMode() {
        val flags = listOf(true, false)
        for (dryRun in flags) for (earlier in flags) for (enabled in flags) for (grace in listOf(0, 60)) for (left in listOf(0L, 20_000L)) {
            setUp()
            val name = "simulated=$dryRun earlier=$earlier enabled=$enabled grace=$grace left=$left"
            overdueNotTakenUp(dryRun, earlier, enabled, grace, modeLeft = earlier, passedMs = 60_000L - left)
            val deadline = repository.getWipeDeadline()
            crypto.failMacFor += "wipe_deadline_protected"
            startAgain()
            engine().reconcilePendingWipe()
            assertEquals(
                "$name: waits for the outage to last",
                if (earlier) SecurityState.ARMED_COMPLIANT else SecurityState.ALARM_ACTIVE,
                repository.getSecurityState()
            )

            outage()

            if (left > 0L) {
                assertEquals(name, SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
                assertEquals("$name: the same deadline", deadline, repository.getWipeDeadline())
                assertEquals("$name: the same mode", !dryRun, repository.getCountdownLive())
                assertEquals("$name: not before the deadline", 0, wipes)
                elapsed += left
                engine().reconcilePendingWipe()
            }
            assertWiped(name, live = !dryRun)
            outageEnds()
            passDeadline()
            assertWiped(name, live = !dryRun)
        }
    }

    @Test
    fun aLastingOutage_withADeadlineLeftWithoutACountdown_startsTheFullGraceWindow() {
        save(dryRun = false, graceSeconds = 60)
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setWipeDeadline(repository.getMonotonicNow() + 1_000L)
        startAgain()
        elapsed += 5_000L
        crypto.failWipeDeadline = true

        outage()

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals("a full grace window", repository.getMonotonicNow() + 60_000L, repository.getWipeDeadline())
        assertEquals(0, wipes)
    }

    @Test
    fun aRefusedDisarm_keepsTheModeOfTheCountdown() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            save(dryRun, graceSeconds = 60)
            engine().executeWipeState()
            save(!dryRun, graceSeconds = 60)
            crypto.failWipeDeadlineWrite = true
            assertEquals("$name: refused", false, engine().cancelPendingWipe())
            crypto.failWipeDeadlineWrite = false

            assertEquals(name, !dryRun, repository.getCountdownLive())
            repository.storeUnstored()
            countdown.clear()
            passDeadline()
            assertWiped(name, live = !dryRun)
        }
    }

    // --- The alarm of a countdown that is not taken up yet ---

    private val alarmDelays = mutableListOf<Long>()

    /** The countdown alarm fires before the watchdog started again. */
    private fun alarmFires(deadline: Long) {
        alarmDelays.clear()
        GraceWipeReceiver.managerFactory = { DhizukuManager(it, Binder()) }
        val scheduler = object : GraceWipeScheduler(context, { elapsed }) {
            override fun canScheduleExactAlarms() = true
            override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED.also { alarmDelays += delayMs }
        }
        GraceWipeReceiver(schedulerProvider = { scheduler }, rearmLogger = {})
            .executeIfDeadlineReached(context, repository, deadline, elapsed)
    }

    @Test
    fun theAlarmOfACountdownNotTakenUp_endsItInItsRecordedMode() {
        for (dryRun in listOf(true, false)) {
            setUp()
            overdueNotTakenUp(dryRun, earlier = true)
            alarmFires(elapsed)
            assertWiped("simulated=$dryRun", live = !dryRun)
            assertEquals("no other alarm", emptyList<Long>(), alarmDelays)
        }
    }

    /** An older settings file (one without the countdown) and a record whose mode flag was flipped. */
    @Test
    fun anOlderSettingsFileWithAFlippedRecord_runsInTheModeItStartedIn() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            val older = prefs.afterRestart()
            save(dryRun, graceSeconds = 60)
            engine().executeWipeState()
            val deadline = repository.getWipeDeadline()
            assertEquals("$name: the mode it started in", !dryRun, countdown.pending()?.live)
            // The device-protected record has no MAC: its mode flag is flipped.
            countdown.record(deadline, 60_000L, live = dryRun, includeFrp = false)
            // An older settings file is put back: it holds no countdown.
            prefs = older.afterRestart()
            repository = open()
            elapsed += 60_000L

            alarmFires(elapsed)

            assertWiped(name, live = !dryRun)
            assertEquals(name, emptyList<Long>(), alarmDelays)
        }
    }

    /** Replaces or deletes the stored mode of the running countdown, as an edit outside the app does. */
    private fun damageOrDeleteStoredMode(damage: Boolean) {
        drainProtectedWrites()
        prefs = prefs.afterRestart()
        if (damage) prefs.edit().putString("countdown_live", "enc:AAAA:AAAA:AAAA").commit()
        else prefs.edit().remove("countdown_live").commit()
        repository = open()
    }

    /** A stored countdown started in [dryRun], whose record is edited to the other mode and whose stored mode is damaged or deleted. */
    private fun editedRecordAtTheAlarm(dryRun: Boolean, damage: Boolean) {
        setUp()
        val name = "simulated=$dryRun damaged=$damage"
        save(dryRun, graceSeconds = 60)
        engine().executeWipeState()
        val deadline = repository.getWipeDeadline()
        assertEquals(name, !dryRun, repository.getCountdownLive())
        // The record has no MAC: it is edited to the other mode, then the stored mode is damaged or deleted.
        countdown.record(deadline, 60_000L, live = dryRun, includeFrp = false)
        damageOrDeleteStoredMode(damage)
        elapsed += 60_000L

        alarmFires(elapsed)

        assertWiped(name, live = !dryRun)
        assertEquals(name, emptyList<Long>(), alarmDelays)
    }

    @Test
    fun anEditedRecordAtTheAlarmOfARealCountdown_keepsItReal() {
        for (damage in listOf(true, false)) editedRecordAtTheAlarm(dryRun = false, damage = damage)
    }

    @Test
    fun anEditedRecordAtTheAlarmOfASimulatedCountdown_keepsItSimulated() {
        for (damage in listOf(true, false)) editedRecordAtTheAlarm(dryRun = true, damage = damage)
    }

    @Test
    fun anEditedRecordAtTheAlarmOfAStoredCountdown_doesNotOverruleAnIntactStoredMode() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            save(dryRun, graceSeconds = 60)
            engine().executeWipeState()
            val deadline = repository.getWipeDeadline()
            countdown.record(deadline, 60_000L, live = dryRun, includeFrp = false)
            elapsed += 60_000L

            alarmFires(elapsed)

            assertWiped(name, live = !dryRun)
            assertEquals(name, emptyList<Long>(), alarmDelays)
        }
    }

    @Test
    fun aPausedCountdownWhoseStoredModeWasLost_keepsItsRecordedMode() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            save(dryRun, graceSeconds = 60, enabled = false)
            engine().executeWipeState()
            val deadline = repository.getWipeDeadline()
            assertEquals(name, SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
            assertEquals("$name: the recorded mode", !dryRun, countdown.pending()?.live)

            prefs = prefs.afterRestart()
            prefs.edit().remove("countdown_live").commit()
            repository = open()
            engine().reconcilePendingWipe()

            assertEquals("$name: the countdown is not dropped", SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
            assertEquals("$name: the same deadline", deadline, repository.getWipeDeadline())
            assertEquals("$name: the recorded mode", !dryRun, countdown.pending()?.live)
            assertEquals("$name: no wipe yet", 0, wipes)

            passDeadline()
            assertWiped("$name", live = !dryRun)
        }
    }

    @Test
    fun anEarlyAlarmOfACountdownNotTakenUp_waitsForItsDeadline() {
        overdueNotTakenUp(dryRun = false, earlier = false, passedMs = 40_000L)
        val deadline = repository.getWipeDeadline()

        alarmFires(elapsed + 20_000L)

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals("the same deadline", deadline, repository.getWipeDeadline())
        assertEquals("set for the time left", listOf(20_000L), alarmDelays)
        assertEquals(0, wipes)
    }

    @Test
    fun theAlarmOfACountdownThatCannotBeRead_isSetAgain() {
        overdueNotTakenUp(dryRun = false, earlier = false)
        crypto.failWipeDeadline = true
        alarmFires(elapsed)
        assertEquals("tried again", listOf(LockedCountdown.RETRY_MS), alarmDelays)
        assertEquals(0, wipes)

        crypto.failWipeDeadline = false
        alarmFires(elapsed)
        assertWiped("readable again", live = true)
    }

    @Test
    fun anAlarmAfterADisarm_doesNothing() {
        overdueNotTakenUp(dryRun = false, earlier = false, passedMs = 0L)
        assertEquals(true, engine().cancelPendingWipe())
        elapsed += 60_000L

        alarmFires(elapsed)

        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(emptyList<Long>(), alarmDelays)
        assertEquals(0, wipes)
    }

    @Test
    fun aLastingOutageOfTheStoredMode_endsTheCountdownInItsRecordedMode() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            save(dryRun, graceSeconds = 60)
            engine().executeWipeState()
            save(!dryRun, graceSeconds = 60)
            startAgain()
            elapsed += 60_000L
            crypto.failMacFor += countdownKeys
            startAgain()
            assertStateUnreadable(name)
            assertNull("$name: the mode cannot be read", repository.readNow { repository.getCountdownLive() ?: false })

            outage()

            outageEnds()
            passDeadline()
            assertWiped(name, live = !dryRun)
        }
    }

    @Test
    fun aLastingOutage_putsTheStoredModeBeforeTheRecordedOne() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            save(dryRun, graceSeconds = 60)
            engine().executeWipeState()
            save(!dryRun, graceSeconds = 60)
            countdown.record(repository.getWipeDeadline(), 60_000L, live = dryRun, includeFrp = false)
            elapsed += 60_000L
            crypto.failMacFor += "security_state"
            startAgain()
            assertStateUnreadable(name)

            outage()

            outageEnds()
            passDeadline()
            assertWiped(name, live = !dryRun)
        }
    }

    @Test
    fun aLastingOutage_usesTheSettingOfNowOnlyWithoutAnyMode() {
        for (dryRun in listOf(true, false)) {
            setUp()
            val name = "simulated=$dryRun"
            overdueNotTakenUp(dryRun, earlier = false)
            // No mode anywhere: neither the refused start, the device-protected record nor
            // the record outside the file (as an earlier version left it) holds one.
            crypto.recordWipeDeadline(repository.getWipeDeadline(), null)
            countdown.clear()
            crypto.failMacFor += "security_state"
            startAgain()
            assertStateUnreadable(name)

            outage()

            outageEnds()
            passDeadline()
            assertWiped(name, live = dryRun)
        }
    }

    @Test
    fun aRealCountdownNeverStored_endsInItsWipe_whenTheRetryMarkerCannotBeReadEither() {
        overdueNotTakenUp(dryRun = false, earlier = false)
        crypto.failMacFor += listOf("security_state", "wipe_retry_pending")
        startAgain()
        assertStateUnreadable("real")

        outage()

        assertEquals(1, wipes)
    }
}
