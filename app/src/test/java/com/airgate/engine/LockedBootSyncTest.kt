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
 */package com.airgate.engine

import android.content.Context
import android.content.SharedPreferences
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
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
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The device-protected countdown record follows the credential-encrypted state:
 * a countdown that starts is recorded with its time and mode, and a disarm, an
 * executed wipe or any other state change drops it, so the record never runs a
 * countdown the owner already stopped.
 */
@RunWith(AndroidJUnit4::class)
class LockedBootSyncTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private var wipes = 0
    private var exactAlarms = true

    private inner class Binder : DhizukuBinderWrapper {
        override fun isPermissionGranted(): Boolean = true
        override fun bindUserService(componentName: android.content.ComponentName, connection: Any): Boolean = true
        override fun setGlobalSetting(admin: android.content.ComponentName, key: String, value: String): Boolean = true
        override fun addUserRestriction(admin: android.content.ComponentName, key: String): Boolean = true
        override fun clearUserRestriction(admin: android.content.ComponentName, key: String): Boolean = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private var prefs = InMemorySharedPreferences()

    /** Like a full disk while [failCommits] is set: the change is made in memory, and the commit fails. */
    private class FailingCommits(private val inner: SharedPreferences) : SharedPreferences by inner {
        var failCommits = false
        override fun edit(): SharedPreferences.Editor {
            val editor = inner.edit()
            return object : SharedPreferences.Editor by editor {
                override fun remove(key: String?): SharedPreferences.Editor { editor.remove(key); return this }
                override fun commit(): Boolean = editor.commit() && !failCommits
            }
        }
    }

    private val lockedPrefs = FailingCommits(InMemorySharedPreferences())

    private var crypto = FailingReadsCrypto()
    private var elapsed = 1_000_000L
    private var boot = 1
    private val countdown get() = LockedBootCountdown(lockedPrefs, { boot }, { elapsed }) { "boot-$boot" }
    private val delays = mutableListOf<Long>()
    private lateinit var repository: SecurityStateRepository

    private fun repository(withRecord: Boolean = true, crypto: PrefsCrypto = this.crypto) = SecurityStateRepository(
        prefs, crypto,
        bootCountProvider = { boot },
        bootIdProvider = { "boot-$boot" },
        elapsedRealtimeProvider = { elapsed },
        lockedBootCountdown = if (withRecord) countdown else null
    )

    private fun engine(repository: SecurityStateRepository = this.repository) = ThreatEngine(
        context, repository, DhizukuManager(context, Binder()),
        alarmNotifier = object : AlarmNotifier(context) {
            override fun launch(event: BreachEvent) = Unit
            override fun launchCountdown() = Unit
            override fun launchWipeFailure() = Unit
        },
        graceWipeScheduler = object : GraceWipeScheduler(context, { elapsed }) {
            override fun canScheduleExactAlarms() = exactAlarms
            override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
            override fun scheduleDelay(delayMs: Long): WipeScheduleResult {
                delays += delayMs
                return WipeScheduleResult.EXACT_SCHEDULED
            }
            override fun cancel() = Unit
        }
    )

    @Before
    fun setUp() {
        repository = repository()
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        arm(dryRun = false)
    }

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        ThreatEngine.countdownUnread.set(false)
    }

    private fun arm(dryRun: Boolean, includeFrp: Boolean = false) {
        repository.saveConfig(
            AppConfig(isEnabled = true, dryRunMode = dryRun, graceWindowSeconds = 120, includeFRPData = includeFrp),
            armedPinVerified = true
        )
    }

    @Test
    fun aCountdownThatStarts_isRecordedWithItsTimeAndMode() {
        arm(dryRun = false, includeFrp = true)
        engine().executeWipeState()
        elapsed += 20_000L

        assertEquals(LockedBootCountdown.Pending(100_000L, live = true, includeFrp = true), countdown.pending())
    }

    @Test
    fun aSimulatedCountdown_isRecordedAsSimulated() {
        arm(dryRun = true)
        engine().executeWipeState()

        assertEquals(false, countdown.pending()?.live)
    }

    @Test
    fun theDisarm_dropsTheRecord() {
        engine().executeWipeState()
        engine().cancelPendingWipe()

        assertNull(countdown.pending())
    }

    @Test
    fun aDisarmThatWasNotStored_keepsTheRecord() {
        engine().executeWipeState()
        crypto.failEncryptFor += STATE

        assertEquals(false, engine().cancelPendingWipe())

        crypto.failEncryptFor.clear()
        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals(
            "a countdown still stored keeps running before the first unlock",
            LockedBootCountdown.Pending(120_000L, live = true, includeFrp = false),
            countdown.pending()
        )
    }

    @Test
    fun aRecordThatCannotBeCleared_refusesTheDisarmAndKeepsTheCountdown() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)
        restartLocked(bootMs = 30_000L)
        unlock()
        lockedPrefs.failCommits = true

        repeat(2) { assertEquals(false, engine().cancelPendingWipe()) }

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals(50_000L, repository.getWipeRemainingMs())
        assertEquals(50_000L, countdown.pending()?.remainingMs)

        lockedPrefs.failCommits = false
        assertEquals(true, engine().cancelPendingWipe())
        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertNull(countdown.pending())
    }

    @Test
    fun aRecordThatCannotBeCleared_blocksNeitherTheWipeNorAnAlarm() {
        engine().executeWipeState()
        lockedPrefs.failCommits = true
        elapsed += 120_000L

        engine().reconcilePendingWipe()
        assertEquals(SecurityState.WIPING, repository.getSecurityState())

        assertEquals("an alarm state is stored", true, repository.setSecurityState(SecurityState.ALARM_ACTIVE))
        assertEquals(SecurityState.ALARM_ACTIVE, repository.getSecurityState())
    }

    @Test
    fun aFailedClear_isReportedAndTheNextOneClearsTheFile() {
        val name = "locked_clear"
        val stored = LockedBootCountdown(context.getSharedPreferences(name, Context.MODE_PRIVATE), { boot }, { elapsed })
        stored.record(wipeDeadline = 1L, remainingMs = 60_000L, live = true, includeFrp = false)
        val dir = java.io.File(context.dataDir, "shared_prefs")
        fun inFile() = java.io.File(dir, "$name.xml").readText().contains("countdown_deadline")
        assertEquals(true, inFile())

        dir.setWritable(false)
        try {
            assertEquals(false, stored.clear())
            assertEquals("still in the file", true, inFile())
        } finally {
            dir.setWritable(true)
        }

        assertEquals(true, stored.clear())
        assertEquals(false, inFile())
    }

    @Test
    fun anExecutedWipe_dropsTheRecord() {
        engine().executeWipeState()
        elapsed += 120_000L
        engine().reconcilePendingWipe()

        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertNull(countdown.pending())
    }

    @Test
    fun aCountdownFromBeforeTheRecord_isRecordedAtTheNextWatchdogStart() {
        repository = repository(withRecord = false)
        engine().executeWipeState()
        assertNull(countdown.pending())

        elapsed += 30_000L
        repository = repository()
        engine().reconcilePendingWipe()

        assertEquals(90_000L, countdown.pending()?.remainingMs)
    }

    /** The app process dies right after a write of the security state reaches the file. */
    private class DiesAfterStateWrite(private val inner: SharedPreferences) : SharedPreferences by inner {
        var armed = false

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor by inner.edit() {
            private val editor = inner.edit()
            private var writesState = false

            override fun putString(key: String?, value: String?): SharedPreferences.Editor {
                if (key == "security_state") writesState = true
                editor.putString(key, value)
                return this
            }

            override fun putLong(key: String?, value: Long): SharedPreferences.Editor { editor.putLong(key, value); return this }
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor { editor.putInt(key, value); return this }
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor { editor.putBoolean(key, value); return this }
            override fun remove(key: String?): SharedPreferences.Editor { editor.remove(key); return this }

            override fun commit(): Boolean {
                val written = editor.commit()
                if (armed && writesState) throw ProcessDeath()
                return written
            }

            override fun apply() {
                commit()
            }
        }
    }

    private class ProcessDeath : RuntimeException()

    @Test
    fun aRestartRightAfterTheDisarmIsStored_leavesNoRecordThatCanWipe() {
        engine().executeWipeState()
        val dying = DiesAfterStateWrite(prefs)
        repository = SecurityStateRepository(
            dying, crypto,
            bootCountProvider = { boot },
            bootIdProvider = { "boot-$boot" },
            elapsedRealtimeProvider = { elapsed },
            lockedBootCountdown = countdown
        )
        dying.armed = true

        runCatching { engine().cancelPendingWipe() }

        assertEquals(SecurityState.ARMED_COMPLIANT, repository(withRecord = false).getSecurityState())
        elapsed += 300_000L
        assertNull("a stored disarm must leave no countdown record for the locked boot", countdown.pending())
    }

    @Test
    fun aDisarmCutShortBeforeTheKeystoreRecordIsRemoved_leavesNoCountdown() {
        engine().executeWipeState()
        val deadline = repository.getWipeDeadline()
        val dying = DiesAfterStateWrite(prefs)
        repository = SecurityStateRepository(
            dying, crypto,
            bootCountProvider = { boot },
            bootIdProvider = { "boot-$boot" },
            elapsedRealtimeProvider = { elapsed },
            lockedBootCountdown = countdown
        )
        dying.armed = true

        runCatching { engine().cancelPendingWipe() }

        assertEquals(SecurityState.ARMED_COMPLIANT, repository(withRecord = false).getSecurityState())
        assertEquals("the record outside still holds the deadline", deadline, crypto.wipeDeadline())
        elapsed += 300_000L
        repository = repository()
        engine().reconcilePendingWipe()

        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(0L, repository.getWipeDeadline())
        assertEquals("no wipe", 0, wipes)
    }

    @Test
    fun aStaleRecord_isDroppedAtTheNextWatchdogStart() {
        countdown.record(wipeDeadline = 1L, remainingMs = 0L, live = true, includeFrp = false)

        engine().reconcilePendingWipe()

        assertNull(countdown.pending())
    }

    /** A restart: [bootMs] after it started, the phone is still locked and the record's clock is saved. */
    private fun restartLocked(bootMs: Long) {
        boot++
        elapsed = bootMs
        countdown.pending()
    }

    /** The first unlock: the watchdog starts with a new repository and reconciles the countdown. */
    private fun unlock() {
        repository = repository()
        engine().reconcilePendingWipe()
    }

    @Test
    fun theFirstUnlock_keepsTheTimeOfTheLockedBootsBefore() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)
        restartLocked(bootMs = 30_000L)

        unlock()

        assertEquals("120 s - 40 s - 30 s", listOf(50_000L), delays)
        assertEquals(50_000L, countdown.pending()?.remainingMs)
    }

    @Test
    fun oneFailedStateReadAtTheFirstUnlock_keepsTheRecordAndTheTimeOfTheLockedBoots() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)
        restartLocked(bootMs = 30_000L)

        // Opened while the state cannot be read, so it is not cached; then only the first read fails.
        crypto.failMacFor += STATE
        repository = repository()
        crypto.failMacFor.clear()
        crypto.failMacOnceFor += STATE
        engine().reconcilePendingWipe()

        assertEquals("the read failed", emptySet<String>(), crypto.failMacOnceFor)
        assertEquals("120 s - 40 s - 30 s", listOf(50_000L), delays)
        assertEquals(50_000L, countdown.pending()?.remainingMs)
    }

    @Test
    fun aFailedStateReadAtTheFirstUnlockThatLasts_isDecidedByTheAuditTickWithTheSameTime() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)

        crypto.failMacFor += STATE
        unlock()
        repeat(2) { engine().reconcileUnreadCountdown() }
        assertEquals("nothing is decided", emptyList<Long>(), delays)
        assertEquals("the record is kept", 80_000L, countdown.pending()?.remainingMs)
        crypto.failMacFor.clear()
        engine().reconcileUnreadCountdown()

        assertEquals("120 s - 40 s", listOf(80_000L), delays)
        assertEquals(80_000L, countdown.pending()?.remainingMs)
    }

    @Test
    fun aCountdownWhoseRecordCouldNotBeWritten_isRecordedByTheNextAuditTick() {
        crypto.failDecryptFor += "countdown_live"
        engine().executeWipeState()
        assertNull("the mode could not be read", countdown.pending())
        crypto.failDecryptFor.clear()
        elapsed += 10_000L

        engine().reconcileUnreadCountdown()

        assertEquals(LockedBootCountdown.Pending(110_000L, live = true, includeFrp = false), countdown.pending())

        assertEquals(true, engine().cancelPendingWipe())
        // A deadline left behind is not a countdown.
        repository.setWipeDeadline(repository.getMonotonicNow() + 60_000L)
        engine().reconcileUnreadCountdown()
        assertNull("nothing is recorded after the disarm", countdown.pending())
    }

    @Test
    fun aCountdownTakenUpFromItsDeadlineOutsideTheFile_keepsTheTimeOfALockedBoot() {
        val before = prefs.all
        engine().executeWipeState()
        // A boot that ends before the first unlock: only this record sees its 50 s.
        boot = 2
        elapsed = 50_000L
        countdown.pending()
        boot = 3
        elapsed = 1_000L
        prefs.edit().apply {
            listOf("security_state", "wipe_deadline_protected", "countdown_live").forEach { putString(it, before[it] as String?) }
        }.commit()

        engine(repository()).reconcilePendingWipe()

        assertEquals("120 s - 51 s", listOf(69_000L), delays)
        assertEquals(LockedBootCountdown.Pending(69_000L, live = true, includeFrp = false), countdown.pending())
    }

    /** A countdown in the mode [dryRun] whose write was refused; then the other mode is set and the app starts again. */
    private fun takenUpAfterAModeChange(dryRun: Boolean) {
        arm(dryRun = dryRun)
        crypto.failEncryptFor += STATE
        engine().executeWipeState()
        crypto.failEncryptFor.clear()
        assertEquals(!dryRun, countdown.pending()?.live)
        arm(dryRun = !dryRun)

        prefs = prefs.afterRestart()
        repository = repository()
        assertEquals("not stored", SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        engine().reconcilePendingWipe()

        assertEquals("taken up", SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals("the recorded mode", !dryRun, repository.getCountdownLive())
        assertEquals(!dryRun, countdown.pending()?.live)
        elapsed += 120_000L
        engine().reconcilePendingWipe()
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertEquals("the wipe that ran", !dryRun, repository.getWipeRanLive())
    }

    @Test
    fun aSimulatedCountdownThatWasNotStored_isTakenUpAsSimulated_whenDryRunIsOffNow() = takenUpAfterAModeChange(dryRun = true)

    @Test
    fun aRealCountdownThatWasNotStored_isTakenUpAsReal_whenDryRunIsOnNow() = takenUpAfterAModeChange(dryRun = false)

    /** A countdown in the mode [dryRun] whose write was refused, 20 s old; then the other mode is set and the app starts again. */
    private fun notTakenUpYet(dryRun: Boolean) {
        arm(dryRun = dryRun)
        crypto.failEncryptFor += STATE
        engine().executeWipeState()
        crypto.failEncryptFor.clear()
        arm(dryRun = !dryRun)
        elapsed += 20_000L
        startAgain()
        assertEquals("not stored", SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
    }

    private fun startAgain() {
        // A write still queued would belong to the process that ended.
        drainProtectedWrites()
        prefs = prefs.afterRestart()
        repository = repository()
    }

    /** One breach below the Threat Limit. */
    private fun breach() {
        engine().processBreach(BreachEvent("id", 1L, ViolationType.BLUETOOTH_ACTIVITY, ResponseTier.ALARM_STREAK, 1))
        assertEquals("a plain alarm", SecurityState.ALARM_ACTIVE, repository.getSecurityState())
    }

    /** Takes the countdown up after [before] stored another state: it keeps its mode and time, and ends in one wipe. */
    private fun keepsItsModeAndTime(dryRun: Boolean, before: () -> Unit = ::breach) {
        notTakenUpYet(dryRun)
        before()
        engine().reconcilePendingWipe()
        if (crypto.failWipeDeadline) {
            assertEquals("nothing is decided", emptyList<Long>(), delays)
            crypto.failWipeDeadline = false
            engine().reconcileUnreadCountdown()
        }

        assertEquals("taken up", SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals("the recorded mode", !dryRun, repository.getCountdownLive())
        assertEquals("the time left", listOf(100_000L), delays)
        elapsed += 100_000L
        repeat(2) { engine().reconcilePendingWipe() }
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertEquals("the wipe that ran", !dryRun, repository.getWipeRanLive())
        startAgain()
        engine().reconcilePendingWipe()
        assertEquals("one real wipe or none", if (dryRun) 0 else 1, wipes)
        assertEquals("no tamper response", false, repository.consumeStateTamperFlag())
        assertNull(countdown.pending())
    }

    @Test
    fun aBreachBeforeASimulatedCountdownIsTakenUp_keepsItSimulated() = keepsItsModeAndTime(dryRun = true)

    @Test
    fun aBreachBeforeARealCountdownIsTakenUp_keepsItReal() = keepsItsModeAndTime(dryRun = false)

    private fun breachThenUnreadDeadline() {
        breach()
        crypto.failWipeDeadline = true
    }

    @Test
    fun aBreachBeforeASimulatedCountdown_whoseDeadlineCannotBeReadAtFirst_keepsItSimulated() =
        keepsItsModeAndTime(dryRun = true, ::breachThenUnreadDeadline)

    @Test
    fun aBreachBeforeARealCountdown_whoseDeadlineCannotBeReadAtFirst_keepsItReal() =
        keepsItsModeAndTime(dryRun = false, ::breachThenUnreadDeadline)

    private fun breachWithUnreadDeadline() {
        crypto.failWipeDeadline = true
        breach()
    }

    @Test
    fun aBreachWhileTheDeadlineOfASimulatedCountdownCannotBeRead_keepsItSimulated() =
        keepsItsModeAndTime(dryRun = true, ::breachWithUnreadDeadline)

    @Test
    fun aBreachWhileTheDeadlineOfARealCountdownCannotBeRead_keepsItReal() =
        keepsItsModeAndTime(dryRun = false, ::breachWithUnreadDeadline)

    @Test
    fun aScoreClearedBeforeASimulatedCountdownIsTakenUp_keepsItSimulated() =
        keepsItsModeAndTime(dryRun = true) { repository.resetStreak() }

    @Test
    fun aScoreClearedBeforeARealCountdownIsTakenUp_keepsItReal() =
        keepsItsModeAndTime(dryRun = false) { repository.resetStreak() }

    @Test
    fun aBreachBeforeACountdownIsTakenUp_keepsTheTimeOfALockedBoot() {
        notTakenUpYet(dryRun = false)
        countdown.checkpoint()
        restartLocked(bootMs = 40_000L)
        repository = repository()

        breach()
        engine().reconcilePendingWipe()

        assertEquals("120 s - 20 s - 40 s", listOf(60_000L), delays)
    }

    /** A breach at the Threat Limit, or a self-defense finding that wipes. */
    private fun wipingBreach(selfDefense: Boolean) =
        if (selfDefense) engine().processSelfDefenseBreach("signature")
        else engine().processBreach(BreachEvent("id", 1L, ViolationType.BLUETOOTH_ACTIVITY, ResponseTier.ALARM_STREAK, 1))

    /** Settings in the mode [dryRun] in which one breach decides the wipe. */
    private fun armToWipe(dryRun: Boolean, graceSeconds: Int) = repository.saveConfig(
        AppConfig(
            isEnabled = true, dryRunMode = dryRun, graceWindowSeconds = graceSeconds,
            wipeThreshold = 1, selfTamperTier = ResponseTier.INSTANT_WIPE
        ),
        armedPinVerified = true
    )

    /** Every way to a wipe decision before the countdown is taken up: its mode, and what decides. */
    private fun forEachWipeDecision(test: (dryRun: Boolean, selfDefense: Boolean, name: String) -> Unit) {
        for (dryRun in listOf(true, false)) for (selfDefense in listOf(false, true)) {
            clearTamperLatch()
            prefs = InMemorySharedPreferences()
            crypto = FailingReadsCrypto()
            countdown.clear()
            repository = repository()
            setUp()
            wipes = 0
            delays.clear()
            test(dryRun, selfDefense, "simulated=$dryRun selfDefense=$selfDefense")
        }
    }

    /** The countdown ended in one wipe in its own mode, and nothing runs it again. */
    private fun assertWipedOnce(dryRun: Boolean, selfDefense: Boolean, name: String) {
        repeat(2) {
            assertEquals(name, SecurityState.WIPING, repository.getSecurityState())
            assertEquals("$name: the wipe that ran", !dryRun, repository.getWipeRanLive())
            assertEquals("$name: one real wipe or none", if (dryRun) 0 else 1, wipes)
            assertNull(name, countdown.pending())
            elapsed += 300_000L
            wipingBreach(selfDefense)
            engine().reconcileUnreadCountdown()
            startAgain()
            engine().reconcilePendingWipe()
        }
        assertEquals("$name: no tamper response", false, repository.consumeStateTamperFlag())
    }

    @Test
    fun aWipeWithoutAGraceWindow_beforeTheCountdownIsTakenUp_runsInTheModeOfTheCountdown() =
        forEachWipeDecision { dryRun, selfDefense, name ->
            notTakenUpYet(dryRun)
            armToWipe(!dryRun, graceSeconds = 0)

            wipingBreach(selfDefense)

            assertWipedOnce(dryRun, selfDefense, name)
        }

    @Test
    fun aWipeWithoutExactAlarms_beforeTheCountdownIsTakenUp_runsInTheModeOfTheCountdown() =
        forEachWipeDecision { dryRun, selfDefense, name ->
            exactAlarms = true
            notTakenUpYet(dryRun)
            armToWipe(!dryRun, graceSeconds = 120)
            exactAlarms = false

            wipingBreach(selfDefense)

            assertWipedOnce(dryRun, selfDefense, name)
        }

    @Test
    fun aWipeDecisionWithAGraceWindow_beforeTheCountdownIsTakenUp_leavesItsModeAndDeadline() =
        forEachWipeDecision { dryRun, selfDefense, name ->
            notTakenUpYet(dryRun)
            armToWipe(!dryRun, graceSeconds = 60)

            repeat(2) { wipingBreach(selfDefense) }

            assertEquals(name, SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
            assertEquals("$name: the recorded mode", !dryRun, repository.getCountdownLive())
            assertEquals("$name: one alarm, for the time left", listOf(100_000L), delays)
            elapsed += 100_000L
            engine().reconcilePendingWipe()
            assertWipedOnce(dryRun, selfDefense, name)
        }

    @Test
    fun aWipeDecisionWhileTheDeadlineCannotBeRead_waitsForTheNextAuditTick() =
        forEachWipeDecision { dryRun, selfDefense, name ->
            notTakenUpYet(dryRun)
            armToWipe(!dryRun, graceSeconds = 0)
            crypto.failWipeDeadline = true

            wipingBreach(selfDefense)
            engine().reconcileUnreadCountdown()

            assertEquals("$name: nothing is decided", SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
            assertNull(name, repository.getWipeRanLive())
            assertEquals(name, 0, wipes)

            crypto.failWipeDeadline = false
            // The audit reports a self-defense finding again at every tick.
            if (selfDefense) wipingBreach(selfDefense = true)
            engine().reconcileUnreadCountdown()
            assertWipedOnce(dryRun, selfDefense, name)
        }

    @Test
    fun aDisarmAfterAWipeDecision_endsTheCountdownForGood() =
        forEachWipeDecision { dryRun, selfDefense, name ->
            // With a grace window the decision took the countdown up; with an unreadable deadline it still waits.
            for (unread in listOf(false, true)) {
                notTakenUpYet(dryRun)
                armToWipe(!dryRun, graceSeconds = if (unread) 0 else 60)
                crypto.failWipeDeadline = unread
                wipingBreach(selfDefense)
                crypto.failWipeDeadline = false

                assertEquals(name, true, engine().cancelPendingWipe())

                elapsed += 300_000L
                repeat(2) {
                    engine().reconcilePendingWipe()
                    engine().reconcileUnreadCountdown()
                    assertEquals(name, SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
                    assertNull(name, countdown.pending())
                    startAgain()
                }
                assertEquals(name, 0, wipes)
                assertNull(name, repository.getWipeRanLive())
            }
            assertEquals("$name: no tamper response", false, repository.consumeStateTamperFlag())
        }

    @Test
    fun aLastingOutageBeforeTheCountdownIsTakenUp_leavesItsModeAndDeadline() {
        notTakenUpYet(dryRun = true)
        armToWipe(dryRun = false, graceSeconds = 0)
        startAgain()
        crypto.failMacFor += "config_"
        assertNull("the settings cannot be read", repository.readConfig())

        engine().processStateTamperBreach("outage", keystoreOutage = true)

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals("the recorded mode", false, repository.getCountdownLive())
        assertEquals("the time left", listOf(100_000L), delays)
        assertEquals(0, wipes)
    }

    /** The PIN ends a countdown not taken up yet for good, also after a breach. */
    private fun disarmAfterABreach(unread: Boolean) {
        notTakenUpYet(dryRun = false)
        breach()
        if (unread) {
            crypto.failWipeDeadline = true
            assertEquals("nothing can be decided", false, engine().cancelPendingWipe())
            crypto.failWipeDeadline = false
        }

        assertEquals(true, engine().cancelPendingWipe())

        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertNull(countdown.pending())
        elapsed += 300_000L
        startAgain()
        repeat(2) { engine().reconcilePendingWipe() }
        breach()
        engine().reconcileUnreadCountdown()
        assertEquals("a plain alarm", SecurityState.ALARM_ACTIVE, repository.getSecurityState())
        assertEquals("no wipe", 0, wipes)
        assertNull(countdown.pending())
        assertEquals("no tamper response", false, repository.consumeStateTamperFlag())
    }

    @Test
    fun aDisarmAfterABreach_endsACountdownNotTakenUpYet() = disarmAfterABreach(unread = false)

    @Test
    fun aDisarmAfterABreach_endsACountdownWhoseDeadlineCouldNotBeReadAtFirst() = disarmAfterABreach(unread = true)

    @Test
    fun aBreachWithoutACountdown_dropsAStaleRecord() {
        countdown.record(wipeDeadline = 1L, remainingMs = 60_000L, live = true, includeFrp = false)

        breach()

        assertNull(countdown.pending())
    }

    @Test
    fun aCountdownWithoutARecordedMode_isTakenUpInTheModeOfTheSettings() {
        val before = prefs.all
        // As an earlier version left it: running, with no mode.
        repository.setStateAndDeadline(SecurityState.COUNTDOWN_WIPE, repository.getMonotonicNow() + 120_000L)
        assertEquals(120_000L, countdown.pending()?.remainingMs)
        prefs.edit().apply {
            listOf("security_state", "wipe_deadline_protected").forEach { putString(it, before[it] as String?) }
        }.commit()

        repository = repository()
        engine().reconcilePendingWipe()

        assertEquals("taken up", SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals("the settings are live", true, repository.getCountdownLive())
    }

    @Test
    fun aDisarmWhileTheAuditTickWritesAMissingRecord_leavesNoRecord() {
        engine().executeWipeState()
        countdown.clear()
        // The tick stops after it read that a countdown runs, before it writes the record.
        val reading = CountDownLatch(1)
        val goOn = CountDownLatch(1)
        val stopping = object : PrefsCrypto by crypto {
            override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
                if (String(aad, Charsets.UTF_8) == "countdown_live") {
                    reading.countDown()
                    goOn.await(10, TimeUnit.SECONDS)
                }
                return crypto.decrypt(ciphertext, iv, aad)
            }
        }
        val tick = thread { engine(repository(crypto = stopping)).reconcileUnreadCountdown() }
        assertEquals(true, reading.await(10, TimeUnit.SECONDS))
        var disarmed = false
        val disarm = thread { disarmed = engine(repository()).cancelPendingWipe() }
        disarm.join(500)
        goOn.countDown()
        tick.join()
        disarm.join()

        assertEquals(true, disarmed)
        assertNull("no record is written after the disarm", countdown.pending())
    }

    @Test
    fun aDisarmThatFailsWithTheKeystore_keepsTheTimeOfTheLockedBootsBefore() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)
        restartLocked(bootMs = 30_000L)
        unlock()
        // The state cannot be stored, and what the record holds cannot be read either.
        crypto.failEncryptFor += STATE
        crypto.failDecryptFor += "countdown_live"

        assertEquals(false, engine().cancelPendingWipe())
        assertEquals(50_000L, countdown.pending()?.remainingMs)

        crypto.failEncryptFor.clear()
        crypto.failDecryptFor.clear()
        engine().reconcileUnreadCountdown()
        assertEquals(LockedBootCountdown.Pending(50_000L, live = true, includeFrp = false), countdown.pending())
    }

    @Test
    fun aDisarmWhileTheDeadlineCannotBeRead_isRefusedAndKeepsTheRecord() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)
        unlock()
        crypto.failMarkers = true
        crypto.failDecryptFor += "wipe_deadline_protected"

        assertEquals(false, engine().cancelPendingWipe())

        crypto.failMarkers = false
        crypto.failDecryptFor.clear()
        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals(80_000L, countdown.pending()?.remainingMs)
    }

    @Test
    fun aDisarmThatWasNotStored_keepsTheTimeOfTheLockedBootsBefore() {
        engine().executeWipeState()
        restartLocked(bootMs = 40_000L)
        restartLocked(bootMs = 30_000L)
        unlock()
        crypto.failEncryptFor += STATE

        repeat(2) { assertEquals(false, engine().cancelPendingWipe()) }

        crypto.failEncryptFor.clear()
        assertEquals(50_000L, repository.getWipeRemainingMs())
        assertEquals(50_000L, countdown.pending()?.remainingMs)
        assertEquals("a stored disarm still drops the record", true, engine().cancelPendingWipe())
        assertNull(countdown.pending())
    }

    @Test
    fun repeatedUnlocksAndRestarts_neverExtendTheCountdown() {
        arm(dryRun = false)
        engine().executeWipeState()
        var left = 120_000L
        repeat(3) {
            restartLocked(bootMs = 15_000L)
            restartLocked(bootMs = 15_000L)
            left -= 30_000L
            unlock()
            unlock()
            assertEquals(left, repository.getWipeRemainingMs())
            assertEquals(left, countdown.pending()?.remainingMs)
        }

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        restartLocked(bootMs = 30_000L)
        unlock()
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
    }

    @Test
    fun aRecordLeftFromAnEarlierCountdown_neverShortensANewOne() {
        engine().executeWipeState()
        val earlier = lockedPrefs.all.toMap()
        engine().cancelPendingWipe()
        elapsed += 110_000L
        engine().executeWipeState()
        // The record of the first countdown, with 10 s left, is back in the file.
        lockedPrefs.edit().clear().apply()
        lockedPrefs.edit().apply {
            earlier.forEach { (key, value) ->
                when (value) {
                    is Long -> putLong(key, value)
                    is Int -> putInt(key, value)
                    is Boolean -> putBoolean(key, value)
                    is String -> putString(key, value)
                }
            }
        }.apply()
        assertEquals(10_000L, countdown.pending()?.remainingMs)

        unlock()

        assertEquals(listOf(120_000L), delays)
        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        assertEquals(120_000L, countdown.pending()?.remainingMs)
    }

    private companion object {
        const val STATE = "security_state"
    }
}
