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

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.data.repository.PinTry
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.SystemSettingsDetector
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.receiver.GraceWipeReceiver
import com.airgate.service.PostureAudit
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A protected read that fails now is no value: nothing is stored or cached from
 * it, and it starts or cancels no wipe and no countdown, while the alarm is
 * still raised. One test per stored value. A failure that lasts still starts the
 * tamper response at the third audit check, and a damaged value stays tamper.
 */
@RunWith(AndroidJUnit4::class)
class FailedProtectedReadsTest {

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
        var alarms = 0
        override fun launch(event: BreachEvent) { alarms++ }
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private class Sched : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        val delays = mutableListOf<Long>()
        var cancelled = 0
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long): WipeScheduleResult { delays += delayMs; return WipeScheduleResult.EXACT_SCHEDULED }
        override fun cancel() { cancelled++ }
    }

    private val context = androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
    private val prefs = InMemorySharedPreferences()
    private val lockedPrefs = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()
    private val binder = Binder()
    private val notifier = Notifier(context)
    private val sched = Sched()
    private var elapsed = 5_000L
    private val live = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60, wipeThreshold = 3)

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        GraceWipeReceiver.managerFactory = { DhizukuManager(it, binder) }
    }

    @After
    fun tearDown() {
        GraceWipeReceiver.managerFactory = { DhizukuManager(it) }
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    /** A new repository, as after a restart: nothing is cached. */
    private fun open() = SecurityStateRepository(prefs, crypto, pinKeyAvailable = { true }, elapsedRealtimeProvider = { elapsed })

    private fun provision(config: AppConfig = live): SecurityStateRepository {
        val repo = open()
        assertTrue(repo.savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        assertEquals(config, repo.saveConfig(config, armedPinVerified = true))
        repo.setSecurityState(SecurityState.ARMED_COMPLIANT)
        repo.setStreak(0)
        drainProtectedWrites()
        assertFalse("provisioning latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        return repo
    }

    private fun engine(repo: SecurityStateRepository) =
        ThreatEngine(context, repo, DhizukuManager(context, binder), customWindowMs = 0L, alarmNotifier = notifier, graceWipeScheduler = sched)

    private fun audit(repo: SecurityStateRepository) =
        PostureAudit(context, repo, DhizukuManager(context, binder), engine(repo), expectedSignatureHash = "x")

    private fun breach(tier: ResponseTier = ResponseTier.ALARM_STREAK) =
        BreachEvent("id", 1L, ViolationType.ADB_ENABLED_FLIP, tier, 1)

    private fun startCountdown(repo: SecurityStateRepository = provision(), isLive: Boolean = true, inMs: Long = 60_000L): Long {
        repo.setCountdownLive(isLive)
        repo.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        val deadline = repo.getMonotonicNow() + inMs
        repo.setWipeDeadline(deadline)
        return deadline
    }

    /** Runs [act] on a repository opened while MACs of [keys] cannot be computed: nothing is cached before. */
    private fun whileFailing(vararg keys: String, act: (SecurityStateRepository) -> Unit): SecurityStateRepository {
        crypto.failMacFor += keys
        try { return open().also(act) } finally { crypto.failMacFor.clear() }
    }

    private fun assertNotTampered() = assertFalse("a failed read is not tamper", ProtectedPrefsStore.consumeProcessTamperFlag())

    // --- PIN failed attempts, lockout deadline, legacy lockout ---

    @Test
    fun failedAttemptCount_isNotLoweredOrCached() {
        val repo = provision()
        repeat(12) { repo.incrementPinFailedAttempts() }

        // Only the decryption fails: a write would succeed.
        val same = open()
        crypto.failDecryptFor += "pin_failed_attempts_protected"
        assertEquals(PinTry.NotChecked, same.tryPin { false })
        assertNull("nothing is counted", same.incrementPinFailedAttempts())
        crypto.failDecryptFor.clear()

        assertEquals(12, same.getPinFailedAttempts())
        assertEquals(12, open().getPinFailedAttempts())
        assertNotTampered()
    }

    @Test
    fun lockoutDeadline_isNotReplaced() {
        val deadline = 3_840_000L
        provision().setPinLockoutUntil(deadline)

        val same = whileFailing("pin_lockout_until_protected") {
            assertTrue("still locked", it.getPinLockoutUntil() > it.getMonotonicNow())
            drainProtectedWrites()
        }

        assertEquals(deadline, same.getPinLockoutUntil())
        assertEquals(deadline, open().getPinLockoutUntil())
    }

    @Test
    fun legacyLockout_isKeptUntilItCanBeMoved() {
        provision()
        prefs.edit().remove("pin_failed_attempts_protected").remove("pin_lockout_until_protected")
            .remove("protected_key_manifest").commit()
        val fresh = InMemorySharedPreferences()
        fresh.edit().putInt("pin_failed_attempts", 7).putLong("pin_lockout_until", 900_000L).commit()
        val other = FailingReadsCrypto()
        fun openLegacy() = SecurityStateRepository(fresh, other, pinKeyAvailable = { true }, elapsedRealtimeProvider = { elapsed })

        other.failAll()
        openLegacy()
        drainProtectedWrites()
        other.failAll(false)

        val repo = openLegacy()
        drainProtectedWrites()
        assertEquals(7, repo.getPinFailedAttempts())
        assertEquals(900_000L, repo.getPinLockoutUntil())
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    // --- Settings ---

    @Test
    fun dryRunAndLiveMarker_areNotCachedAsDryRun() {
        provision()
        val repo = open()
        crypto.failMarkers = true
        crypto.failMacFor += "config_dry_run_mode"
        repo.getConfig()
        crypto.failMacFor.clear()
        repo.getConfig()
        crypto.failMarkers = false

        assertEquals(live, repo.getConfig())
    }

    @Test
    fun liveMarker_isNotReadAsNeverLive() {
        provision()
        // Damaged: only the marker says that the last saved settings were live.
        prefs.edit().putString("config_dry_run_mode", "enc:broken").commit()
        val repo = open()
        crypto.failMarkers = true
        repo.getConfig()
        crypto.failMarkers = false

        assertFalse("the damaged value reads live again", repo.getConfig().dryRunMode)
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun wipeThreshold_failedRead_startsNoWipeAndCountsNoPoint() {
        provision(live.copy(graceWindowSeconds = 0))

        val same = whileFailing("config_wipe_threshold") { engine(it).processBreach(breach()) }

        assertEquals(0, binder.wipes)
        assertEquals("the alarm is still raised", 1, notifier.alarms)
        assertEquals(0, same.getStreak())
        assertEquals(SecurityState.ALARM_ACTIVE, same.getSecurityState())
    }

    @Test
    fun graceWindow_failedRead_skipsNoCountdown() {
        provision()

        val same = whileFailing("config_grace_window_secs") { engine(it).processSelfDefenseBreach("check") }

        assertEquals(0, binder.wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        assertEquals("the alarm is still raised", 1, notifier.alarms)

        engine(same).processSelfDefenseBreach("check")
        assertEquals(SecurityState.COUNTDOWN_WIPE, same.getSecurityState())
        assertEquals(0, binder.wipes)
    }

    @Test
    fun settings_failedRead_areNotSavedOrReturnedAsTheStoredOnes() {
        provision()
        val repo = open()
        assertEquals(live, repo.getConfig())
        prefs.edit().putString("unrelated", "x").commit()

        val same = whileFailing("config_") {
            it.getConfig()
            it.saveConfig(live.copy(wipeThreshold = 2))
        }

        assertEquals(live, same.getConfig())
        assertEquals(live, open().getConfig())
    }

    @Test
    fun tamperThatCannotBeDecided_isAnsweredAtTheNextCheck() {
        provision(live.copy(graceWindowSeconds = 0))
        val repo = open()
        val audit = audit(repo)
        ProtectedPrefsStore.markProcessTampered()
        crypto.failMacFor += "config_grace_window_secs"
        audit.checkTamperOnly()
        assertEquals(0, binder.wipes)
        crypto.failMacFor.clear()

        assertTrue("the tamper stays latched", audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun tamperWhoseResponseFailedToReadOnce_isAnsweredAtTheNextCheck() {
        provision(live.copy(graceWindowSeconds = 0))
        val audit = audit(open())
        ProtectedPrefsStore.markProcessTampered()
        crypto.failMacOnceFor += "config_grace_window_secs"
        audit.checkTamperOnly()
        assertEquals(0, binder.wipes)

        audit.checkTamperOnly()
        assertEquals(1, binder.wipes)
    }

    // --- Security state ---

    @Test
    fun securityState_failedRead_leavesARunningCountdown() {
        val deadline = startCountdown()

        val same = whileFailing("security_state") { engine(it).processBreach(breach()) }

        assertEquals("the alarm is still raised", 1, notifier.alarms)
        assertEquals(SecurityState.COUNTDOWN_WIPE, same.getSecurityState())
        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
        assertEquals(deadline, open().getWipeDeadline())
    }

    @Test
    fun securityState_failedRead_doesNotRestartACountdown() {
        val deadline = startCountdown()
        elapsed += 10_000L

        whileFailing("security_state") { engine(it).executeWipeState() }

        assertEquals(deadline, open().getWipeDeadline())
        assertEquals(0, binder.wipes)
    }

    @Test
    fun securityState_failedRead_doesNotRepeatAnExecutedWipe() {
        provision(live.copy(graceWindowSeconds = 0)).setSecurityState(SecurityState.WIPING)

        whileFailing("security_state") { engine(it).executeWipeState() }

        assertEquals(0, binder.wipes)
        assertEquals(SecurityState.WIPING, open().getSecurityState())
    }

    @Test
    fun dueCountdownAlarm_failedStateRead_isTriedAgainAndThenWipes() {
        val deadline = startCountdown()
        elapsed += 60_000L
        val receiver = GraceWipeReceiver(schedulerProvider = { sched }, rearmLogger = {})

        val same = whileFailing("security_state") { receiver.executeIfDeadlineReached(context, it, deadline, now = deadline) }

        assertEquals(0, binder.wipes)
        assertEquals("the alarm is set again", 1, sched.delays.size)
        receiver.executeIfDeadlineReached(context, same, deadline, now = deadline)
        assertEquals(1, binder.wipes)
    }

    @Test
    fun dueCountdown_failedStateRead_isExecutedByTheNextAuditCheck() {
        val deadline = startCountdown()
        elapsed += 60_000L
        val receiver = GraceWipeReceiver(schedulerProvider = { sched }, rearmLogger = {})

        val same = whileFailing("security_state") { receiver.executeIfDeadlineReached(context, it, deadline, now = deadline) }
        audit(same).checkTamperOnly()

        assertEquals(1, binder.wipes)
    }

    @Test
    fun cancellingAWipe_failedStateRead_changesNothing() {
        val deadline = startCountdown()

        crypto.failDecryptFor += "security_state"
        assertFalse(engine(open()).cancelPendingWipe())
        crypto.failDecryptFor.clear()

        assertEquals(0, sched.cancelled)
        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
        assertEquals(deadline, open().getWipeDeadline())
    }

    @Test
    fun clearingTheStreak_failedStateRead_leavesARunningCountdown() {
        startCountdown()

        crypto.failDecryptFor += "security_state"
        open().resetStreak()
        crypto.failDecryptFor.clear()

        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
    }

    @Test
    fun lockedBootRecord_failedStateRead_isKept() {
        fun openLocked() = SecurityStateRepository(
            prefs, crypto, pinKeyAvailable = { true },
            lockedBootCountdown = LockedBootCountdown(lockedPrefs, { null }, { elapsed }),
            elapsedRealtimeProvider = { elapsed }
        )
        provision()
        startCountdown(openLocked())
        val before = lockedPrefs.all.filterKeys { "deadline" in it }
        assertEquals("the countdown is recorded", 2, before.size)

        crypto.failMacFor += "security_state"
        openLocked().syncLockedBootCountdown()
        crypto.failMacFor.clear()

        assertEquals(before, lockedPrefs.all.filterKeys { "deadline" in it })
    }

    @Test
    fun pendingCountdownBanner_failedStateRead_isNotReplacedByAPlainAlarm() {
        val repo = provision()
        startCountdown(repo)
        val banner = PendingAlarm("WIPE COUNTDOWN", "A wipe is scheduled.", 1L, isCountdown = true)
        repo.setPendingAlarm(banner)

        whileFailing("security_state") { engine(it).processBreach(breach()) }

        assertEquals(banner, open().getPendingAlarm())
    }

    // --- Streak ---

    @Test
    fun streak_failedRead_isNotRaisedOrStored() {
        provision(live.copy(graceWindowSeconds = 0)).setStreak(1)

        val same = whileFailing("streak") { engine(it).processBreach(breach()) }

        assertEquals(0, binder.wipes)
        assertEquals("the alarm is still raised", 1, notifier.alarms)
        assertEquals(1, same.getStreak())
        assertEquals(1, open().getStreak())
    }

    @Test
    fun streak_failedRead_incrementStoresNothing() {
        provision().setStreak(1)

        whileFailing("streak") { it.incrementStreak(1) }
        // Only the decryption fails: the write itself would succeed.
        val repo = open()
        crypto.failDecryptFor += "streak"
        repo.incrementStreak(1)
        crypto.failDecryptFor.clear()

        assertEquals(1, repo.getStreak())
        assertEquals(1, open().getStreak())
    }

    // --- Violation counters, claim date, alert counters ---

    @Test
    fun violationCount_failedRead_isNotRestarted() {
        val type = ViolationType.ADB_ENABLED_FLIP
        val repo = provision()
        repeat(3) { repo.recordVtBreach(type) }

        val again = open()
        crypto.failDecryptFor += "protected_vt_count_${type.name}"
        again.recordVtBreach(type)
        crypto.failDecryptFor.clear()

        assertEquals(3, open().getVtCount(type))
    }

    @Test
    fun claimDate_failedRead_claimsNoSecondPoint() {
        val type = ViolationType.ADB_ENABLED_FLIP
        provision().claimScoringGroupPoint(type)

        val repo = open()
        crypto.failDecryptFor += "protected_sg_date_${type.scoringGroup.name}"
        assertFalse(repo.claimScoringGroupPoint(type))
        crypto.failDecryptFor.clear()

        assertFalse("the day's point stays claimed", open().claimScoringGroupPoint(type))
    }

    @Test
    fun alertCount_failedRead_isNotRestarted() {
        val type = ViolationType.ADB_ENABLED_FLIP
        val repo = provision()
        repeat(2) { assertTrue(repo.shouldTriggerAlarmAlert(type, 2, 60)) }

        val again = open()
        crypto.failDecryptFor += "protected_alert_timestamp_${type.name}"
        assertTrue("the alarm is shown", again.shouldTriggerAlarmAlert(type, 2, 60))
        crypto.failDecryptFor.clear()

        assertFalse("the stored count still limits", open().shouldTriggerAlarmAlert(type, 2, 60))
    }

    @Test
    fun plainRecordsOfAnEarlierVersion_failedManifestRead_doNotReplaceNewerOnes() {
        val type = ViolationType.ADB_ENABLED_FLIP
        val repo = provision()
        repo.setVtCount(type, 5)
        prefs.edit().putInt("vt_count_${type.name}", 1).commit()

        whileFailing("protected_key_manifest") { it.setVtCount(type, 6) }

        assertEquals(5, open().getVtCount(type))
    }

    // --- Countdown mode ---

    @Test
    fun countdownMode_failedRead_doesNotTurnASimulatedCountdownLive() {
        startCountdown(isLive = false)
        elapsed += 60_000L

        val same = whileFailing("countdown_live") { engine(it).executeWipeState(graceElapsed = true) }
        assertEquals(0, binder.wipes)
        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())

        engine(same).executeWipeState(graceElapsed = true)
        assertEquals("still simulated", 0, binder.wipes)
        assertEquals(SecurityState.WIPING, same.getSecurityState())
    }

    @Test
    fun wipeRanLive_failedRead_isNotKept() {
        startCountdown()
        elapsed += 60_000L
        engine(open()).executeWipeState(graceElapsed = true)
        assertEquals(true, open().getWipeRanLive())

        val same = whileFailing("wipe_ran_live") { it.getWipeRanLive() }

        assertEquals(true, same.getWipeRanLive())
    }

    // --- Wipe deadline and retry marker ---

    @Test
    fun wipeDeadline_failedRead_neitherWipesNorRestartsTheCountdown() {
        val deadline = startCountdown()
        crypto.failMarkers = true
        crypto.failMacFor += "wipe_deadline_protected"
        val repo = open()
        engine(repo).reconcilePendingWipe()
        crypto.failMarkers = false
        crypto.failMacFor.clear()

        assertEquals(0, binder.wipes)
        assertEquals(deadline, open().getWipeDeadline())
        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())

        // The next audit check picks the countdown up again.
        elapsed += 60_000L
        audit(repo).checkTamperOnly()
        assertEquals(1, binder.wipes)
    }

    @Test
    fun wipeRetry_failedRead_isKept() {
        val repo = provision(live.copy(graceWindowSeconds = 0))
        repo.setWipeRetryPending(true)

        val same = whileFailing("wipe_retry_pending", "security_state") { engine(it).retryRejectedWipe() }

        assertEquals(0, binder.wipes)
        assertTrue(same.isWipeRetryPending())
        assertTrue(open().isWipeRetryPending())
    }

    @Test
    fun wipeRetry_unreadWhileTheStreakIsCleared_keepsTheAlarm() {
        val repo = provision()
        repo.setSecurityState(SecurityState.ALARM_ACTIVE)
        repo.setWipeRetryPending(true)
        repo.setPendingAlarm(PendingAlarm("category", "description", 1L, isCountdown = false))

        whileFailing("wipe_retry_pending", "protected_key_manifest") { it.resetStreak() }

        assertEquals(SecurityState.ALARM_ACTIVE, open().getSecurityState())
        assertEquals("category", open().getPendingAlarm()?.category)
    }

    @Test
    fun wipeRetry_unreadWhileItIsRemoved_doesNotReportTheWipeCancelled() {
        val provisioned = provision()
        provisioned.setSecurityState(SecurityState.ALARM_ACTIVE)
        provisioned.setWipeRetryPending(true)
        provisioned.setPendingAlarm(PendingAlarm("category", "description", 1L, isCountdown = false))
        // Once the disarmed state is stored, another repository writes, so the list has to be
        // verified again, and the Keystore stops answering for it and for the marker.
        var failFromTheStateWrite = false
        val storage = object : SharedPreferences by prefs {
            override fun edit(): SharedPreferences.Editor {
                val editor = prefs.edit()
                return object : SharedPreferences.Editor by editor {
                    private var stateWrite = false
                    override fun putString(key: String?, value: String?): SharedPreferences.Editor {
                        if (key == "security_state") stateWrite = true
                        editor.putString(key, value)
                        return this
                    }

                    override fun commit(): Boolean = editor.commit().also {
                        if (stateWrite && failFromTheStateWrite) {
                            failFromTheStateWrite = false
                            provisioned.setWipeRanLive(false)
                            crypto.failMacFor += listOf("wipe_retry_pending", "protected_key_manifest")
                        }
                    }
                }
            }
        }
        val repo = SecurityStateRepository(storage, crypto, pinKeyAvailable = { true }, elapsedRealtimeProvider = { elapsed })
        failFromTheStateWrite = true

        val cancelled = engine(repo).cancelPendingWipe()

        assertTrue("the failure was not reached", crypto.failMacFor.isNotEmpty())
        crypto.failMacFor.clear()
        assertTrue("the marker was removed", open().isWipeRetryPending())
        assertFalse(cancelled)
        assertEquals("category", open().getPendingAlarm()?.category)
    }

    // --- Self-defense counters and clock baseline ---

    @Test
    fun outageCount_failedRead_isNotRestarted() {
        val repo = provision()
        repeat(4) { repo.incrementDhizukuFailures() }

        val again = open()
        crypto.failDecryptFor += "dhizuku_failures"
        again.incrementDhizukuFailures()
        crypto.failDecryptFor.clear()
        assertEquals(4, open().getDhizukuConsecutiveFailures())

        crypto.failDecryptFor += "dhizuku_outage"
        again.incrementDhizukuFailures()
        crypto.failDecryptFor.clear()
        assertEquals(4, open().getDhizukuOutageLength())
    }

    @Test
    fun successCount_failedRead_isNotRestarted() {
        val repo = provision()
        repo.incrementDhizukuFailures()
        repeat(2) { repo.recordDhizukuSuccess() }

        val again = open()
        crypto.failDecryptFor += "dhizuku_successes"
        again.recordDhizukuSuccess()
        crypto.failDecryptFor.clear()

        open().recordDhizukuSuccess()
        assertEquals("the third success in a row clears", 0, open().getDhizukuConsecutiveFailures())
    }

    @Test
    fun clockBaseline_failedRead_isNotReplaced() {
        fun booted() = SecurityStateRepository(prefs, crypto, pinKeyAvailable = { true }, bootCountProvider = { 7 }, elapsedRealtimeProvider = { elapsed })
        provision()
        var offset = 0L
        val events = mutableListOf<ViolationType>()
        val listener = object : com.airgate.detector.SignalListener {
            override fun onBreachDetected(event: BreachEvent) { events += event.violationType }
        }
        SystemSettingsDetector(context, listener, booted()) { offset }
        drainProtectedWrites()

        // A clock moved past the tolerance while the process was down.
        offset = 6 * 60_000L
        crypto.failDecryptFor += "clock_baseline"
        val detector = SystemSettingsDetector(context, listener, booted()) { offset }
        drainProtectedWrites()
        crypto.failDecryptFor.clear()
        detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), events)
    }

    @Test
    fun clockTolerance_failedRead_judgesNothing() {
        provision(live.copy(clockSkewToleranceMinutes = 10))
        var offset = 0L
        val events = mutableListOf<ViolationType>()
        val listener = object : com.airgate.detector.SignalListener {
            override fun onBreachDetected(event: BreachEvent) { events += event.violationType }
        }
        val repo = open()
        val detector = SystemSettingsDetector(context, listener, repo) { offset }
        drainProtectedWrites()

        offset = 8 * 60_000L
        crypto.failMacFor += "config_clock_skew"
        detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))
        crypto.failMacFor.clear()

        assertEquals(emptyList<ViolationType>(), events)
    }

    // --- Clock floor and anchor marker ---

    @Test
    fun clockFloor_failedRead_isCheckedAtTheNextReading() {
        val first = provision()
        first.checkpointClock()
        drainProtectedWrites()
        val older = HashMap(prefs.all).filterKeys { it.startsWith("monotonic_clock_anchor") && it != "monotonic_clock_anchor_mac_on" }
        elapsed += 60 * 60_000L
        first.setPinLockoutUntil(first.getMonotonicNow() + 1_000L)
        drainProtectedWrites()
        val editor = prefs.edit()
        older.forEach { (key, value) ->
            when (value) {
                is Long -> editor.putLong(key, value)
                is Int -> editor.putInt(key, value)
                is String -> editor.putString(key, value)
            }
        }
        editor.commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        crypto.failClockFloor = true
        elapsed = 5_000L
        val repo = open()
        repo.getMonotonicNow()
        assertNotTampered()
        crypto.failClockFloor = false

        assertTrue("continues from the floor", repo.getMonotonicNow() >= 60 * 60_000L)
        assertTrue("the older anchor is tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun clockAnchorMarker_failedManifestRead_isNotTamper() {
        provision()
        // An anchor from before anchors had a MAC.
        prefs.edit().putLong("monotonic_clock_anchor", 1_000L).remove("monotonic_clock_anchor_mac").commit()

        whileFailing("protected_key_manifest") { it.getMonotonicNow() }

        assertNotTampered()
    }

    @Test
    fun deletedManifest_failedMarkerRead_isNotRebuilt() {
        provision()
        prefs.edit().remove("protected_key_manifest").commit()
        crypto.failAnchor = true
        open().setStreak(1)
        crypto.failAnchor = false
        ProtectedPrefsStore.consumeProcessTamperFlag()

        open()

        assertTrue("the deleted manifest is still tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    // --- Values held outside the preferences file ---

    @Test
    fun outsideDeadline_failedRead_damagedCopy_keepsTheDeadline() {
        startCountdown()
        prefs.edit().putString("wipe_deadline_protected", "enc:broken").commit()
        crypto.failWipeDeadline = true
        val repo = open()
        assertNull(repo.readWipeDeadline())
        engine(repo).reconcilePendingWipe()
        assertEquals("no new grace window", emptyList<Long>(), sched.delays)
        crypto.failWipeDeadline = false

        elapsed += 10_000L
        engine(repo).reconcileUnreadCountdown()

        assertEquals(listOf(50_000L), sched.delays)
        assertEquals(0, binder.wipes)
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun outsideDeadline_failedRead_storedCopyCounts() {
        val deadline = startCountdown()
        crypto.failWipeDeadline = true

        assertEquals(deadline, open().readWipeDeadline())

        // 0 is no answer: the copy outside may hold a deadline.
        crypto.failWipeDeadline = false
        val repo = open()
        assertTrue(repo.setWipeDeadline(0L))
        assertEquals(0L, repo.readWipeDeadline())
        crypto.failWipeDeadline = true
        assertNull(repo.readWipeDeadline())
        crypto.failWipeDeadline = false
        assertNotTampered()
    }

    @Test
    fun outsideDeadline_failedRead_leavesAnEarlierVersionsDeadline() {
        val fresh = InMemorySharedPreferences()
        fresh.edit().putLong("wipe_deadline", 90_000L).commit()
        val other = FailingReadsCrypto()
        fun openLegacy() = SecurityStateRepository(fresh, other, pinKeyAvailable = { true }, elapsedRealtimeProvider = { elapsed })
        other.failWipeDeadline = true

        assertNull(openLegacy().readWipeDeadline())
        assertFalse("nothing is stored yet", fresh.contains("wipe_deadline_protected"))
        assertEquals(90_000L, fresh.getLong("wipe_deadline", 0L))
        other.failWipeDeadline = false

        assertEquals(90_000L, openLegacy().readWipeDeadline())
        assertTrue(fresh.contains("wipe_deadline_protected"))
        assertNotTampered()
    }

    @Test
    fun stateMarker_failedRead_isNotAFreshInstall() {
        provision().setPendingAlarm(PendingAlarm("category", "description", 1L, isCountdown = false))
        prefs.edit().remove("protected_key_manifest").remove("config_is_enabled").commit()
        crypto.failAnchor = true
        val repo = open()
        assertTrue("reads as armed, like a deleted value", repo.getConfig().isEnabled)
        repo.clearPendingAlarm()
        crypto.failAnchor = false

        assertTrue("nothing is removed", prefs.contains("pending_alarm_category"))
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun stateMarker_failedRead_isNotSetAgain() {
        provision()
        val writes = crypto.anchorWrites
        crypto.failAnchor = true
        open()
        crypto.failAnchor = false

        assertEquals(writes, crypto.anchorWrites)
    }

    @Test
    fun liveMarker_failedRead_isNotSetAgain() {
        provision()
        val writes = crypto.liveWrites
        crypto.failMarkers = true
        open().getConfig()
        crypto.failMarkers = false

        assertEquals(writes, crypto.liveWrites)
        assertEquals(live, open().getConfig())
    }

    // --- A failure that lasts, and damaged values ---

    @Test
    fun lastingFailure_startsTheTamperResponseAtTheThirdCheck() {
        provision(live.copy(graceWindowSeconds = 0))
        crypto.failMacFor += "security_state"
        val repo = open()
        val audit = audit(repo)
        repeat(2) { repo.getSecurityState(); assertFalse(audit.checkTamperOnly()) }
        assertEquals(0, binder.wipes)
        repo.getSecurityState()

        assertTrue(audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun lastingFailure_leavesARunningCountdownToItsDeadline() {
        val deadline = startCountdown()
        crypto.failMacFor += "security_state"
        val repo = open()
        val audit = audit(repo)
        repeat(3) { repo.getSecurityState(); audit.checkTamperOnly() }
        crypto.failMacFor.clear()

        assertEquals(0, binder.wipes)
        assertEquals(deadline, open().getWipeDeadline())
        assertEquals(SecurityState.COUNTDOWN_WIPE, open().getSecurityState())
    }

    @Test
    fun lastingFailure_ofEveryRead_raisesTheAlarmAndSimulatesNoWipe() {
        provision(live.copy(graceWindowSeconds = 0))
        crypto.failAll()
        val repo = open()
        val audit = audit(repo)
        repeat(3) { repo.getSecurityState(); audit.checkTamperOnly() }
        crypto.failAll(false)

        assertTrue("the alarm is raised", notifier.alarms > 0)
        assertEquals("no simulated wipe is stored as final", SecurityState.ARMED_COMPLIANT, open().getSecurityState())
    }

    @Test
    fun damagedStreak_staysTamperAndTheHighestLimit() {
        provision()
        prefs.edit().putString("streak", "enc:broken").commit()

        assertEquals(AppConfig.MAX_WIPE_THRESHOLD, open().getStreak())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun wipeRetry_neverSet_readsAsNotPending() {
        assertFalse(provision().isWipeRetryPending())
        assertNull(open().getWipeRanLive())
    }
}
