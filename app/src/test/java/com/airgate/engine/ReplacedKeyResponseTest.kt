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
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.KeyCreation
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.EnforcementStateStore
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.defense.SelfDefenseManager
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.ScoringGroup
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.receiver.GraceWipeReceiver
import com.airgate.service.AuditLoop
import com.airgate.service.PostureAudit
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.concurrent.thread

/**
 * A settings key or MAC key that is replaced at the third failed audit check starts
 * one tamper response: the values lost with it start no other one when they are
 * read, and a later change of a stored value still does.
 */
@RunWith(AndroidJUnit4::class)
class ReplacedKeyResponseTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val keys get() = FakeAndroidKeyStore.Registry.keys
    private var prefs: SharedPreferences = InMemorySharedPreferences()
    private var elapsed = 5_000L

    /** New countdowns and wipe requests. */
    private var responses = 0

    /** The watchdog and the app each open their own repository. */
    private lateinit var watchdog: SecurityStateRepository
    private lateinit var app: SecurityStateRepository

    // The default call timeout is 3 seconds; a stall of the test host must not fail a call that is only slow.
    private val dhizuku = DhizukuManager(context, object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { responses++; return true }
    }, transactionTimeoutMs = 30_000)

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private val scheduler = object : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig): WipeScheduleResult { responses++; return WipeScheduleResult.EXACT_SCHEDULED }
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun open() = SecurityStateRepository(prefs, elapsedRealtimeProvider = { elapsed })

    private fun engine(repository: SecurityStateRepository) =
        ThreatEngine(context, repository, dhizuku, alarmNotifier = notifier, graceWipeScheduler = scheduler)

    private fun savePin(repository: SecurityStateRepository) = assertTrue(
        repository.savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
    )

    private fun config(graceSeconds: Int, tier: ResponseTier = ResponseTier.INSTANT_WIPE) =
        AppConfig(
            isEnabled = true, dryRunMode = false, graceWindowSeconds = graceSeconds, wipeThreshold = 3,
            selfTamperTier = tier
        )

    /** An armed, live phone with a threat score of 1 (none when not [scored]) and violation records. */
    private fun armed(
        graceSeconds: Int,
        storage: SharedPreferences = InMemorySharedPreferences(),
        tier: ResponseTier = ResponseTier.INSTANT_WIPE,
        scored: Boolean = true
    ) {
        keyStoreRule.reset()
        clearLatches()
        prefs = storage
        responses = 0
        watchdog = open()
        savePin(watchdog)
        assertEquals(config(graceSeconds, tier), watchdog.saveConfig(config(graceSeconds, tier), armedPinVerified = true))
        watchdog.setSecurityState(SecurityState.ARMED_COMPLIANT)
        app = open()
        // Written by another repository than the one that meets the loss.
        if (scored) app.countScoringGroupPoint(TYPE)
        app.recordVtBreach(TYPE)
        app.recordVtReason(TYPE, "Bluetooth was turned on")
        app.shouldTriggerAlarmAlert(TYPE, 5, 10)
        app.incrementDhizukuFailures()
        app.setClockBaseline("baseline")
        auditChecks()
        assertResponses(0)
    }

    /** One audit check as the watchdog runs it. */
    private fun auditChecks(times: Int = 1) = repeat(times) {
        elapsed += 10_000L
        AuditLoop.tick(
            ensureNetworkRegistration = {}, checkWifiRadioState = {}, checkRadioState = {}, checkSettingsState = {},
            checkTamperOnly = { PostureAudit(context, watchdog, dhizuku, engine(watchdog), expectedSignatureHash = "x").checkTamperOnly() },
            checkpointClock = { watchdog.checkpointClock() }
        )
        drainProtectedWrites()
    }

    private fun restart() {
        prefs = (prefs as? FailingCommits)?.afterRestart() ?: prefs.afterRestart()
        clearLatches()
        watchdog = open()
        app = open()
    }

    /** New repositories in the same process: they have read nothing yet. */
    private fun reopen() {
        watchdog = open()
        app = open()
    }

    /** The key of every open repository is gone, as on a phone; what they read before stays cached. */
    private fun lose(vararg aliases: String, how: (String) -> Unit = { keys.remove(it) }) {
        // A write still running may fetch the key while it is removed, so the writes finish first.
        drainProtectedWrites()
        // On the JVM a key outlives its alias: three failures make the stores ask for the healthy keys again.
        repeat(3) {
            ProtectedPrefsStore.markOperationalFailure()
            app.consumeKeystoreOutage()
        }
        aliases.forEach(how)
    }

    /** Every stored value, as the screens and the detectors read them. */
    private fun readEverything() {
        app = open()
        app.readConfig()
        app.getStreak()
        app.getSecurityState()
        app.getAllVtCounts()
        ViolationType.values().forEach { app.getVtReason(it) }
        ScoringGroup.values().forEach { app.isScoringGroupClaimedToday(it) }
        app.shouldTriggerAlarmAlert(TYPE, 5, 10)
        app.getClockBaseline()
        app.getDhizukuConsecutiveFailures()
        app.getPinFailedAttempts()
        app.readPinLockoutUntil()
        app.isPinSet()
        app.getPendingAlarm()
        app.isWipeRetryPending()
        app.getCountdownLive()
        app.getWipeRanLive()
        app.getMonotonicNow()
        drainProtectedWrites()
    }

    private fun assertResponses(expected: Int, message: String = "") = assertEquals("responses $message", expected, responses)

    private fun disarmWithANewPin() {
        savePin(app)
        assertTrue(engine(app).cancelPendingWipe())
    }

    /** A disarm, saved settings, every value read, 5 minutes of audit checks, and all of it after a restart. */
    private fun assertNoOtherResponse(case: String, graceSeconds: Int) {
        readEverything()
        disarmWithANewPin()
        readEverything()
        auditChecks()
        assertResponses(1, "$case, before the settings are saved")
        app.saveConfig(config(graceSeconds), armedPinVerified = true)
        assertEquals(config(graceSeconds), open().readConfig())
        for (restarted in listOf(false, true)) {
            if (restarted) restart()
            readEverything()
            auditChecks(30)
            assertResponses(1, "$case, restarted: $restarted")
            assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        }
    }

    private fun forEachLoss(test: (case: String, graceSeconds: Int) -> Unit) {
        val ways = mapOf<String, (String) -> Unit>("missing" to { keys.remove(it) }, "damaged" to { FakeAndroidKeyStore.damage(it) })
        for (graceSeconds in listOf(60, 0)) for (alias in listOf(MASTER_KEY, MAC_KEY)) for ((name, way) in ways) for (restarted in listOf(false, true)) {
            armed(graceSeconds)
            lose(alias, how = way)
            if (restarted) restart()
            val case = "$alias $name, grace $graceSeconds, restarted before the third check: $restarted"
            auditChecks(2)
            assertResponses(0, case)
            auditChecks()
            assertResponses(1, case)
            test(case, graceSeconds)
        }
    }

    @Test
    fun `one replaced key starts one response`() = forEachLoss(::assertNoOtherResponse)

    @Test
    fun `all keys lost at once start one response`() {
        for (graceSeconds in listOf(60, 0)) {
            armed(graceSeconds)
            lose(*keys.keys.toTypedArray())
            auditChecks(3)
            assertResponses(1)
            assertNoOtherResponse("all keys", graceSeconds)
        }
    }

    @Test
    fun `a restart right after the response finds nothing else`() {
        armed(60)
        // Writes the watchdog has not seen when it stores the loss.
        repeat(3) { app.setClockBaseline("baseline $it") }
        lose(MAC_KEY)
        auditChecks(3)
        assertResponses(1)
        restart()
        readEverything()
        assertFalse(watchdog.consumeStateTamperFlag())
    }

    @Test
    fun `a lost value read while the loss is stored starts no second response`() {
        val disk = InMemorySharedPreferences()
        var onEdit: () -> Unit = {}
        armed(0, object : SharedPreferences by disk {
            override fun edit() = disk.edit().also { onEdit() }
        })
        lose(MAC_KEY)
        auditChecks(2)
        var latched = false
        onEdit = {
            onEdit = {}
            thread { app.getVtReason(TYPE) }.join(1_000)
            latched = ProtectedPrefsStore.consumeProcessTamperFlag()
            thread { app.getVtReason(TYPE) }.join(1_000)
        }
        auditChecks()
        assertFalse("a read before the loss is stored latches no tamper", latched)
        assertResponses(1)
        disarmWithANewPin()
        auditChecks(3)
        assertResponses(1)
    }

    @Test
    fun `settings the watchdog had read are kept, and a grace window with them`() {
        armed(60)
        lose(MASTER_KEY)
        auditChecks(3)
        assertEquals(SecurityState.COUNTDOWN_WIPE, watchdog.getSecurityState())
        assertEquals(60_000L, watchdog.getWipeRemainingMs())
        assertEquals(config(60), open().readConfig())
    }

    @Test
    fun `lost values read as the strictest ones, never as none`() {
        armed(60)
        lose(MAC_KEY)
        restart()
        auditChecks(3)
        val reader = open()
        assertEquals(AppConfig.MAX_WIPE_THRESHOLD, reader.getStreak())
        assertEquals(1, reader.readConfig()!!.wipeThreshold)
        assertEquals(null, reader.getVtReason(TYPE))
    }

    @Test
    fun `a later change of a stored value starts its own response`() {
        val changes = mapOf<String, (String) -> String?>(
            "edited" to { "enc:" + it.removePrefix("enc:").reversed() },
            "deleted" to { null },
            "the value from before the loss" to { before.getValue(it) }
        )
        for (key in listOf("streak", "security_state", "config_wipe_threshold", "protected_vt_count_${TYPE.name}")) for ((name, change) in changes) {
            armed(60)
            before = prefs.all.filterValues { it is String }.mapValues { it.value as String }
            lose(MAC_KEY)
            auditChecks(3)
            assertResponses(1)
            disarmWithANewPin()
            auditChecks()
            assertResponses(1)

            val value = if (name.startsWith("the value")) change(key) else change(prefs.getString(key, null)!!)
            prefs.edit().apply { if (value == null) remove(key) else putString(key, value) }.commit()
            readEverything()
            auditChecks()
            assertResponses(2, "$key $name")
        }
    }

    private var before = emptyMap<String, String>()

    @Test
    fun `a change between a refused loss write and its retry starts its own response`() {
        val changes = mapOf<String, (String) -> String?>(
            "edited" to { "enc:" + it.removePrefix("enc:").reversed() },
            "deleted" to { null },
            "the value from before the loss" to { before.getValue(it) }
        )
        for (key in listOf("streak", "security_state", "config_wipe_threshold", "protected_vt_count_${TYPE.name}")) for ((name, change) in changes) {
            val disk = FailingCommits()
            armed(60, disk)
            before = mapOf(key to prefs.getString(key, null)!!)
            lose(MAC_KEY)
            auditChecks(2)
            disk.failCommits = true
            auditChecks()
            assertResponses(1, "$key $name: refused write")
            disk.failCommits = false
            disarmWithANewPin()
            val value = if (name.startsWith("the value")) change(key) else change(prefs.getString(key, null)!!)
            prefs.edit().apply { if (value == null) remove(key) else putString(key, value) }.commit()
            auditChecks()
            assertResponses(2, "$key $name: retry")
            readEverything()
            auditChecks()
            assertResponses(2, "$key $name: after the retry")
        }
    }

    @Test
    fun `a second replaced key starts its own response`() {
        armed(60)
        lose(MAC_KEY)
        auditChecks(3)
        disarmWithANewPin()
        auditChecks()
        lose(MASTER_KEY)
        auditChecks(3)
        assertResponses(2)
        disarmWithANewPin()
        readEverything()
        auditChecks(30)
        assertResponses(2)
    }

    @Test
    fun `a key replaced again is answered once, also after a restart`() {
        for (disarmed in listOf(true, false)) for (alias in listOf(MASTER_KEY, MAC_KEY)) {
            val case = "$alias, disarmed in between: $disarmed"
            armed(60)
            lose(MAC_KEY)
            auditChecks(3)
            if (disarmed) disarmWithANewPin()
            auditChecks()
            lose(alias)
            auditChecks(3)
            assertResponses(if (disarmed) 2 else 1, case)
            restart()
            readEverything()
            assertFalse(case, watchdog.consumeStateTamperFlag())
        }
    }

    /** Fails every key read from the first read of the file after a key was replaced on, for [reads] reads of it. */
    private fun failingOnceReplaced(reads: Int): SharedPreferences {
        val disk = InMemorySharedPreferences()
        var left = reads
        keyUseFails = true
        return object : SharedPreferences by disk {
            override fun getAll(): MutableMap<String, *> {
                if (keyUseFails && KeystoreManager.keyReplaced.get()) {
                    keyUseFails = left-- > 0
                    FakeAndroidKeyStore.failKeyUse(keyUseFails)
                }
                return disk.all
            }
        }
    }

    private var keyUseFails = false

    @Test
    fun `a Keystore that fails while the loss is stored leads to one response`() {
        for (reads in listOf(2, Int.MAX_VALUE)) for (graceSeconds in listOf(60, 0)) {
            val case = "failing for $reads reads"
            armed(graceSeconds, failingOnceReplaced(reads))
            lose(MAC_KEY)
            auditChecks(3)
            assertResponses(1, case)
            assertTrue("$case: the loss was stored at once", KeystoreManager.keyReplaced.get())
            keyUseFails = false
            FakeAndroidKeyStore.failKeyUse(false)
            auditChecks()
            assertResponses(1, case)
            assertFalse(case, KeystoreManager.keyReplaced.get())
            assertNoOtherResponse(case, graceSeconds)
        }
    }

    @Test
    fun `a process that ends between the replacement and the stored loss still starts the response`() {
        armed(60)
        lose(MAC_KEY)
        KeystoreManager(creation = KeyCreation.REPLACE)
        KeystoreManager.keyReplaced.set(false)
        restart()
        auditChecks()
        assertResponses(1)
    }

    /** A countdown that runs when the key is lost. */
    private fun startedCountdown(): Long {
        armed(60)
        engine(watchdog).processSelfDefenseBreach("start a countdown")
        assertResponses(1)
        return watchdog.getWipeDeadline()
    }

    @Test
    fun `a running countdown keeps its deadline and ends in its wipe`() {
        for (alias in listOf(MASTER_KEY, MAC_KEY)) {
            val deadline = startedCountdown()
            lose(alias)
            auditChecks(4)
            assertResponses(1, alias)
            for (repository in listOf(watchdog, open())) {
                assertEquals(alias, SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
                assertEquals(alias, deadline, repository.getWipeDeadline())
            }
            elapsed += 60_000L
            engine(open()).executeWipeState(graceElapsed = true)
            assertResponses(2, "$alias: the wipe")
        }
    }

    @Test
    fun `a countdown whose deadline is lost with all keys is not forgotten`() {
        startedCountdown()
        lose(*keys.keys.toTypedArray())
        auditChecks(3)
        val reader = open()
        assertEquals(SecurityState.COUNTDOWN_WIPE, reader.getSecurityState())
        assertTrue(reader.getWipeRemainingMs() in 1L..60_000L)
    }

    @Test
    fun `a storage that refuses the write at the third check leads to one response`() {
        val disk = FailingCommits()
        armed(60, disk)
        lose(MAC_KEY)
        auditChecks(2)
        disk.failCommits = true
        auditChecks()
        assertResponses(1)
        disk.failCommits = false
        auditChecks()
        assertNoOtherResponse("refused write", 60)
    }

    /** Three failed checks replace the keys [aliases]; the Keystore fails while the loss is stored and answers again after that. */
    private fun loseWithoutStoringIt(vararg aliases: String) {
        lose(*aliases)
        auditChecks(3)
        endTheFailure()
    }

    /** The Keystore answers again; the loss it kept from being stored is still not stored. */
    private fun endTheFailure() {
        keyUseFails = false
        FakeAndroidKeyStore.failKeyUse(false)
        assertTrue("the loss was stored at once", KeystoreManager.keyReplaced.get())
    }

    /** The audit of the safety-net alarm: it opens its own repository. */
    private fun safetyNetCheck() {
        val own = open()
        val engine = engine(own)
        val selfDefense = object : SelfDefenseManager(context, dhizuku, engine, "x", own) {
            override fun performSelfDefenseAudit() = true
        }
        PostureAudit(context, own, dhizuku, engine, selfDefenseManager = selfDefense).executeCheck()
        drainProtectedWrites()
    }

    private fun breach() = BreachEvent(
        id = "breach", timestamp = 0L, violationType = ViolationType.USB_HOST_LINK,
        tier = ResponseTier.ALARM_STREAK, weight = 1
    )

    private val lostKeys = listOf(arrayOf(MASTER_KEY), arrayOf(MAC_KEY), arrayOf(MASTER_KEY, MAC_KEY))

    @Test
    fun `settings one repository had read are kept when another one stores the loss`() {
        for (tier in listOf(ResponseTier.INSTANT_WIPE, ResponseTier.ALARM_STREAK)) for (graceSeconds in listOf(60, 0)) for (aliases in lostKeys) {
            val case = "$tier, grace $graceSeconds, ${aliases.toList()}"
            armed(graceSeconds, failingOnceReplaced(Int.MAX_VALUE), tier)
            loseWithoutStoringIt(*aliases)
            val deadline = watchdog.getWipeDeadline()
            safetyNetCheck()
            assertFalse("$case: the loss is stored", KeystoreManager.keyReplaced.get())
            assertEquals(case, config(graceSeconds, tier), open().readConfig())
            if (tier == ResponseTier.ALARM_STREAK) {
                assertAlarmAndOnePoint(case)
            } else {
                auditChecks(2)
                assertResponses(1, case)
                assertEquals(case, if (graceSeconds > 0) SecurityState.COUNTDOWN_WIPE else SecurityState.WIPING, open().getSecurityState())
                assertEquals(case, deadline, open().getWipeDeadline())
            }
        }
    }

    @Test
    fun `a running countdown keeps its deadline when another repository stores the loss`() {
        for (tier in listOf(ResponseTier.INSTANT_WIPE, ResponseTier.ALARM_STREAK)) for (aliases in lostKeys) {
            val case = "$tier, ${aliases.toList()}"
            armed(60, failingOnceReplaced(Int.MAX_VALUE))
            engine(watchdog).processSelfDefenseBreach("start a countdown")
            val deadline = watchdog.getWipeDeadline()
            watchdog.saveConfig(config(60, tier), armedPinVerified = true)
            loseWithoutStoringIt(*aliases)
            safetyNetCheck()
            assertResponses(1, case)
            auditChecks(2)
            assertResponses(1, case)
            assertCountdownEndsInItsWipe(case, deadline)
        }
    }

    @Test
    fun `a breach before the loss is stored counts no point on a score that is not known there`() {
        for (graceSeconds in listOf(60, 0)) for (aliases in lostKeys) for (scored in listOf(true, false)) {
            val case = "grace $graceSeconds, ${aliases.toList()}, scored before: $scored"
            armed(graceSeconds, failingOnceReplaced(Int.MAX_VALUE), ResponseTier.ALARM_STREAK, scored)
            val score = if (scored) 1 else 0
            reopen()
            assertEquals(case, score, app.getStreak())
            auditChecks()
            loseWithoutStoringIt(*aliases)
            engine(open()).processBreach(breach())
            assertResponses(0, "$case: before the loss is stored")
            auditChecks()
            assertFalse("$case: the loss is stored", KeystoreManager.keyReplaced.get())
            assertResponses(0, case)
            assertEquals(case, score + 1, open().getStreak())
            // The next one counts again, and the one at the Threat Limit still starts the response.
            engine(open()).processBreach(breach())
            assertEquals(case, score + 2, open().getStreak())
            assertResponses(if (scored) 1 else 0, "$case: at the Threat Limit")
        }
    }

    @Test
    fun `a breach at the Threat Limit before the loss is stored is decided at the next check`() {
        for (graceSeconds in listOf(60, 0)) for (aliases in lostKeys) {
            val case = "grace $graceSeconds, ${aliases.toList()}"
            armedWithStreak(graceSeconds, failingOnceReplaced(Int.MAX_VALUE))
            app.setStreak(2)
            loseWithoutStoringIt(*aliases)
            engine(open()).processBreach(breach())
            assertResponses(0, "$case: before the loss is stored")
            auditChecks()
            assertResponses(1, case)
            assertEquals(case, if (graceSeconds > 0) SecurityState.COUNTDOWN_WIPE else SecurityState.WIPING, open().getSecurityState())
        }
    }

    @Test
    fun `a value deleted before the loss counts as deleted whichever repository stores the loss`() {
        for (graceSeconds in listOf(60, 0)) for (aliases in lostKeys) for (byTheWatchdog in listOf(true, false)) {
            val case = "grace $graceSeconds, ${aliases.toList()}, stored by the watchdog: $byTheWatchdog"
            armedWithStreak(graceSeconds, failingOnceReplaced(Int.MAX_VALUE))
            lose(*aliases)
            auditChecks(2)
            prefs.edit().remove("streak").commit()
            auditChecks()
            endTheFailure()
            if (byTheWatchdog) auditChecks() else safetyNetCheck()
            assertFalse("$case: the loss is stored", KeystoreManager.keyReplaced.get())
            assertResponses(1, case)
            assertEquals(case, AppConfig.MAX_WIPE_THRESHOLD + 1, open().getStreak())
            assertEquals(case, if (graceSeconds > 0) SecurityState.COUNTDOWN_WIPE else SecurityState.WIPING, open().getSecurityState())
        }
    }

    @Test
    fun `a countdown that is due before the loss is stored ends in its wipe`() {
        for (tier in listOf(ResponseTier.INSTANT_WIPE, ResponseTier.ALARM_STREAK)) for (aliases in lostKeys) {
            val case = "$tier, ${aliases.toList()}"
            armed(60, failingOnceReplaced(Int.MAX_VALUE))
            engine(watchdog).processSelfDefenseBreach("start a countdown")
            val deadline = watchdog.getWipeDeadline()
            watchdog.saveConfig(config(60, tier), armedPinVerified = true)
            loseWithoutStoringIt(*aliases)
            elapsed += 60_000L
            ThreatEngine.countdownUnread.set(false)
            GraceWipeReceiver(schedulerProvider = { scheduler }).executeIfDeadlineReached(context, open(), deadline, deadline)
            assertTrue("$case: the countdown is tried again", ThreatEngine.countdownUnread.get())
            auditChecks()
            assertResponses(2, "$case: the wipe")
            assertEquals(case, SecurityState.WIPING, open().getSecurityState())
        }
    }

    /** Armed with Alarm + Streak and a Threat Limit of 3: a tamper adds one point to the score of 1. */
    private fun armedWithStreak(graceSeconds: Int, storage: SharedPreferences = InMemorySharedPreferences()) =
        armed(graceSeconds, storage, ResponseTier.ALARM_STREAK)

    /** The alarm was raised for the loss and the score counts it; no countdown and no wipe, also later and after a restart. */
    private fun assertAlarmAndOnePoint(case: String) {
        for (restarted in listOf(false, true)) {
            if (restarted) restart()
            readEverything()
            auditChecks(30)
            assertResponses(0, "$case, restarted: $restarted")
            for (repository in listOf(watchdog, open())) {
                assertEquals(case, 2, repository.getStreak())
                assertEquals(case, SecurityState.ALARM_ACTIVE, repository.getSecurityState())
                assertEquals(case, ViolationType.DO_RESTRICTION_MISSING.scoringGroup.displayName, repository.getPendingAlarm()?.category)
            }
        }
    }

    @Test
    fun `with Alarm + Streak a score the app had read is kept and counts one point for the loss`() {
        val ways = mapOf<String, (String) -> Unit>("missing" to { keys.remove(it) }, "damaged" to { FakeAndroidKeyStore.damage(it) })
        for (graceSeconds in listOf(60, 0)) for (alias in listOf(MASTER_KEY, MAC_KEY)) for ((name, way) in ways) for (reader in listOf("watchdog", "app")) {
            val case = "$alias $name, grace $graceSeconds, read by the $reader"
            armedWithStreak(graceSeconds)
            restart()
            assertEquals(case, 1, (if (reader == "app") app else watchdog).getStreak())
            auditChecks()
            lose(alias, how = way)
            auditChecks(3)
            assertFalse("$case: the loss is stored", KeystoreManager.keyReplaced.get())
            assertAlarmAndOnePoint(case)
        }
    }

    @Test
    fun `with Alarm + Streak a restart right after the replacement finds the kept score`() {
        for (graceSeconds in listOf(60, 0)) {
            armedWithStreak(graceSeconds)
            lose(MAC_KEY)
            auditChecks(3)
            restart()
            assertEquals(2, open().getStreak())
            assertAlarmAndOnePoint("grace $graceSeconds")
        }
    }

    @Test
    fun `with Alarm + Streak a kept score is also stored when the first write fails`() {
        for (graceSeconds in listOf(60, 0)) {
            val disk = FailingCommits()
            armedWithStreak(graceSeconds, disk)
            lose(MAC_KEY)
            auditChecks(2)
            disk.failCommits = true
            auditChecks()
            assertResponses(0, "while the storage refuses writes")
            disk.failCommits = false
            auditChecks()
            assertAlarmAndOnePoint("refused write, grace $graceSeconds")

            armedWithStreak(graceSeconds, failingOnceReplaced(Int.MAX_VALUE))
            lose(MAC_KEY)
            auditChecks(3)
            assertResponses(0, "while the Keystore fails")
            keyUseFails = false
            FakeAndroidKeyStore.failKeyUse(false)
            auditChecks()
            assertAlarmAndOnePoint("failing Keystore, grace $graceSeconds")
        }
    }

    @Test
    fun `with Alarm + Streak a score the app had not read counts as the highest limit`() {
        for (graceSeconds in listOf(60, 0)) {
            armedWithStreak(graceSeconds)
            restart()
            auditChecks()
            lose(MAC_KEY)
            auditChecks(3)
            assertResponses(1, "grace $graceSeconds")
            assertEquals(AppConfig.MAX_WIPE_THRESHOLD + 1, open().getStreak())
        }
    }

    @Test
    fun `with Alarm + Streak a score changed after it was read counts as the highest limit`() {
        val changes = mapOf<String, (String) -> String>(
            "edited" to { "enc:" + it.removePrefix("enc:").reversed() },
            "an older value" to { before.getValue("streak") }
        )
        for (graceSeconds in listOf(60, 0)) for ((name, change) in changes) {
            armedWithStreak(graceSeconds)
            before = mapOf("streak" to prefs.getString("streak", null)!!)
            app.setStreak(1)
            assertEquals(1, app.getStreak())
            lose(MAC_KEY)
            auditChecks(2)
            prefs.edit().putString("streak", change(prefs.getString("streak", null)!!)).commit()
            auditChecks()
            assertResponses(1, "$name, grace $graceSeconds")
            assertEquals(name, AppConfig.MAX_WIPE_THRESHOLD + 1, open().getStreak())
        }
    }

    @Test
    fun `a running countdown goes on when the tier is Alarm + Streak by the time of the loss`() {
        for (alias in listOf(MASTER_KEY, MAC_KEY)) {
            val deadline = startedCountdown()
            watchdog.saveConfig(config(60, ResponseTier.ALARM_STREAK), armedPinVerified = true)
            assertEquals(1, app.getStreak())
            lose(alias)
            auditChecks(4)
            assertResponses(1, alias)
            for (repository in listOf(watchdog, open())) {
                assertEquals(alias, SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
                assertEquals(alias, deadline, repository.getWipeDeadline())
            }
        }
    }

    @Test
    fun `a running countdown goes on when a repository is opened while the loss is not stored yet`() {
        for (all in listOf(false, true)) {
            val case = "all keys: $all"
            armed(60, failingOnceReplaced(Int.MAX_VALUE))
            engine(watchdog).processSelfDefenseBreach("start a countdown")
            val deadline = watchdog.getWipeDeadline()
            watchdog.saveConfig(config(60, ResponseTier.ALARM_STREAK), armedPinVerified = true)
            assertEquals(case, 1, app.getStreak())
            assertEquals(case, 60, app.readConfig()?.graceWindowSeconds)
            lose(*(if (all) keys.keys.toTypedArray() else arrayOf(MAC_KEY)))
            auditChecks(3)
            assertTrue("$case: the loss was stored at once", KeystoreManager.keyReplaced.get())
            keyUseFails = false
            FakeAndroidKeyStore.failKeyUse(false)
            // A screen or a receiver: it reads the old state under the new key, as alarm active.
            assertEquals(case, SecurityState.ALARM_ACTIVE, open().getSecurityState())
            // Another repository than the one that stored the countdown stores the loss.
            watchdog = app
            auditChecks(2)
            assertCountdownEndsInItsWipe(case, deadline.takeIf { !all })
        }
    }

    @Test
    fun `a running countdown goes on when a repository is opened during the replacement`() {
        for (all in listOf(false, true)) {
            val case = "all keys: $all"
            var opened: Thread? = null
            var flowAtOpen: SecurityState? = null
            val memory = InMemorySharedPreferences()
            // The lost values are looked up once the key is replaced: a screen opens its repository then.
            armed(60, object : SharedPreferences by memory {
                override fun getAll(): MutableMap<String, *> {
                    if (KeystoreManager.keyReplaced.get() && opened == null) {
                        val screen = thread { open() }.also { opened = it }
                        // It gets as far as it can while the replacement holds the store's lock.
                        val end = System.nanoTime() + 10_000_000_000L
                        while (screen.isAlive && screen.state != Thread.State.BLOCKED && System.nanoTime() < end) Thread.sleep(5)
                        flowAtOpen = EnforcementStateStore.securityStateFlow.value
                    }
                    return memory.all
                }
            })
            engine(watchdog).processSelfDefenseBreach("start a countdown")
            val deadline = watchdog.getWipeDeadline()
            watchdog.saveConfig(config(60, ResponseTier.ALARM_STREAK), armedPinVerified = true)
            assertEquals(case, 1, app.getStreak())
            lose(*(if (all) keys.keys.toTypedArray() else arrayOf(MAC_KEY)))
            auditChecks(3)
            assertTrue("$case: no repository was opened", opened != null)
            opened?.join()
            // The state it could not read is not shown: the countdown still is.
            assertEquals(case, SecurityState.COUNTDOWN_WIPE, flowAtOpen)
            assertCountdownEndsInItsWipe(case, deadline.takeIf { !all })
        }
    }

    @Test
    fun `a running countdown goes on when the state is read after its key was replaced and before that is marked`() {
        startedCountdown()
        watchdog.saveConfig(config(60, ResponseTier.ALARM_STREAK), armedPinVerified = true)
        assertEquals(1, app.getStreak())
        // With all keys, the record of the deadline outside the file is gone too.
        lose(*keys.keys.toTypedArray())
        KeystoreManager(creation = KeyCreation.REPLACE)
        KeystoreManager.keyReplaced.set(false)
        // Not yet marked, the old value fails its check: alarm active is published.
        assertEquals(SecurityState.ALARM_ACTIVE, open().getSecurityState())
        assertEquals(SecurityState.ALARM_ACTIVE, EnforcementStateStore.securityStateFlow.value)
        KeystoreManager.keyReplaced.set(true)
        auditChecks(3)
        assertCountdownEndsInItsWipe("read before the replacement was marked", deadline = null)
    }

    @Test
    fun `a countdown that is recorded only outside the file goes on after the loss`() {
        val disk = FailingCommits()
        armed(60, disk)
        disk.failCommits = true
        engine(watchdog).processSelfDefenseBreach("start a countdown")
        val deadline = watchdog.getWipeDeadline()
        restart()
        (prefs as FailingCommits).failCommits = false
        assertEquals(SecurityState.ARMED_COMPLIANT, watchdog.getSecurityState())
        watchdog.saveConfig(config(60, ResponseTier.ALARM_STREAK), armedPinVerified = true)
        assertEquals(1, watchdog.getStreak())
        lose(MAC_KEY)
        auditChecks(3)
        assertCountdownEndsInItsWipe("recorded only outside the file", deadline)
    }

    /** [deadline]: the one it keeps; null when it has a new grace window. */
    private fun assertCountdownEndsInItsWipe(case: String, deadline: Long?) {
        for (repository in listOf(watchdog, open())) {
            assertEquals(case, SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
            if (deadline != null) assertEquals(case, deadline, repository.getWipeDeadline())
        }
        val before = responses
        elapsed += 60_000L
        engine(open()).executeWipeState(graceElapsed = true)
        assertResponses(before + 1, "$case: the wipe")
    }

    @Test
    fun `a kept score is known again after the loss is stored, so a second loss keeps it too`() {
        armed(60)
        lose(MAC_KEY)
        auditChecks(3)
        assertResponses(1)
        disarmWithANewPin()
        app.saveConfig(config(60, ResponseTier.ALARM_STREAK), armedPinVerified = true)
        auditChecks()
        lose(MASTER_KEY)
        auditChecks(3)
        assertResponses(1, "after the second loss")
        assertEquals(2, open().getStreak())
    }

    @Test
    fun `each loss adds its point also when one was counted that day, and later checks add none`() {
        armedWithStreak(60)
        for (loss in 1..2) {
            lose(MAC_KEY)
            auditChecks(3)
            assertEquals("loss $loss", loss + 1, open().getStreak())
            auditChecks(30)
            assertEquals("5 minutes after loss $loss", loss + 1, open().getStreak())
        }
        assertResponses(1, "at the Threat Limit")
    }

    @Test
    fun `a cleared score that could not be stored is not kept as the stored one`() {
        armedWithStreak(60)
        // Only a repository opened now meets the failure: the others hold their keys.
        FakeAndroidKeyStore.failKeyUse(true)
        open().setStreak(0)
        FakeAndroidKeyStore.failKeyUse(false)
        lose(MAC_KEY)
        auditChecks(3)
        assertResponses(0)
        assertEquals(2, open().getStreak())
    }

    private companion object {
        const val MASTER_KEY = "AirgateMasterKey"
        const val MAC_KEY = "AirgateHmacKey"
        val TYPE = ViolationType.BLUETOOTH_ACTIVITY
    }
}
