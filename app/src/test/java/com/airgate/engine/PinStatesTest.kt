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
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.StoredPin
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.service.PostureAudit
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import com.airgate.ui.components.AuthPinSubmitDecision
import com.airgate.ui.components.decideAuthPinSubmit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/**
 * What the Armed PIN reads as, and how often the tamper response starts, for each
 * state of the PIN key and the PIN record: a key that is back makes the PIN usable
 * again, a PIN set without the old one is answered, and one loss starts one response.
 * See also [LostPinDisarmTest] and [com.airgate.ui.screens.PinKeyBackTest].
 */
@RunWith(AndroidJUnit4::class)
class PinStatesTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val keys get() = FakeAndroidKeyStore.Registry.keys
    private var prefs: SharedPreferences = InMemorySharedPreferences()
    private var elapsed = 5_000L

    /** Countdowns started and, with no grace, wipes requested. */
    private var responses = 0

    /** Runs right after a response, before the check goes on. */
    private var onResponse: () -> Unit = {}

    /** The watchdog and the app each open their own repository. */
    private lateinit var watchdog: SecurityStateRepository
    private lateinit var app: SecurityStateRepository

    private val dhizuku = DhizukuManager(context, object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { responses++; onResponse(); return true }
    })

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() { responses++; onResponse() }
        override fun launchWipeFailure() {}
    }

    private val scheduler = object : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    /** Set before [armed] by the tests in which single stored values cannot be read; the PIN key stays in the Keystore. */
    private var crypto: FailingReadsCrypto? = null

    private fun open() = SecurityStateRepository(prefs, crypto, elapsedRealtimeProvider = { elapsed })

    private fun engine(repository: SecurityStateRepository) =
        ThreatEngine(context, repository, dhizuku, alarmNotifier = notifier, graceWipeScheduler = scheduler)

    /** An armed, live phone with [OLD_PIN]. */
    private fun armed(graceSeconds: Int = 60, tamperTier: ResponseTier = ResponseTier.INSTANT_WIPE) {
        keys[PIN_KEY] = KEY
        watchdog = open()
        assertTrue(watchdog.savePin(OLD_HASH, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        val config = AppConfig(
            isEnabled = true, dryRunMode = false, graceWindowSeconds = graceSeconds, selfTamperTier = tamperTier,
            wipeThreshold = 1
        )
        assertEquals(config, watchdog.saveConfig(config, armedPinVerified = true))
        watchdog.setSecurityState(SecurityState.ARMED_COMPLIANT)
        drainProtectedWrites()
        app = open()
    }

    private fun auditChecks(times: Int = 1) = repeat(times) {
        elapsed += 10_000L
        PostureAudit(context, watchdog, dhizuku, engine(watchdog), expectedSignatureHash = "x").checkTamperOnly()
        drainProtectedWrites()
    }

    private fun restart() {
        prefs = prefs.afterRestart()
        clearLatches()
        watchdog = open()
        app = open()
    }

    private fun keyGone() { keys.remove(PIN_KEY) }
    private fun keyBack() { keys[PIN_KEY] = KEY }
    private fun damageRecord() { prefs.edit().putString("pin_record", "enc:damaged").commit() }

    /** As the PIN screens do it. */
    private fun setNewPin(verified: Boolean = false) {
        PinManager.ensurePinKey(app::releasePinKey)
        val hash = ByteArray(32) { 1 }
        assertTrue(app.savePin(hash, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM, verified))
    }

    private fun assertLost() = assertEquals(StoredPin.Lost, app.readPin())

    private fun assertOldPinWorks() =
        assertEquals(AuthPinSubmitDecision.Unlock, decideAuthPinSubmit(app, PinManager()::checkPin, OLD_PIN))

    private fun assertResponses(expected: Int) = assertEquals("responses", expected, responses)

    private fun disarm() = assertTrue(engine(app).cancelPendingWipe())

    /** After a disarm, 5 minutes of audit checks leave [expected] responses in all. */
    private fun assertResponsesAfterDisarm(expected: Int) {
        disarm()
        auditChecks(30)
        assertResponses(expected)
    }

    // --- The PIN key and the record are there ---

    @Test
    fun `a PIN whose key is there starts nothing`() {
        armed()
        auditChecks(3)
        assertOldPinWorks()
        assertResponses(0)
    }

    @Test
    fun `a PIN set without the old one starts one response`() {
        armed()
        setNewPin()
        auditChecks()
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a PIN set without the old one is answered after a restart, once`() {
        armed()
        setNewPin()
        restart()
        auditChecks()
        assertResponses(1)
        disarm()
        restart()
        auditChecks(3)
        assertResponses(1)
    }

    @Test
    fun `a change with the current PIN keeps an unanswered PIN unanswered`() {
        armed()
        setNewPin()
        setNewPin(verified = true)
        restart()
        auditChecks()
        assertResponses(1)
    }

    @Test
    fun `an audit check during the save of a PIN answers the save once`() {
        armed()
        var check: Thread? = null
        val stored = prefs
        prefs = object : SharedPreferences by stored {
            override fun edit(): SharedPreferences.Editor {
                val editor = stored.edit()
                return object : SharedPreferences.Editor by editor {
                    // The record is stored, and savePin has not returned yet.
                    override fun commit() = editor.commit().also {
                        if (check == null) check = thread { auditChecks() }.also { it.join(1_000) }
                    }
                }
            }
        }
        app = open()
        setNewPin()
        check!!.join()
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    // --- The save of a new PIN is refused ---

    /** As the PIN screens do it, with the storage refusing the record of the new PIN: "Could not save PIN". */
    private fun refusedNewPin(verified: Boolean = false, hash: ByteArray = ByteArray(32) { 3 }) {
        PinManager.ensurePinKey(app::releasePinKey)
        val disk = prefs as FailingCommits
        disk.failCommits = true
        assertFalse(app.savePin(hash, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM, verified))
        disk.failCommits = false
    }

    /** One answered loss, a first save refused by [refuse], a second one stored, a disarm: nothing follows. */
    private fun refusedSaveAfterALoss(lose: () -> Unit, refuse: () -> Unit) {
        for (graceSeconds in listOf(60, 0)) {
            keyStoreRule.reset()
            clearLatches()
            prefs = FailingCommits()
            responses = 0
            armed(graceSeconds)
            lose()
            auditChecks()
            assertResponses(1)
            refuse()
            setNewPin()
            assertResponsesAfterDisarm(1)
            assertTrue(app.isPinUsable())
        }
    }

    @Test
    fun `a refused save of a new PIN after a missing key starts no second response`() =
        refusedSaveAfterALoss(::keyGone) { refusedNewPin() }

    @Test
    fun `a refused save of a new PIN after a damaged record starts no second response`() =
        refusedSaveAfterALoss(::damageRecord) { refusedNewPin() }

    @Test
    fun `a storage that refuses every write of the first save starts no second response`() =
        refusedSaveAfterALoss(::keyGone) {
            val disk = prefs as FailingCommits
            disk.failCommits = true
            // As on the PIN screens: without a PIN key there is no hash to save.
            if (runCatching { PinManager.ensurePinKey(app::releasePinKey) }.isSuccess) refusedNewPin()
            disk.failCommits = false
        }

    @Test
    fun `a refused save does not hide a loss no audit check saw`() {
        for (lose in listOf(::keyGone, ::damageRecord)) {
            keyStoreRule.reset()
            clearLatches()
            prefs = FailingCommits()
            responses = 0
            armed()
            lose()
            assertLost()
            refusedNewPin()
            assertLost()
            setNewPin()
            restart()
            auditChecks()
            assertResponses(1)
            assertResponsesAfterDisarm(1)
        }
    }

    @Test
    fun `a refused save puts the write generation back, so the next repository latches no tamper`() {
        prefs = FailingCommits()
        armed()
        val generation = prefs.getString("protected_state_generation", null)
        refusedNewPin()
        assertEquals("the write generation is put back", generation, prefs.getString("protected_state_generation", null))

        app = open()
        assertFalse("latched", app.consumeStateTamperFlag())
        assertOldPinWorks()
        auditChecks(3)
        assertResponses(0)
    }

    @Test
    fun `a refused save of the first PIN leaves no PIN and starts no response`() {
        prefs = FailingCommits()
        watchdog = open()
        app = open()
        refusedNewPin()
        assertEquals(StoredPin.NotSet, app.readPin())
        assertFalse(app.isPinSet())
        setNewPin()
        assertFalse("latched", app.consumeStateTamperFlag())
        auditChecks(3)
        assertResponses(0)
        assertEquals(SecurityState.ARMED_COMPLIANT, app.getSecurityState())
    }

    @Test
    fun `a refused change of the PIN keeps the old PIN, also after the next write and a restart`() {
        prefs = FailingCommits()
        armed()
        val hash = PinManager().hashPin(NEW_PIN, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        refusedNewPin(verified = true, hash)
        repeat(2) {
            assertNotEquals(AuthPinSubmitDecision.Unlock, decideAuthPinSubmit(app, PinManager()::checkPin, NEW_PIN))
            assertOldPinWorks()
            restart()
        }
        auditChecks(3)
        assertResponses(0)
    }

    @Test
    fun `a PIN set without the old one after a refused save starts one response`() {
        prefs = FailingCommits()
        armed()
        refusedNewPin()
        assertOldPinWorks()
        auditChecks()
        assertResponses(0)
        setNewPin()
        auditChecks()
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    // --- The PIN key is missing, then back ---

    @Test
    fun `a key back before any read is no loss`() {
        armed()
        keyGone()
        keyBack()
        auditChecks()
        assertOldPinWorks()
        assertResponses(0)
    }

    @Test
    fun `a loss only the screen read starts one response`() {
        armed()
        keyGone()
        assertLost()
        keyBack()
        auditChecks()
        assertResponses(1)
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    private fun keyBackAfterOneCheck(graceSeconds: Int) {
        armed(graceSeconds)
        keyGone()
        auditChecks()
        assertLost()
        keyBack()
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
        assertOldPinWorks()
    }

    @Test
    fun `a key back after one check, disarmed with the old PIN, 60 seconds of grace`() = keyBackAfterOneCheck(60)

    @Test
    fun `a key back after one check, disarmed with the old PIN, no grace`() = keyBackAfterOneCheck(0)

    @Test
    fun `a key back after a restart`() {
        armed()
        keyGone()
        auditChecks()
        restart()
        assertLost()
        keyBack()
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a new PIN from a screen opened while the key was missing latches tamper`() {
        armed()
        keyGone()
        auditChecks()
        assertLost()
        keyBack()
        setNewPin()
        assertTrue("latched", ProtectedPrefsStore.consumeProcessTamperFlag())
        // The PIN set without the old one is a cause of its own.
        assertResponsesAfterDisarm(2)
    }

    /** One loss answered and over, disarmed with the old PIN; then the key is missing again. */
    private fun secondLoss() {
        armed()
        keyGone()
        auditChecks()
        keyBack()
        assertOldPinWorks()
        disarm()
        keyGone()
    }

    @Test
    fun `a second loss after a disarm starts its own response`() {
        secondLoss()
        auditChecks()
        assertLost()
        assertResponses(2)
    }

    @Test
    fun `a new PIN before the next check does not hide a second loss`() {
        secondLoss()
        assertLost()
        setNewPin()
        auditChecks()
        assertResponses(2)
    }

    @Test
    fun `a second loss is answered after a new PIN and a restart`() {
        secondLoss()
        assertLost()
        setNewPin()
        restart()
        auditChecks()
        assertResponses(2)
    }

    @Test
    fun `a PIN given up for a new one stays lost when its key is back`() {
        armed()
        keyGone()
        auditChecks()
        assertTrue(app.releasePinKey())
        keyBack()
        assertLost()
        auditChecks()
        assertResponses(1)
    }

    // --- The PIN key is missing for good ---

    @Test
    fun `a loss is answered after a new PIN and a restart`() {
        armed()
        keyGone()
        assertLost()
        setNewPin()
        restart()
        auditChecks()
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a loss before a restart starts one response`() {
        armed()
        keyGone()
        restart()
        auditChecks()
        assertLost()
        setNewPin()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a loss the screen read before the check starts one response`() {
        armed()
        keyGone()
        assertLost()
        auditChecks()
        assertLost()
        setNewPin()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a PIN set while an audit check reads the loss is answered once`() {
        armed()
        var set = false
        watchdog = SecurityStateRepository(
            prefs,
            pinKeyAvailable = {
                PinManager.pinKeyExists().also { exists -> if (!exists && !set) { set = true; setNewPin() } }
            },
            elapsedRealtimeProvider = { elapsed }
        )
        keyGone()
        auditChecks()
        assertTrue("set during the check", set)
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    // --- The PIN key is damaged ---

    @Test
    fun `a damaged key that reads again before the third check`() {
        armed()
        FakeAndroidKeyStore.damage(PIN_KEY)
        assertEquals(StoredPin.CouldNotCheck, app.readPin())
        auditChecks(2)
        FakeAndroidKeyStore.repair(PIN_KEY)
        auditChecks()
        assertOldPinWorks()
        assertResponses(0)
    }

    @Test
    fun `a damaged key that reads again after the third check`() {
        armed()
        FakeAndroidKeyStore.damage(PIN_KEY)
        auditChecks(3)
        assertLost()
        assertSame("kept until a new PIN is set", KEY, keys[PIN_KEY])
        FakeAndroidKeyStore.repair(PIN_KEY)
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `one failed read of the PIN key after the proof keeps the key`() {
        armed()
        FakeAndroidKeyStore.failLookups()
        auditChecks(2)
        FakeAndroidKeyStore.failLookups(false)
        FakeAndroidKeyStore.damage(PIN_KEY)
        auditChecks()
        FakeAndroidKeyStore.repair(PIN_KEY)
        assertSame(KEY, keys[PIN_KEY])
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    // --- The record is damaged ---

    @Test
    fun `a new PIN before the first check does not hide a damaged record`() {
        armed()
        damageRecord()
        assertLost()
        setNewPin()
        auditChecks()
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a damaged record is answered after a new PIN and a restart`() {
        armed()
        damageRecord()
        assertLost()
        setNewPin()
        restart()
        auditChecks()
        assertResponses(1)
    }

    // --- The response cannot be decided at the check ---

    /** One audit check that cannot read [value], which its response depends on. */
    private fun undecidedCheck(value: String = "security_state") {
        val before = responses
        crypto!!.failMacFor += value
        watchdog = open()
        auditChecks()
        crypto!!.failMacFor.clear()
        assertResponses(before)
    }

    /** [cause], one check that could not decide, [then] and a restart: the next check answers the cause, once. */
    private fun undecidedThenRestart(cause: () -> Unit, then: () -> Unit = {}) {
        for (graceSeconds in listOf(60, 0)) {
            keyStoreRule.reset()
            clearLatches()
            prefs = InMemorySharedPreferences()
            responses = 0
            crypto = FailingReadsCrypto()
            armed(graceSeconds)
            cause()
            undecidedCheck()
            then()
            restart()
            auditChecks()
            assertResponses(1)
            restart()
            assertResponsesAfterDisarm(1)
        }
    }

    @Test
    fun `a PIN set without the old one stays unanswered while undecided, also after a restart`() =
        undecidedThenRestart(cause = { setNewPin() })

    @Test
    fun `a loss stays unanswered while undecided, also after a new PIN and a restart`() =
        undecidedThenRestart(cause = ::keyGone, then = { setNewPin() })

    @Test
    fun `a loss stays unanswered while undecided, also after the key is back and a restart`() =
        undecidedThenRestart(cause = ::keyGone, then = ::keyBack)

    @Test
    fun `a damaged record stays unanswered while undecided, also after a new PIN and a restart`() =
        undecidedThenRestart(cause = ::damageRecord, then = { setNewPin() })

    @Test
    fun `several checks that cannot decide leave one response`() {
        crypto = FailingReadsCrypto()
        armed()
        keyGone()
        repeat(2) { undecidedCheck() }
        restart()
        undecidedCheck()
        assertLost()
        setNewPin()
        auditChecks()
        assertResponses(1)
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a damaged key stays unanswered while undecided, also after a repair and a restart`() {
        crypto = FailingReadsCrypto()
        armed(tamperTier = ResponseTier.ALARM_STREAK)
        FakeAndroidKeyStore.damage(PIN_KEY)
        auditChecks(2)
        undecidedCheck("streak")
        FakeAndroidKeyStore.repair(PIN_KEY)
        restart()
        auditChecks()
        assertResponses(1)
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a damaged key stays unanswered while undecided, and one response answers it`() {
        crypto = FailingReadsCrypto()
        armed(tamperTier = ResponseTier.ALARM_STREAK)
        FakeAndroidKeyStore.damage(PIN_KEY)
        auditChecks(2)
        undecidedCheck("streak")
        restart()
        assertLost()
        auditChecks()
        assertResponses(1)
        setNewPin()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `an answered loss stays answered after a check that could not decide`() {
        crypto = FailingReadsCrypto()
        armed()
        keyGone()
        auditChecks()
        undecidedCheck()
        setNewPin()
        restart()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a Keystore that fails right after a decided response keeps the loss marked`() {
        crypto = FailingReadsCrypto()
        armed()
        keyGone()
        onResponse = { crypto!!.failMacOnceFor += "pin_record" }
        auditChecks()
        assertResponses(1)
        assertLost()
        assertFalse("latched", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a Keystore that fails while a response is answered stores no PIN where none is set`() {
        crypto = FailingReadsCrypto()
        watchdog = open()
        watchdog.setSecurityState(SecurityState.ARMED_COMPLIANT)
        drainProtectedWrites()
        crypto!!.failMacOnceFor += "protected_key_manifest"
        watchdog.answerTamper()
        drainProtectedWrites()
        assertTrue("the read did not fail", crypto!!.failMacOnceFor.isEmpty())
        assertEquals(StoredPin.NotSet, watchdog.readPin())
    }

    // --- The Keystore does not answer ---

    @Test
    fun `the old PIN works once the Keystore answers again`() {
        armed()
        FakeAndroidKeyStore.failLookups()
        auditChecks(3)
        assertEquals(StoredPin.CouldNotCheck, app.readPin())
        FakeAndroidKeyStore.failLookups(false)
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    @Test
    fun `a missing key, then a Keystore that does not answer, then the key is back`() {
        armed()
        keyGone()
        auditChecks()
        FakeAndroidKeyStore.failLookups()
        auditChecks(3)
        assertEquals(StoredPin.CouldNotCheck, app.readPin())
        FakeAndroidKeyStore.failLookups(false)
        keyBack()
        assertOldPinWorks()
        assertResponsesAfterDisarm(1)
    }

    private fun backBeforeTheThirdCheck(alias: String) {
        armed()
        val key = keys.remove(alias)!!
        restart()
        auditChecks()
        assertEquals(StoredPin.CouldNotCheck, app.readPin())
        keys[alias] = key
        auditChecks()
        assertOldPinWorks()
        assertResponses(0)
    }

    @Test
    fun `a settings key back before the third check`() = backBeforeTheThirdCheck("AirgateMasterKey")

    @Test
    fun `a MAC key back before the third check`() = backBeforeTheThirdCheck("AirgateHmacKey")

    private companion object {
        const val PIN_KEY = "AirgatePinKey"
        const val OLD_PIN = "135790"
        const val NEW_PIN = "246810"
        val KEY = SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256")
        val SALT = ByteArray(16) { 2 }

        /** Computed once, with [KEY] in the Keystore: it takes about a second. */
        val OLD_HASH by lazy { PinManager().hashPin(OLD_PIN, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM) }
    }
}
