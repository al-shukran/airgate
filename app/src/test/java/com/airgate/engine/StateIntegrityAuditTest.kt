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
import android.content.ContextWrapper
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.service.PostureAudit
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.Base64
import java.util.UUID

/**
 * The audit and the wipe path tell a Keystore failure from a change to the
 * stored state, keep a countdown that a failed write could lose, notice a PIN
 * key lost before a re-provision, and report alarm access revoked while armed.
 */
class StateIntegrityAuditTest {

    /** Keystore markers held outside the file, plus Keystore failures on demand. */
    private class Crypto(private val d: PrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto {
        var failHmac = 0
        var failEncrypt = 0
        var failDecrypt = 0
        /** Pref keys whose encryption fails (the key is the associated data). */
        val failEncryptFor = mutableSetOf<String>()
        private var anchored = false
        private var gen: Long? = null
        private var live = false
        private var deadline: Long? = null
        private var deadlineLive: Boolean? = null
        private var floor: Long? = null
        private var tamperPending = false
        private fun boom(): Nothing = throw java.security.ProviderException("Keystore operation failed")
        override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
            if (String(aad, Charsets.UTF_8) in failEncryptFor) boom()
            if (failEncrypt > 0) { failEncrypt--; boom() }
            return d.encrypt(data, aad)
        }
        override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
            if (failDecrypt > 0) { failDecrypt--; boom() }
            return d.decrypt(ciphertext, iv, aad)
        }
        override fun hmac(data: ByteArray): ByteArray {
            if (failHmac > 0) { failHmac--; boom() }
            return d.hmac(data)
        }
        override fun isStateAnchored() = anchored
        override fun anchorState() { anchored = true }
        override fun stateGeneration() = gen
        override fun recordStateGeneration(generation: Long) { gen = maxOf(gen ?: 0L, generation) }
        override fun isLiveArmed() = live
        override fun recordLiveArmed(live: Boolean) { this.live = live }
        override fun wipeDeadline() = deadline
        override fun wipeDeadlineLive() = deadlineLive
        override fun recordWipeDeadline(deadline: Long, live: Boolean?) {
            this.deadline = if (deadline > 0L) deadline else null
            this.deadlineLive = if (deadline > 0L) live else null
        }
        override fun clockFloor() = floor
        override fun recordClockFloor(floor: Long) { this.floor = maxOf(this.floor ?: 0L, floor) }
        override fun isTamperPending() = tamperPending
        override fun recordTamperPending() { tamperPending = true }
        override fun answerTamperPending() { tamperPending = false }
    }

    private class Binder : DhizukuBinderWrapper {
        var wipes = 0
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }

    private class Ctx(private val dir: File) : ContextWrapper(null) {
        override fun getPackageName() = "com.airgate"
        override fun getFilesDir() = dir
        override fun getSystemService(name: String): Any? = null
    }

    private class Notifier(c: android.content.Context) : AlarmNotifier(c) {
        val launched = mutableListOf<BreachEvent>()
        override fun launch(event: BreachEvent) { launched += event }
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private class Sched : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        val delays = mutableListOf<Long>()
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig): WipeScheduleResult {
            delays += config.graceWindowSeconds * 1000L
            return WipeScheduleResult.EXACT_SCHEDULED
        }
        override fun scheduleDelay(delayMs: Long): WipeScheduleResult {
            delays += delayMs
            return WipeScheduleResult.EXACT_SCHEDULED
        }
        override fun cancel() {}
    }

    private var now = 5_000L
    private var prefs = InMemorySharedPreferences()
    private val crypto = Crypto()
    private val binder = Binder()
    private var keyPresent = true
    private var notificationsAllowed = true
    private lateinit var ctx: Ctx
    private lateinit var notifier: Notifier

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        ctx = Ctx(File(System.getProperty("java.io.tmpdir"), "ag_state_" + UUID.randomUUID()).apply { mkdirs() })
        notifier = Notifier(ctx)
    }

    private fun open() = SecurityStateRepository(
        prefs,
        crypto,
        notificationsAllowedProvider = { notificationsAllowed },
        pinKeyAvailable = { keyPresent },
        elapsedRealtimeProvider = { now }
    )

    private fun engineFor(repo: SecurityStateRepository, sched: Sched = Sched()) =
        ThreatEngine(ctx, repo, DhizukuManager(ctx, binder), customWindowMs = 0L, alarmNotifier = notifier, graceWipeScheduler = sched)

    private fun auditFor(repo: SecurityStateRepository, engine: ThreatEngine = engineFor(repo)) =
        PostureAudit(ctx, repo, DhizukuManager(ctx, binder), engine, expectedSignatureHash = "x")

    private fun provision(config: AppConfig, algorithm: String = PinManager.DEFAULT_ALGORITHM) {
        val repo = open()
        assertTrue(repo.savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, algorithm))
        repo.saveConfig(config, armedPinVerified = true)
        repo.setSecurityState(SecurityState.ARMED_COMPLIANT)
        assertFalse("provisioning latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    /** A restart: the in-memory latch is gone and every object is new. */
    private fun restart(): SecurityStateRepository {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        prefs = prefs.afterRestart()
        return open()
    }

    private val liveNoGrace = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 0)
    private val liveGrace = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60)

    // --- A Keystore failure is not tampering (AG-53-01) ---

    @Test
    fun oneKeystoreErrorAtOpen_startsNoTamperResponse() {
        provision(liveNoGrace)
        crypto.failHmac = 1
        val repo = open()
        assertEquals(0, crypto.failHmac)

        assertFalse(auditFor(repo).checkTamperOnly())
        assertEquals(0, binder.wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, repo.getSecurityState())
    }

    @Test
    fun oneKeystoreErrorOnARoutineWrite_startsNoTamperResponse() {
        provision(liveNoGrace)
        val repo = open()
        val audit = auditFor(repo)
        assertFalse(audit.checkTamperOnly())
        crypto.failEncrypt = 1
        repo.setStreak(0)
        assertEquals(0, crypto.failEncrypt)

        assertFalse(audit.checkTamperOnly())
        assertEquals(0, binder.wipes)
    }

    @Test
    fun oneKeystoreErrorWhilePaused_neverWipes() {
        provision(liveNoGrace.copy(isEnabled = false))
        crypto.failDecrypt = 1
        val repo = open()

        assertFalse(auditFor(repo).checkTamperOnly())
        assertEquals(0, binder.wipes)
    }

    @Test
    fun aKeystoreThatKeepsFailing_startsTheTamperResponseOnTheThirdTick() {
        provision(liveNoGrace)
        val repo = open()
        val audit = auditFor(repo)
        crypto.failHmac = Int.MAX_VALUE

        assertFalse(audit.checkTamperOnly())
        assertFalse(audit.checkTamperOnly())
        assertEquals(0, binder.wipes)
        assertTrue(audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun aTickWithoutKeystoreErrors_resetsTheCount() {
        provision(liveNoGrace)
        val repo = open()
        val audit = auditFor(repo)
        crypto.failHmac = Int.MAX_VALUE
        assertFalse(audit.checkTamperOnly())
        assertFalse(audit.checkTamperOnly())
        crypto.failHmac = 0
        assertFalse(audit.checkTamperOnly())
        crypto.failHmac = Int.MAX_VALUE
        assertFalse(audit.checkTamperOnly())
        assertFalse(audit.checkTamperOnly())

        assertEquals(0, binder.wipes)
    }

    @Test
    fun aChangedValue_stillStartsTheTamperResponseAtOnce() {
        provision(liveNoGrace)
        val repo = open()
        val raw = prefs.getString("security_state", null)!!
        val parts = raw.split(":")
        val mac = Base64.getDecoder().decode(parts.last()).apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        val changed = (parts.dropLast(1) + Base64.getEncoder().encodeToString(mac)).joinToString(":")
        prefs.edit().putString("security_state", changed).commit()

        repo.getSecurityState()
        assertTrue(auditFor(repo).checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun aReplacedEncryptionKey_isTamperNotAKeystoreError() {
        val writer = ProtectedPrefsStore(prefs, JvmPrefsCrypto("a"))
        assertTrue(writer.protectedPutString("k", "v"))
        ProtectedPrefsStore.consumeProcessTamperFlag()
        // The MAC key is the same, so the MAC verifies; the encryption key is not.
        val replaced = object : PrefsCrypto by JvmPrefsCrypto("a") {
            override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray) =
                JvmPrefsCrypto("b").decrypt(ciphertext, iv, aad)
        }

        assertNull(ProtectedPrefsStore(prefs, replaced).readProtectedValueOrNull("k"))
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun aTamperFoundByAStoredValueRead_survivesARestartAndAWriteThatReplacesTheEvidence() {
        provision(liveNoGrace)
        val repo = open()
        repo.setStreak(2)
        val raw = prefs.getString("streak", null)!!
        val parts = raw.removePrefix("enc:").split(":")
        val mac = Base64.getDecoder().decode(parts.last()).apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        prefs.edit()
            .putString("streak", (parts.dropLast(1) + Base64.getEncoder().encodeToString(mac)).joinToString(":"))
            .commit()

        assertEquals(AppConfig.MAX_WIPE_THRESHOLD, repo.getStreak())

        // A later write replaces the damaged value, then the process ends before an audit check.
        repo.setStreak(1)
        assertEquals(1, repo.getStreak())
        ProtectedPrefsStore.consumeProcessTamperFlag()
        prefs = prefs.afterRestart()

        val audit = auditFor(open())
        assertTrue("the tamper response must still run", audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
        assertFalse("one response for the tamper", audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    // --- A countdown a failed write could lose (AG-53-02) ---

    /** As an earlier version stored it when the write of the deadline failed; now both are stored in one write. */
    private fun leaveACountdownWithoutItsDeadline(repo: SecurityStateRepository) {
        repo.setCountdownLive(true)
        assertTrue(repo.setSecurityState(SecurityState.COUNTDOWN_WIPE))
        assertEquals(0L, repo.getWipeDeadline())
    }

    @Test
    fun aCountdownWhoseDeadlineWasNotStored_startsAgainAfterARestart() {
        provision(liveGrace)
        leaveACountdownWithoutItsDeadline(open())

        now += 10_000L
        val after = restart()
        val sched = Sched()
        engineFor(after, sched).reconcilePendingWipe()

        assertEquals("a full grace window is armed again", listOf(60_000L), sched.delays)
        assertTrue(after.getWipeDeadline() > 0L)
        assertEquals(SecurityState.COUNTDOWN_WIPE, after.getSecurityState())
        assertEquals(0, binder.wipes)
    }

    @Test
    fun aCountdownWithoutDeadlineAndNoGraceWindow_getsTheDefaultWindowNotAWipe() {
        provision(liveGrace)
        val repo = open()
        leaveACountdownWithoutItsDeadline(repo)
        repo.saveConfig(liveNoGrace)
        assertEquals(0, repo.getConfig().graceWindowSeconds)

        val after = restart()
        val sched = Sched()
        engineFor(after, sched).reconcilePendingWipe()

        assertEquals(listOf(AppConfig().graceWindowSeconds * 1000L), sched.delays)
        assertEquals(0, binder.wipes)
    }

    @Test
    fun aDisarmThatWasNotStored_isReportedAndKeepsTheCountdown() {
        provision(liveGrace)
        val repo = open()
        val engine = engineFor(repo)
        engine.processSelfDefenseBreach("start a countdown")
        assertEquals(SecurityState.COUNTDOWN_WIPE, repo.getSecurityState())
        crypto.failEncryptFor += "security_state"

        val cancelled: Any = engine.cancelPendingWipe()

        assertEquals(false, cancelled)
        assertEquals("a disarm that was not stored is not shown", SecurityState.COUNTDOWN_WIPE, repo.getSecurityState())
        assertTrue(repo.getWipeDeadline() > 0L)
        crypto.failEncryptFor.clear()
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())

        now += 20_000L
        val after = restart()
        val sched = Sched()
        engineFor(after, sched).reconcilePendingWipe()
        assertEquals("the countdown runs on for the time left", listOf(40_000L), sched.delays)
        assertEquals(0, binder.wipes)
    }

    // --- A PIN key lost before a re-provision (AG-55-02) ---

    @Test
    fun aPinSetAgainAfterItsKeyWasLost_stillStartsTheTamperResponse() {
        provision(liveNoGrace, PinManager.KEYED_ALGORITHM)
        val repo = open()
        val audit = auditFor(repo)
        assertFalse(audit.checkTamperOnly())

        keyPresent = false
        // The read the unlock screen makes before it offers "Re-provision PIN".
        assertFalse(repo.isPinUsable())
        keyPresent = true
        assertTrue(repo.savePin(ByteArray(32) { 1 }, ByteArray(16) { 2 }, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        assertTrue(repo.isPinUsable())

        assertTrue(audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    // --- Alarm access revoked while armed (AG-57-01) ---

    @Test
    fun alarmAccessRevokedWhileArmed_raisesOneAlarmPerLossAndNoPoint() {
        provision(liveGrace)
        val repo = open()
        val audit = auditFor(repo)
        assertFalse(audit.checkTamperOnly())
        assertTrue(notifier.launched.isEmpty())

        notificationsAllowed = false
        audit.checkTamperOnly()
        assertEquals(1, notifier.launched.size)
        assertNotNull(repo.getPendingAlarm())
        audit.checkTamperOnly()
        assertEquals("one alarm per loss", 1, notifier.launched.size)

        notificationsAllowed = true
        audit.checkTamperOnly()
        notificationsAllowed = false
        audit.checkTamperOnly()
        assertEquals("a new loss raises a new alarm", 2, notifier.launched.size)

        assertEquals("no streak point", 0, repo.getStreak())
        assertEquals(0, binder.wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, repo.getSecurityState())
    }

    @Test
    fun alarmAccessRevokedWhilePaused_raisesNothing() {
        provision(liveGrace.copy(isEnabled = false))
        val repo = open()
        notificationsAllowed = false

        auditFor(repo).checkTamperOnly()

        assertTrue(notifier.launched.isEmpty())
        assertNull(repo.getPendingAlarm())
    }
}
