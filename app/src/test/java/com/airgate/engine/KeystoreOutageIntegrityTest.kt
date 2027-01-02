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
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.UUID

/**
 * A Keystore failure is not tampering, but it must not hide tampering either:
 * a check it interrupts runs again, and a value read during it is not kept.
 */
class KeystoreOutageIntegrityTest {

    /** Keystore markers held outside the file, plus Keystore failures on demand. */
    private class Crypto(private val d: PrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto {
        /** Every Keystore operation fails while true. */
        var down = false
        /** Pref keys whose next MAC fails once (the MAC input starts with the key). */
        val failMacOnceFor = mutableSetOf<String>()
        private var anchored = false
        private var gen: Long? = null
        private var live = false
        private var deadline: Long? = null
        private var deadlineLive: Boolean? = null
        private var floor: Long? = null
        private var tamperPending = false
        private fun boom(): Nothing = throw java.security.ProviderException("Keystore operation failed")
        private fun check() { if (down) boom() }
        override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> { check(); return d.encrypt(data, aad) }
        override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray { check(); return d.decrypt(ciphertext, iv, aad) }
        override fun hmac(data: ByteArray): ByteArray {
            check()
            val key = failMacOnceFor.firstOrNull { String(data, Charsets.ISO_8859_1).startsWith(it) }
            if (key != null) { failMacOnceFor -= key; boom() }
            return d.hmac(data)
        }
        override fun isStateAnchored() = anchored
        override fun anchorState() { anchored = true }
        override fun stateGeneration(): Long? { check(); return gen }
        override fun recordStateGeneration(generation: Long) { check(); gen = maxOf(gen ?: 0L, generation) }
        override fun isLiveArmed(): Boolean { check(); return live }
        override fun recordLiveArmed(live: Boolean) { check(); this.live = live }
        override fun wipeDeadline(): Long? { check(); return deadline }
        override fun wipeDeadlineLive(): Boolean? { check(); return deadlineLive }
        override fun recordWipeDeadline(deadline: Long, live: Boolean?) {
            check()
            this.deadline = if (deadline > 0L) deadline else null
            this.deadlineLive = if (deadline > 0L) live else null
        }
        override fun clockFloor() = floor
        override fun recordClockFloor(floor: Long) { this.floor = maxOf(this.floor ?: 0L, floor) }
        override fun isTamperPending(): Boolean { check(); return tamperPending }
        override fun recordTamperPending() { check(); tamperPending = true }
        override fun answerTamperPending() { check(); tamperPending = false }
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

    private val prefs = InMemorySharedPreferences()
    private val crypto = Crypto()
    private val binder = Binder()
    private lateinit var ctx: Ctx

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        ctx = Ctx(File(System.getProperty("java.io.tmpdir"), "ag_outage_" + UUID.randomUUID()).apply { mkdirs() })
    }

    private var pinKeyFails = false

    private fun open() = SecurityStateRepository(
        prefs,
        crypto,
        pinKeyAvailable = { if (pinKeyFails) throw java.security.KeyStoreException("keystore busy") else true },
        elapsedRealtimeProvider = { 5_000L }
    )

    private fun engineFor(repo: SecurityStateRepository) =
        ThreatEngine(ctx, repo, DhizukuManager(ctx, binder), customWindowMs = 0L, alarmNotifier = Notifier(ctx), graceWipeScheduler = Sched())

    private fun auditFor(repo: SecurityStateRepository) =
        PostureAudit(ctx, repo, DhizukuManager(ctx, binder), engineFor(repo), expectedSignatureHash = "x")

    private fun provision(config: AppConfig, algorithm: String = PinManager.DEFAULT_ALGORITHM): SecurityStateRepository {
        val repo = open()
        assertTrue(repo.savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, algorithm))
        repo.saveConfig(config, armedPinVerified = true)
        assertEquals(config, repo.getConfig())
        repo.setSecurityState(SecurityState.ARMED_COMPLIANT)
        assertFalse("provisioning latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        return repo
    }

    /** A restart: the in-memory latch is gone and every object is new. */
    private fun restart(): SecurityStateRepository {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        return open()
    }

    private fun snapshot(): Map<String, Any?> = HashMap(prefs.all)

    private fun putBack(copy: Map<String, Any?>) {
        val editor = prefs.edit().clear()
        copy.forEach { (key, value) -> editor.putString(key, value as String) }
        editor.commit()
    }

    private val live = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60)
    private val liveNoGrace = live.copy(graceWindowSeconds = 0)

    @Test
    fun anOlderCopyPutBackWhileTheKeystoreFailsAtOpen_isTamperAtTheNextTick() {
        provision(liveNoGrace)
        val older = snapshot()
        open().setStreak(2)
        putBack(older)

        crypto.failMacOnceFor += "protected_state_generation"
        val repo = restart()

        assertTrue("the older copy starts the tamper response", auditFor(repo).checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun anOlderCopyPutBackWhileTheKeystoreFailsAtOpen_isNotSealedByTheNextWrite() {
        provision(live)
        val older = snapshot()
        open().setStreak(2)
        putBack(older)

        crypto.failMacOnceFor += "protected_state_generation"
        val repo = restart()
        // A routine write before the next tick must not seal the older copy as current.
        repo.setStreak(0)

        assertTrue(auditFor(repo).checkTamperOnly())
    }

    @Test
    fun aCountdownDeletedWhileTheKeystoreIsDownAtOpen_isTamperOnceItAnswers() {
        val first = provision(live)
        engineFor(first).processSelfDefenseBreach("start a countdown")
        assertEquals(SecurityState.COUNTDOWN_WIPE, first.getSecurityState())
        drainProtectedWrites()
        prefs.edit().remove("security_state").commit()

        crypto.down = true
        val repo = restart()
        crypto.down = false

        assertTrue("the deleted countdown starts the tamper response", auditFor(repo).checkTamperOnly())
        assertEquals(SecurityState.COUNTDOWN_WIPE, repo.getSecurityState())
    }

    @Test
    fun aPinKeyThatKeepsFailing_staysArmedAndStartsTheTamperResponseOnTheThirdTick() {
        val repo = provision(liveNoGrace, PinManager.KEYED_ALGORITHM)
        val audit = auditFor(repo)
        pinKeyFails = true
        assertTrue(repo.saveConfig(liveNoGrace.copy(wipeThreshold = 1)).isEnabled)

        assertFalse(audit.checkTamperOnly())
        assertFalse(audit.checkTamperOnly())
        assertEquals(0, binder.wipes)
        assertTrue(audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun aPinReplacedWithoutTheOldOneAfterAKeystoreFailure_startsTheTamperResponse() {
        val repo = provision(liveNoGrace, PinManager.KEYED_ALGORITHM)
        val audit = auditFor(repo)
        pinKeyFails = true
        assertFalse(repo.isPinUsable())
        pinKeyFails = false

        assertTrue(repo.savePin(ByteArray(32) { 1 }, ByteArray(16) { 2 }, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))

        assertTrue(audit.checkTamperOnly())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun aConfigReadWhileTheKeystoreIsDown_isNotKept() {
        provision(live)
        crypto.down = true
        val repo = restart()
        assertTrue("read during the outage: fails safe to Dry-Run", repo.getConfig().dryRunMode)
        crypto.down = false

        assertFalse("once the Keystore answers, the live config reads live", repo.getConfig().dryRunMode)
        assertEquals(live, repo.getConfig())
    }
}
