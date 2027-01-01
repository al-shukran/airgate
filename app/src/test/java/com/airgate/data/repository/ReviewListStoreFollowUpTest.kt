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

package com.airgate.data.repository

import android.content.SharedPreferences
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Regression tests for the remaining review-list items in the store and PIN paths. */
class ReviewListStoreFollowUpTest {

    private val crypto = FailingReadsCrypto()
    private val prefs = InMemorySharedPreferences()

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @After
    fun clearAfter() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun repository(on: SharedPreferences = prefs, c: PrefsCrypto = crypto) =
        SecurityStateRepository(on, c) { 0L }

    private fun pinStore(on: SharedPreferences = prefs, c: PrefsCrypto = crypto) =
        PinStore(on, ProtectedPrefsStore(on, c), MonotonicClock(on) { 1_000L })

    // --- item 35: a stale tamper latch never overtakes an answer to the PIN loss ---

    @Test
    fun `an answer during a missing-key PIN read is not overtaken by a stale latch`() {
        val disk = InMemorySharedPreferences()
        val base = JvmPrefsCrypto()
        val aLocked = CountDownLatch(1)
        val releaseA = CountDownLatch(1)
        val rPaused = CountDownLatch(1)
        val releaseR = CountDownLatch(1)
        val aPausedOnce = AtomicBoolean(false)
        val rPausedOnce = AtomicBoolean(false)
        val skipPauseR = AtomicBoolean(false)
        val rDecrypts = AtomicInteger(0)
        val threadA = AtomicReference<Thread?>()
        val threadR = AtomicReference<Thread?>()
        val crypto = object : PrefsCrypto by base {
            override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
                val value = base.decrypt(ciphertext, iv, aad)
                if (String(aad, Charsets.UTF_8) == "pin_record") {
                    val current = Thread.currentThread()
                    if (current === threadA.get() && aPausedOnce.compareAndSet(false, true)) {
                        aLocked.countDown()
                        releaseA.await(5, TimeUnit.SECONDS)
                    } else if (
                        current === threadR.get() && rDecrypts.incrementAndGet() == 2 &&
                        !skipPauseR.get() && rPausedOnce.compareAndSet(false, true)
                    ) {
                        rPaused.countDown()
                        releaseR.await(5, TimeUnit.SECONDS)
                    }
                }
                return value
            }
        }
        val repo = SecurityStateRepository(
            disk,
            crypto,
            pinKeyAvailable = { false },
            elapsedRealtimeProvider = { 0L }
        )
        assertTrue(
            repo.savePin(
                ByteArray(32) { 1 },
                ByteArray(16) { 2 },
                PinManager.CURRENT_ITERATIONS,
                PinManager.KEYED_ALGORITHM
            )
        )
        ProtectedPrefsStore.consumeProcessTamperFlag()

        val answerFailure = AtomicReference<Throwable?>()
        val readFailure = AtomicReference<Throwable?>()
        val readResult = AtomicReference<StoredPin?>()
        val answer = Thread {
            try {
                repo.answerTamper()
            } catch (t: Throwable) {
                answerFailure.set(t)
            }
        }.also { threadA.set(it); it.start() }
        assertTrue("the answer must hold the PIN write lock", aLocked.await(5, TimeUnit.SECONDS))
        val reader = Thread {
            try {
                readResult.set(repo.readPin())
            } catch (t: Throwable) {
                readFailure.set(t)
            }
        }.also { threadR.set(it); it.start() }
        // A reader outside the lock reaches its unmarked check while the answer is held.
        val reachedWhileAnswered = rPaused.await(3, TimeUnit.SECONDS)
        if (!reachedWhileAnswered) skipPauseR.set(true)
        releaseA.countDown()
        answer.join(5_000)
        if (reachedWhileAnswered) releaseR.countDown()
        reader.join(5_000)

        assertNull(answerFailure.get())
        assertNull(readFailure.get())
        assertEquals(StoredPin.Lost, readResult.get())
        assertTrue(
            "the answer must have been stored",
            ProtectedPrefsStore(disk, crypto).readProtectedValue("pin_record")!!.startsWith("answered:")
        )
        assertFalse(
            "an answer that landed during the read must not leave a stale tamper latch",
            ProtectedPrefsStore.consumeProcessTamperFlag()
        )
    }

    // --- item 36: a read during the one-time lockout move is never 0 ---

    /**
     * Runs the move on the first read of the plain key and returns the default,
     * as a read that races the move finds the plain key already removed.
     */
    private class MigratingPrefs(
        private val inner: SharedPreferences,
        private val legacyKey: String,
        private val migrate: () -> Unit
    ) : SharedPreferences by inner {
        private val done = AtomicBoolean(false)

        private fun move() {
            if (done.compareAndSet(false, true)) migrate()
        }

        override fun getInt(key: String?, defValue: Int): Int {
            if (key == legacyKey) {
                move()
                return defValue
            }
            return inner.getInt(key, defValue)
        }

        override fun getLong(key: String?, defValue: Long): Long {
            if (key == legacyKey) {
                move()
                return defValue
            }
            return inner.getLong(key, defValue)
        }
    }

    @Test
    fun `failed tries read during the lockout move keep their value`() {
        prefs.edit().putInt("pin_failed_attempts", 3).putLong("pin_lockout_until", 5_000L).apply()
        val migrating = MigratingPrefs(prefs, "pin_failed_attempts") { pinStore().migrateLegacyLockout() }

        assertEquals(3, pinStore(migrating).getPinFailedAttempts())
    }

    @Test
    fun `the lockout deadline read during the move keeps its value`() {
        prefs.edit().putInt("pin_failed_attempts", 2).putLong("pin_lockout_until", 5_000L).apply()
        val migrating = MigratingPrefs(prefs, "pin_lockout_until") { pinStore().migrateLegacyLockout() }

        assertEquals(5_000L, pinStore(migrating).readPinLockoutUntil())
    }

    // --- item 29: the answer to one state keeps the mark of a PIN saved meanwhile ---

    @Test
    fun `the answer to an earlier state keeps the mark of a newer PIN`() {
        val repo = repository()
        val manager = PinManager()
        val salt = ByteArray(16) { 1 }
        fun hash(pin: String) = manager.hashPin(pin, salt, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        assertTrue(repo.savePin(hash("111111"), salt, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        // A PIN saved without the old one waits for its audit check.
        assertTrue(repo.savePin(hash("222222"), salt, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        assertTrue(repo.consumeStateTamperFlag())
        // A second PIN saved without the old one while the response runs.
        assertTrue(repo.savePin(hash("333333"), salt, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        repo.answerTamper()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        assertTrue("the newer PIN is still waiting for its check", repository(prefs.afterRestart()).consumeStateTamperFlag())
    }

    // --- item 34: a value deleted behind the store and written again during a read ---

    @Test
    fun `a value deleted and written again during its read latches tamper`() {
        val writer = ProtectedPrefsStore(prefs, crypto)
        assertTrue(writer.protectedPutString("k", "OLD"))
        prefs.edit().remove("k").commit()
        val paused = PausedRead(prefs)
        val reader = ProtectedPrefsStore(paused, crypto)
        paused.after("k") { assertTrue(writer.protectedPutString("k", "NEW")) }

        assertEquals("NEW", reader.readProtectedValue("k"))
        assertTrue(paused.ran)
        assertTrue("the deletion must latch", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a manifest deleted and written again during its read latches tamper`() {
        val writer = ProtectedPrefsStore(prefs, crypto)
        assertTrue(writer.protectedPutString("k", "VALUE"))
        val manifest = prefs.getString("protected_key_manifest", null)
        // The marker is already known set for this file.
        assertTrue(writer.wasWritten("k"))
        prefs.edit().remove("protected_key_manifest").commit()
        val paused = PausedRead(prefs)
        val reader = ProtectedPrefsStore(paused, crypto)
        paused.after("protected_key_manifest") { prefs.edit().putString("protected_key_manifest", manifest).commit() }

        assertTrue(reader.wasWritten("k"))
        assertTrue(paused.ran)
        assertTrue("the deletion must latch", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    // --- the store's own removal and rewrite during a read is not tamper ---

    @Test
    fun `a removal and rewrite by the store during a read latches no tamper`() {
        val writer = ProtectedPrefsStore(prefs, crypto)
        assertTrue(writer.protectedPutString("k", "OLD"))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        val removeDone = CountDownLatch(1)
        val rewriteGo = CountDownLatch(1)
        val rewriteDone = CountDownLatch(1)
        val appFailure = AtomicReference<Throwable?>()
        val appThread = AtomicReference<Thread?>()
        fun startApp() {
            if (appThread.get() != null) return
            appThread.set(
                Thread {
                    try {
                        val app = ProtectedPrefsStore(prefs, crypto)
                        app.removeProtected("k")
                        removeDone.countDown()
                        rewriteGo.await(5, TimeUnit.SECONDS)
                        assertTrue(app.protectedPutString("k", "NEW"))
                    } catch (t: Throwable) {
                        appFailure.set(t)
                    } finally {
                        rewriteDone.countDown()
                    }
                }.also { it.start() }
            )
        }
        val keyReads = AtomicInteger(0)
        val racing = object : SharedPreferences by prefs {
            override fun getString(key: String?, defValue: String?): String? {
                if (key == "protected_key_manifest") {
                    val value = prefs.getString(key, defValue)
                    startApp()
                    return value
                }
                if (key == "k" && keyReads.getAndIncrement() == 0) {
                    startApp()
                    // Wait for the store's removal where it can run; under the
                    // read lock it cannot, and the read sees the value before it.
                    removeDone.await(2, TimeUnit.SECONDS)
                    val value = prefs.getString(key, defValue)
                    if (value == null) {
                        rewriteGo.countDown()
                        rewriteDone.await(5, TimeUnit.SECONDS)
                    }
                    return value
                }
                return prefs.getString(key, defValue)
            }
        }

        var value: String? = null
        try {
            value = ProtectedPrefsStore(racing, crypto).readProtectedValue("k")
        } finally {
            rewriteGo.countDown()
            assertTrue("the store's rewrite must finish", rewriteDone.await(5, TimeUnit.SECONDS))
            appThread.get()?.join(5_000)
        }

        assertNull(appFailure.get())
        assertFalse(
            "the store's own removal and rewrite must not latch tamper",
            ProtectedPrefsStore.consumeProcessTamperFlag()
        )
        assertEquals("OLD", value)
    }

    // --- item 33: a missing manifest on a file that was already written ---

    /** A key set that records nothing outside the file, as after a crash before the marker was set. */
    private class UnanchoredCrypto(private val delegate: JvmPrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by delegate {
        override fun isStateAnchored(): Boolean = false
        override fun anchorState() = Unit
    }

    @Test
    fun `a removed manifest of a written file is not rebuilt and latches tamper`() {
        val c = UnanchoredCrypto()
        val writer = ProtectedPrefsStore(prefs, c)
        assertTrue(writer.protectedPutString("k", "VALUE"))
        assertTrue(prefs.contains("protected_state_generation"))
        prefs.edit().remove("protected_key_manifest").commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        ProtectedPrefsStore(prefs, c).ensureManifest()

        assertTrue("a deleted manifest must latch", ProtectedPrefsStore.consumeProcessTamperFlag())
        assertFalse("the deleted manifest is not rebuilt", prefs.contains("protected_key_manifest"))
    }

    /** Anchors the file only after a pause, as the end of a first write that a read overlaps. */
    private class SlowAnchorCrypto(private val delegate: JvmPrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by delegate {
        val anchorEntered = java.util.concurrent.CountDownLatch(1)
        val releaseAnchor = java.util.concurrent.CountDownLatch(1)
        @Volatile
        var anchored = false

        override fun isStateAnchored(): Boolean = anchored
        override fun anchorState() {
            anchorEntered.countDown()
            releaseAnchor.await(5, java.util.concurrent.TimeUnit.SECONDS)
            anchored = true
        }
    }

    @Test
    fun `a manifest read overlapping the first write reads the manifest once it lands`() {
        val c = SlowAnchorCrypto()
        val paused = PausedRead(prefs)
        val reader = ProtectedPrefsStore(paused, c)
        var failure: Throwable? = null
        paused.after("protected_key_manifest") {
            Thread {
                try {
                    assertTrue(ProtectedPrefsStore(prefs, c).protectedPutString("k", "NEW"))
                } catch (t: Throwable) {
                    failure = t
                }
            }.start()
            assertTrue(c.anchorEntered.await(5, java.util.concurrent.TimeUnit.SECONDS))
            Thread {
                Thread.sleep(300)
                c.releaseAnchor.countDown()
            }.start()
        }

        assertTrue("the read sees the manifest written meanwhile", reader.wasWritten("k"))
        c.releaseAnchor.countDown()
        assertNull(failure)
    }

    // --- item 16: a stored pause is shown as stored when the check read fails ---

    @Test
    fun `a stored pause is returned when the check read and the put-back fail`() {
        val manager = PinManager()
        val salt = ByteArray(16) { 7 }
        assertTrue(
            repository().savePin(
                manager.hashPin("135790", salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM),
                salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
            )
        )
        val armed = AppConfig(isEnabled = true, dryRunMode = true, wipeThreshold = 1)
        assertTrue(repository().saveConfig(armed, armedPinVerified = true).isEnabled)
        assertEquals(armed, repository().readConfig())

        val step = java.util.concurrent.atomic.AtomicInteger(0)
        crypto.onEncrypt = { key ->
            if (key == "config_is_enabled") {
                when (step.getAndIncrement()) {
                    0 -> crypto.failDecryptFor += "config_is_enabled"
                    1 -> crypto.failEncryptFor += "config_is_enabled"
                }
            }
        }
        val paused = repository().saveConfig(AppConfig(isEnabled = false, dryRunMode = true), armedPinVerified = true)
        crypto.onEncrypt = {}
        crypto.failDecryptFor.clear()
        crypto.failEncryptFor.clear()

        assertFalse("the stored pause is shown as stored", paused.isEnabled)
        assertFalse("the pause is what is stored", repository().readConfig()!!.isEnabled)
    }

    // --- item 21: a failed removal keeps the marker in force ---

    @Test
    fun `a marker whose removal failed is still pending`() {
        val commits = com.airgate.testutil.FailingCommits()
        val repo = SecurityStateRepository(commits, JvmPrefsCrypto()) { 0L }
        repo.setWipeRetryPending(true)
        commits.failCommits = true
        repo.setWipeRetryPending(false)
        commits.failCommits = false

        assertTrue("the marker still on disk is still pending", repo.isWipeRetryPending())
        assertTrue(SecurityStateRepository(commits.afterRestart(), JvmPrefsCrypto()) { 0L }.isWipeRetryPending())
    }

    // --- item 17: a waiting wipe survives a restart ---

    @Test
    fun `a waiting breach survives a restart`() {
        val repo = repository()
        repo.waitingBreach = ViolationType.USB_HOST_LINK

        assertEquals(ViolationType.USB_HOST_LINK, repository(prefs.afterRestart()).waitingBreach)
    }
}

/** Runs [then] once, right after a read of [key] took its value. */
private class PausedRead(private val inner: SharedPreferences) : SharedPreferences by inner {
    private var pending: Pair<String, () -> Unit>? = null

    fun after(key: String, then: () -> Unit) {
        pending = key to then
    }

    val ran: Boolean get() = pending == null

    override fun equals(other: Any?): Boolean = other === this || other === inner
    override fun hashCode(): Int = inner.hashCode()

    override fun getString(key: String?, defValue: String?): String? {
        val value = inner.getString(key, defValue)
        val (awaited, then) = pending ?: return value
        if (key == awaited) {
            pending = null
            then()
        }
        return value
    }
}
