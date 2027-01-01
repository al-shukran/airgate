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
import java.util.concurrent.atomic.AtomicBoolean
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

    // --- item 35: an answer landed during a lost PIN read latches nothing ---

    @Test
    fun `an answer written during a lost PIN read latches no tamper`() {
        assertTrue(ProtectedPrefsStore(prefs, crypto).protectedPutAll(listOf("pin_record" to "lost")))
        val paused = PausedRead(prefs)
        val readerPin = pinStore(paused)
        paused.after("pin_record") {
            assertTrue(ProtectedPrefsStore(prefs, crypto).protectedPutAll(listOf("pin_record" to "answered:lost")))
        }

        assertEquals(StoredPin.Lost, readerPin.readPin())
        assertTrue(paused.ran)
        assertFalse("the answer must latch no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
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

/** Runs [then] on another thread, once, right after a read of [key] took its value. */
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
            var failure: Throwable? = null
            Thread(then).apply { setUncaughtExceptionHandler { _, e -> failure = e } }.also { it.start() }.join()
            failure?.let { throw it }
        }
        return value
    }
}
