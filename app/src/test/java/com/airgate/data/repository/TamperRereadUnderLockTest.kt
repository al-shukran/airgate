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
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.InMemorySharedPreferences
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A reader that took the stored PIN values without the store write lock verifies
 * them after another write changed them: a refused save put back, or the save of
 * a new PIN. The old bytes must latch no tamper and start no response.
 */
class TamperRereadUnderLockTest {

    private val crypto = JvmPrefsCrypto()

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun pinStore(prefs: SharedPreferences, store: ProtectedPrefsStore) =
        PinStore(prefs, store, MonotonicClock(prefs) { 0L })

    private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /**
     * Pauses a reader right after its raw read of a key, runs [then] on a thread
     * of its own to completion, and returns the bytes read before it.
     */
    private class PausedRead(private val inner: SharedPreferences) : SharedPreferences by inner {
        private var pending: Pair<String, () -> Unit>? = null

        fun after(key: String, then: () -> Unit) {
            pending = key to then
        }

        val ran: Boolean get() = pending == null

        override fun getString(key: String?, defValue: String?): String? {
            val value = inner.getString(key, defValue)
            val (awaited, then) = pending ?: return value
            if (key != awaited) return value
            pending = null
            var failure: Throwable? = null
            Thread(then).apply { setUncaughtExceptionHandler { _, e -> failure = e } }.also { it.start() }.join()
            failure?.let { throw it }
            return value
        }
    }

    /**
     * Runs a refused save of a new PIN and a read of the PIN together. The writer
     * pauses in the refused commit, when the new record is in memory, so the
     * reader starts before the values are put back and is held at its raw read of
     * the PIN record until they have been.
     */
    private fun refusedSaveWhileReading(legacy: Boolean) {
        val disk = FailingCommits()
        val setup = ProtectedPrefsStore(disk, crypto)
        if (legacy) {
            assertTrue(setup.protectedPutString("pin_hash", base64(byteArrayOf(1, 2, 3, 4))))
            assertTrue(setup.protectedPutString("pin_salt", base64(byteArrayOf(5, 6, 7, 8))))
        }
        disk.failCommits = true

        val windowEntered = CountDownLatch(1)
        val readerHeld = CountDownLatch(1)
        val undoDone = CountDownLatch(1)
        val readerWasHeld = AtomicBoolean(false)
        val commitPaused = AtomicBoolean(false)
        val recordChecks = java.util.concurrent.atomic.AtomicInteger(0)

        val writerPrefs = object : SharedPreferences by disk {
            override fun edit(): SharedPreferences.Editor {
                val editor = disk.edit()
                return object : SharedPreferences.Editor by editor {
                    override fun commit(): Boolean {
                        val committed = editor.commit()
                        if (!committed && commitPaused.compareAndSet(false, true)) {
                            windowEntered.countDown()
                            assertTrue(
                                "the reader must reach its read before the put-back",
                                readerHeld.await(5, TimeUnit.SECONDS)
                            )
                        }
                        return committed
                    }
                }
            }
        }
        val readerPrefs = object : SharedPreferences by disk {
            private fun hold(key: String?) {
                if (key != "pin_record" || !readerWasHeld.compareAndSet(false, true)) return
                readerHeld.countDown()
                assertTrue("the put-back must finish", undoDone.await(5, TimeUnit.SECONDS))
            }

            override fun getString(key: String?, defValue: String?): String? {
                val value = disk.getString(key, defValue)
                hold(key)
                return value
            }

            override fun contains(key: String?): Boolean {
                val value = disk.contains(key)
                // The second presence check is the one that enters the record path.
                if (key == "pin_record" && recordChecks.incrementAndGet() == 2) hold(key)
                return value
            }
        }

        val writerPin = pinStore(writerPrefs, ProtectedPrefsStore(writerPrefs, crypto))
        val readerPin = pinStore(readerPrefs, ProtectedPrefsStore(readerPrefs, crypto))
        val saved = AtomicBoolean(true)
        val result = AtomicReference<StoredPin>()
        val writer = thread {
            saved.set(
                writerPin.savePin(
                    ByteArray(32) { 4 },
                    ByteArray(16) { 2 },
                    PinManager.DEFAULT_ITERATIONS,
                    PinManager.DEFAULT_ALGORITHM
                )
            )
            undoDone.countDown()
        }
        assertTrue("the refused commit must be reached", windowEntered.await(5, TimeUnit.SECONDS))
        val reader = thread { result.set(readerPin.readPin()) }
        writer.join(5_000)
        reader.join(5_000)

        assertFalse("the save is refused", saved.get())
        assertTrue("the reader must have been held at its read", readerWasHeld.get())
        disk.failCommits = false
        assertFalse(
            "no tamper response may start",
            SecurityStateRepository(disk, crypto, elapsedRealtimeProvider = { 0L }).consumeStateTamperFlag()
        )
        if (legacy) {
            assertTrue("the old PIN still reads usable", result.get() is StoredPin.Usable)
        } else {
            assertEquals("no PIN is set by a refused first save", StoredPin.NotSet, result.get())
        }
    }

    @Test
    fun `a read of the first PIN held across a refused save put back latches no tamper`() {
        refusedSaveWhileReading(legacy = false)
    }

    @Test
    fun `a read of a PIN under the separate keys held across a refused save put back latches no tamper`() {
        refusedSaveWhileReading(legacy = true)
    }

    @Test
    fun `a read of an answered lost PIN held across the save of a new PIN verifies the new PIN`() {
        val prefs = InMemorySharedPreferences()
        val writerStore = ProtectedPrefsStore(prefs, crypto)
        assertTrue(writerStore.protectedPutString("pin_record", "answered:lost"))
        val writerPin = pinStore(prefs, writerStore)

        val paused = PausedRead(prefs)
        val readerPin = pinStore(paused, ProtectedPrefsStore(paused, crypto))
        val hash = ByteArray(32) { 4 }
        val salt = ByteArray(16) { 2 }
        paused.after("pin_record") {
            assertTrue(
                writerPin.savePin(
                    hash,
                    salt,
                    PinManager.CURRENT_ITERATIONS,
                    PinManager.DEFAULT_ALGORITHM
                )
            )
        }

        val result = readerPin.readPin()

        assertTrue("the save must have run during the read", paused.ran)
        assertFalse("no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        assertTrue("the saved PIN reads usable", result is StoredPin.Usable)
    }

    @Test
    fun `a read during a refused save sees the stored PIN`() {
        val disk = FailingCommits()
        val pausing = object : SharedPreferences by disk {
            val pauseNext = AtomicBoolean(false)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)

            override fun edit(): SharedPreferences.Editor {
                val editor = disk.edit()
                return object : SharedPreferences.Editor by editor {
                    override fun commit(): Boolean {
                        val committed = editor.commit()
                        if (!committed && pauseNext.compareAndSet(true, false)) {
                            entered.countDown()
                            assertTrue("the refused commit must be released", release.await(5, TimeUnit.SECONDS))
                        }
                        return committed
                    }
                }
            }
        }
        val writerStore = ProtectedPrefsStore(pausing, crypto)
        val writerPin = pinStore(pausing, writerStore)
        val salt = ByteArray(16) { 2 }
        assertTrue(
            writerPin.savePin(
                ByteArray(32) { 1 },
                salt,
                PinManager.DEFAULT_ITERATIONS,
                PinManager.DEFAULT_ALGORITHM
            )
        )
        val old = writerPin.readPin()
        assertTrue("the old PIN is usable", old is StoredPin.Usable)

        disk.failCommits = true
        pausing.pauseNext.set(true)
        val readerPin = pinStore(pausing, ProtectedPrefsStore(pausing, crypto))
        val saved = AtomicBoolean(true)
        val result = AtomicReference<StoredPin>()
        val writer = thread {
            saved.set(
                writerPin.savePin(
                    ByteArray(32) { 4 },
                    salt,
                    PinManager.DEFAULT_ITERATIONS,
                    PinManager.DEFAULT_ALGORITHM
                )
            )
        }
        assertTrue("the refused commit must be reached", pausing.entered.await(5, TimeUnit.SECONDS))
        val reader = thread { result.set(readerPin.readPin()) }
        // Either the reader finishes on the refused record or waits for the put-back.
        val end = System.nanoTime() + 5_000_000_000L
        while (reader.isAlive && reader.state != Thread.State.BLOCKED && System.nanoTime() < end) Thread.sleep(5)
        pausing.release.countDown()
        writer.join(5_000)
        reader.join(5_000)
        disk.failCommits = false

        assertFalse("the save is refused", saved.get())
        assertTrue("the reader must finish", !reader.isAlive)
        assertEquals("the refused PIN is not in force", old, result.get())
        assertFalse("no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
