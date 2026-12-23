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
import com.airgate.data.crypto.PinManager
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A read that a write on another thread overlaps. The order is forced: the
 * reader reads a stored string, the write then completes on its own thread,
 * and only then does the reader go on to its check.
 */
class ReadDuringWriteTest {

    /** Runs [then] on another thread, once, right after a read of [key] took its value. */
    private class PausedRead(private val inner: SharedPreferences) : SharedPreferences by inner {
        private var pending: Pair<String, () -> Unit>? = null

        fun after(key: String, then: () -> Unit) {
            pending = key to then
        }

        val ran: Boolean get() = pending == null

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

    private val file = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()
    private val paused = PausedRead(file)
    private val reader = ProtectedPrefsStore(paused, crypto)
    private val writer = ProtectedPrefsStore(file, crypto)

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun assertNoTamper() {
        assertTrue("the write must have run during the read", paused.ran)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a string read during its first write returns the written value`() {
        writer.protectedPutString("other", "1")
        paused.after("k") { writer.protectedPutString("k", "NEW") }

        val value = reader.protectedGetString("k", "DEFAULT")

        assertNoTamper()
        assertEquals("NEW", value)
    }

    @Test
    fun `a value read during its first write returns the written value`() {
        writer.protectedPutString("other", "1")
        paused.after("k") { writer.protectedPutAll(listOf("k" to "NEW")) }

        val value = reader.readProtectedValue("k")

        assertNoTamper()
        assertEquals("NEW", value)
    }

    @Test
    fun `a value read while it is written again after a removal returns the written value`() {
        writer.protectedPutString("k", "OLD")
        writer.removeProtected("k")
        paused.after("k") { writer.protectedPutString("k", "NEW") }

        val value = reader.readProtectedValueOrNull("k")

        assertNoTamper()
        assertEquals("NEW", value)
    }

    @Test
    fun `a value removed through the store during the check reads as absent`() {
        writer.protectedPutString("other", "1")
        // The manifest is read when the write is done; the removal follows that read.
        paused.after("k") {
            writer.protectedPutString("k", "NEW")
            paused.after("protected_key_manifest") { writer.removeProtected("k") }
        }

        assertNull(reader.readProtectedValue("k"))
        assertNoTamper()
    }

    @Test
    fun `the first write of the file during a manifest read is no missing manifest`() {
        paused.after("protected_key_manifest") { writer.protectedPutString("k", "NEW") }

        assertTrue(reader.wasWritten("k"))
        assertTrue("the first write sets the marker", crypto.isStateAnchored())
        assertNoTamper()
    }

    @Test
    fun `a new PIN stored while the answered loss is read is no second loss`() {
        val pins = PinStore(file, writer, MonotonicClock(file) { 0L })
        pins.giveUpPin(answered = true)
        paused.after("pin_record") {
            pins.savePin(ByteArray(32) { 1 }, ByteArray(16) { 2 }, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        }
        val screen = PinStore(paused, reader, MonotonicClock(file) { 0L })

        assertEquals(StoredPin.Lost, screen.readPin())
        assertNoTamper()
        assertTrue("the new PIN is read next", screen.readPin() is StoredPin.Usable)
    }

    @Test
    fun `a loss not answered yet still latches tamper`() {
        val pins = PinStore(file, writer, MonotonicClock(file) { 0L })
        pins.giveUpPin(answered = false)

        assertEquals(StoredPin.Lost, pins.readPin())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a removed value still latches tamper`() {
        writer.protectedPutString("k", "VALUE")
        file.edit().remove("k").commit()

        assertEquals("DEFAULT", reader.protectedGetString("k", "DEFAULT"))
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
        assertNull(reader.readProtectedValue("k"))
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a removed value still latches tamper while another value is written`() {
        writer.protectedPutString("k", "VALUE")
        file.edit().remove("k").commit()
        paused.after("k") { writer.protectedPutString("other", "1") }

        assertNull(reader.readProtectedValue("k"))
        assertTrue(paused.ran)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an altered value still latches tamper`() {
        writer.protectedPutString("k", "VALUE")
        writer.protectedPutString("other", "1")
        file.edit().putString("k", file.getString("other", null)).commit()

        assertNull(reader.readProtectedValue("k"))
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a removed manifest still latches tamper`() {
        writer.protectedPutString("k", "VALUE")
        file.edit().remove("protected_key_manifest").commit()

        assertTrue("nothing is known to be unwritten", reader.wasWritten("never"))
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
