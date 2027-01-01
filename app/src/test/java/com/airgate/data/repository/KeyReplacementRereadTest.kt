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
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.KeyCreation
import com.airgate.data.crypto.KeystoreManager
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A reader that took the stored bytes of a protected value, of the manifest or
 * of the generation record without the store write lock verifies them after a
 * Keystore key was replaced and the values were stored again under the new one.
 * The old bytes must latch no tamper. A value removed through the store or
 * deleted outside it is told apart by the manifest.
 */
@RunWith(AndroidJUnit4::class)
class KeyReplacementRereadTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val prefs = InMemorySharedPreferences()
    private val paused = PausedRead(prefs)
    private val reader = ProtectedPrefsStore(paused)
    private val writer = ProtectedPrefsStore(prefs)

    @Before
    fun clearLatch() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    /**
     * Pauses a reader right after its raw read of [key], runs [then] at that
     * point, and returns the bytes read before it. [sameThread] runs [then] on
     * the reader while it holds the write lock, as a preemption would.
     */
    private class PausedRead(private val inner: SharedPreferences) : SharedPreferences by inner {
        private class Pending(val key: String, val remaining: Int, val sameThread: Boolean, val then: () -> Unit)

        private var pending: Pending? = null

        fun after(key: String, nth: Int = 1, sameThread: Boolean = false, then: () -> Unit) {
            pending = Pending(key, nth, sameThread, then)
        }

        val ran: Boolean get() = pending == null

        override fun getString(key: String?, defValue: String?): String? {
            val value = inner.getString(key, defValue)
            val p = pending ?: return value
            if (key != p.key) return value
            if (p.remaining > 1) {
                pending = Pending(p.key, p.remaining - 1, p.sameThread, p.then)
                return value
            }
            pending = null
            if (p.sameThread) {
                p.then()
            } else {
                var failure: Throwable? = null
                Thread(p.then).apply { setUncaughtExceptionHandler { _, e -> failure = e } }.also { it.start() }.join()
                failure?.let { throw it }
            }
            return value
        }
    }

    /** Replaces the MAC key and stores every value lost with it again under the new key. */
    private fun replaceKeys() {
        FakeAndroidKeyStore.damage(HMAC_KEY)
        assertTrue(writer.replaceLostKeys({ emptyMap() }, MARK))
    }

    /** Makes one key damaged and reads it again, without storing the loss yet (as at a failed store). */
    private fun replaceKeyKeepingStoredValues() {
        FakeAndroidKeyStore.damage(HMAC_KEY)
        KeystoreManager(creation = KeyCreation.REPLACE)
        assertTrue("the key must have been replaced", KeystoreManager.keyReplaced.get())
    }

    @Test
    fun `a protected value read held across a key replacement latches no tamper`() {
        assertTrue(writer.protectedPutString(KEY, "VALUE"))
        paused.after(KEY, sameThread = true) { replaceKeys() }

        assertNull(reader.readProtectedValueOrNull(KEY))

        assertTrue("the replacement must have run during the read", paused.ran)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a manifest read held across a key replacement latches no tamper`() {
        assertTrue(writer.protectedPutString(KEY, "VALUE"))
        paused.after(MANIFEST) { replaceKeys() }

        assertTrue(reader.wasWritten(KEY))

        assertTrue("the replacement must have run during the read", paused.ran)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a generation read held across a key replacement latches no tamper`() {
        assertTrue(writer.protectedPutString(KEY, "VALUE"))
        // The check reads the generation once for presence and once as its record.
        paused.after(GENERATION, nth = 2, sameThread = true) { replaceKeys() }

        reader.ensureManifest()

        assertTrue("the replacement must have run during the read", paused.ran)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a protected value removed by a store write held across a key replacement latches no tamper`() {
        assertTrue(writer.protectedPutString(KEY, "VALUE"))
        paused.after(KEY, sameThread = true) {
            writer.removeProtected(KEY)
            replaceKeys()
        }

        reader.readProtectedValueOrNull(KEY)

        assertTrue("the removal and replacement must have run during the read", paused.ran)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a countdown mode removed by a store write held across a key replacement latches no tamper`() {
        val writerState = EnforcementStateStore(prefs, writer)
        writerState.setCountdownLive(true)
        val readerState = EnforcementStateStore(paused, ProtectedPrefsStore(paused))
        paused.after("countdown_live", sameThread = true) {
            writerState.setStateAndDeadline(SecurityState.ARMED_COMPLIANT, 0L, null, clearLive = true)
            replaceKeys()
        }

        assertNull(readerState.getCountdownLive())

        assertTrue("the removal and replacement must have run during the read", paused.ran)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a protected value deleted outside the store held across a key replacement still latches tamper`() {
        assertTrue(writer.protectedPutString(KEY, "VALUE"))
        paused.after(KEY, sameThread = true) {
            prefs.edit().remove(KEY).commit()
            replaceKeys()
        }

        reader.readProtectedValueOrNull(KEY)

        assertTrue("the deletion and replacement must have run during the read", paused.ran)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a generation record lost with a replaced key latches tamper at the next check`() {
        assertTrue(ProtectedPrefsStore(prefs).protectedPutString(KEY, "VALUE"))
        ProtectedPrefsStore.consumeProcessTamperFlag()
        replaceKeyKeepingStoredValues()

        ProtectedPrefsStore(prefs).ensureManifest()

        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an ordinary write succeeds while a replaced key's loss is not stored`() {
        assertTrue(ProtectedPrefsStore(prefs).protectedPutString(KEY, "VALUE"))
        replaceKeyKeepingStoredValues()

        val store = ProtectedPrefsStore(prefs)

        assertTrue(store.protectedPutString(KEY, "NEW"))
        assertTrue("the loss is still unstored", KeystoreManager.keyReplaced.get())
    }

    private companion object {
        const val KEY = "k"
        const val MARK = "test_loss_mark"
        const val HMAC_KEY = "AirgateHmacKey"
        const val MANIFEST = "protected_key_manifest"
        const val GENERATION = "protected_state_generation"
    }
}
