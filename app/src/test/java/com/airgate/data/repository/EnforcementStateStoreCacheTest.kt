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
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.InMemorySharedPreferences
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The security state cache pairs a decoded state with the raw stored value it was
 * decoded from. A read whose raw snapshot predates a concurrent state change must
 * not publish the newer state against the older raw value: put back, that older
 * value would then be served as the newer state.
 */
class EnforcementStateStoreCacheTest {

    /** Prefs whose getAll returns a copy, as Android does, and can pause one thread after taking it. */
    private class GatedPrefs(
        private val inner: InMemorySharedPreferences = InMemorySharedPreferences()
    ) : SharedPreferences by inner {
        @Volatile
        var gateThread: Thread? = null
        val reached = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun getAll(): MutableMap<String, *> {
            val copy = HashMap(inner.all)
            if (Thread.currentThread() === gateThread) {
                gateThread = null
                reached.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
            return copy
        }
    }

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `a read overlapping a state change does not pair the newer state with the older raw value`() {
        val prefs = GatedPrefs()
        val store = ProtectedPrefsStore(prefs, JvmPrefsCrypto())
        val writer = EnforcementStateStore(prefs, store)
        writer.setSecurityState(SecurityState.ARMED_COMPLIANT)
        val olderFile = HashMap(prefs.all)
        writer.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        // The reader's cache is warm for the COUNTDOWN raw value (from its constructor),
        // so its read must miss once the older file is back.
        val reader = EnforcementStateStore(prefs, store)
        putBack(prefs, olderFile)

        val thread = Thread { reader.getSecurityState() }
        prefs.gateThread = thread
        thread.start()
        assertTrue("reader must reach its raw snapshot", prefs.reached.await(5, TimeUnit.SECONDS))
        // The reader holds a snapshot of the older value; a state change lands before it decodes.
        writer.setSecurityState(SecurityState.ALARM_ACTIVE)
        prefs.release.countDown()
        thread.join(5_000)
        assertTrue("reader must finish", !thread.isAlive)

        putBack(prefs, olderFile)

        assertEquals(
            "the restored state must be read, not the cached newer state",
            SecurityState.ARMED_COMPLIANT,
            reader.getSecurityState()
        )
    }

    private fun putBack(prefs: GatedPrefs, file: Map<String, Any?>) {
        val editor = prefs.edit().clear()
        file.forEach { (key, value) -> editor.putString(key, value as String) }
        assertTrue(editor.commit())
    }
}
