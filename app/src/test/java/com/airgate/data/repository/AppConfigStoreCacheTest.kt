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
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.InMemorySharedPreferences
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The config cache pairs a built config with the raw stored values it was built
 * from. A read whose snapshot predates a concurrent save must not publish the
 * newer config against the older raw values: put back, those older values would
 * then be served as the newer config.
 */
class AppConfigStoreCacheTest {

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
    fun `a read overlapping a save does not pair the newer config with the older stored values`() {
        val prefs = GatedPrefs()
        val store = ProtectedPrefsStore(prefs, JvmPrefsCrypto())
        val older = AppConfig(wipeThreshold = 4)
        val newer = AppConfig(wipeThreshold = 9)
        AppConfigStore(prefs, store).saveConfig(older)
        val olderFile = HashMap(prefs.all)
        // A cold cache, as after a process start.
        val configStore = AppConfigStore(prefs, store)

        val reader = Thread { configStore.getConfig() }
        prefs.gateThread = reader
        reader.start()
        assertTrue("reader must reach its snapshot", prefs.reached.await(5, TimeUnit.SECONDS))
        // The reader holds a snapshot of the older values; a save lands before it builds.
        configStore.saveConfig(newer)
        prefs.release.countDown()
        reader.join(5_000)
        assertFalse("reader must finish", reader.isAlive)

        // An older readable copy of the file is put back.
        val editor = prefs.edit().clear()
        olderFile.forEach { (key, value) -> editor.putString(key, value as String) }
        assertTrue(editor.commit())

        assertEquals("the restored values must be read, not the cached newer config", older, configStore.getConfig())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
