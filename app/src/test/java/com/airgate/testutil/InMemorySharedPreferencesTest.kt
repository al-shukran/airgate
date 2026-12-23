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

package com.airgate.testutil

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import kotlin.concurrent.thread

/**
 * The stores are tested against this fake while the protected-writes thread
 * writes to it, so it has to be as thread-safe as the real SharedPreferences.
 */
class InMemorySharedPreferencesTest {

    @Test
    fun `a stored value is never missed while another thread writes`() {
        repeat(200) {
            val prefs = InMemorySharedPreferences()
            prefs.edit().putString("stored", "value").commit()
            val writer = thread { repeat(2_000) { prefs.edit().putString("key$it", "x").commit() } }
            var missed = 0
            while (writer.isAlive) if (prefs.getString("stored", null) == null) missed++
            writer.join()
            assertEquals(0, missed)
        }
    }

    @Test
    fun `all is a snapshot`() {
        val prefs = InMemorySharedPreferences()
        val before = prefs.all
        prefs.edit().putString("later", "x").commit()
        assertFalse("later" in before)
    }
}
