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

package com.airgate.data.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KeystoreStateGenerationTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    @Test
    fun `the generation only moves up and keeps one alias`() {
        val keystore = KeystoreManager()
        assertNull(keystore.stateGeneration())

        keystore.recordStateGeneration(3)
        keystore.recordStateGeneration(2)
        keystore.recordStateGeneration(5)

        assertEquals(5L, KeystoreManager().stateGeneration())
        assertEquals(1, FakeAndroidKeyStore.Registry.keys.keys.count { it.startsWith("AirgateStateGen.") })
    }

    @Test
    fun `the clock floor only moves up and keeps one alias`() {
        val keystore = KeystoreManager()
        assertNull(keystore.clockFloor())

        keystore.recordClockFloor(60_000)
        keystore.recordClockFloor(30_000)
        keystore.recordClockFloor(900_000)

        assertEquals(900_000L, KeystoreManager().clockFloor())
        assertEquals(1, FakeAndroidKeyStore.Registry.keys.keys.count { it.startsWith("AirgateClockFloor.") })
        assertNull("the generation is a separate record", keystore.stateGeneration())
    }
}
