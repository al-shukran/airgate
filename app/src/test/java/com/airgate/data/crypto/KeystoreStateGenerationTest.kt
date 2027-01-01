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

    @Test
    fun `the refused clock anchor only moves up and keeps one alias`() {
        val keystore = KeystoreManager()
        val other = KeystoreManager(masterKeyAlias = "OtherMaster", hmacKeyAlias = "OtherHmac")
        assertNull(keystore.refusedClockAnchor())

        val latest = ClockAnchor(90_000, 3_000, "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0")
        keystore.recordRefusedClockAnchor(ClockAnchor(60_000, 60_000, null))
        assertEquals(ClockAnchor(60_000, 60_000, null), KeystoreManager().refusedClockAnchor())
        keystore.recordRefusedClockAnchor(latest)
        keystore.recordRefusedClockAnchor(ClockAnchor(30_000, 30_000, null))
        assertEquals(1, FakeAndroidKeyStore.Registry.keys.keys.count { it.startsWith("AirgateClockAnchor.") })

        other.recordRefusedClockAnchor(ClockAnchor(500_000, 1, null))
        assertEquals("another store keeps its own", latest, KeystoreManager().refusedClockAnchor())
        assertEquals(ClockAnchor(500_000, 1, null), other.refusedClockAnchor())
    }
}
