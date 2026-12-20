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
 */package com.airgate.data.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** A PIN set now is keyed by a device key before PBKDF2; older records still verify. */
class PinKeyedHashTest {

    private fun mac(key: Byte): (ByteArray) -> ByteArray = { data ->
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(ByteArray(32) { key }, "HmacSHA256"))
            doFinal(data)
        }
    }

    private val salt = ByteArray(16) { it.toByte() }

    @Test
    fun `a keyed hash verifies only with the same device key`() {
        val device = PinManager(keyedMac = mac(1))
        val hash = device.hashPin("246810", salt, 1_000, PinManager.KEYED_ALGORITHM)

        assertTrue(device.verifyPin("246810", salt, hash, 1_000, PinManager.KEYED_ALGORITHM))
        assertFalse(device.verifyPin("246811", salt, hash, 1_000, PinManager.KEYED_ALGORITHM))
        assertFalse(
            "a copy of the record cannot be checked without the device key",
            PinManager(keyedMac = mac(2)).verifyPin("246810", salt, hash, 1_000, PinManager.KEYED_ALGORITHM)
        )
        assertFalse(
            "the keyed hash is not the plain PBKDF2 hash",
            device.verifyPin("246810", salt, hash, 1_000, PinManager.DEFAULT_ALGORITHM)
        )
    }

    @Test
    fun `an unusable device key fails the check without throwing`() {
        val broken = PinManager(keyedMac = { throw IllegalStateException("keystore unavailable") })
        assertFalse(broken.verifyPin("246810", salt, ByteArray(32), 1_000, PinManager.KEYED_ALGORITHM))
    }

    @Test
    fun `a plain record from an earlier version still verifies`() {
        val plain = PinManager().hashPin("246810", salt, 1_000, PinManager.DEFAULT_ALGORITHM)
        assertTrue(PinManager(keyedMac = mac(1)).verifyPin("246810", salt, plain, 1_000, PinManager.DEFAULT_ALGORITHM))
    }

    @Test
    fun `only a current keyed record needs no upgrade`() {
        assertTrue(PinManager.needsUpgrade(PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        assertTrue(PinManager.needsUpgrade(PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM))
        assertTrue(PinManager.needsUpgrade(PinManager.DEFAULT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        assertFalse(PinManager.needsUpgrade(PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
    }

    @Test
    fun `a check the device key cannot run is not a wrong pin`() {
        val salt = ByteArray(16) { it.toByte() }
        val hash = PinManager(keyedMac = mac(1)).hashPin("246810", salt, 1_000, PinManager.KEYED_ALGORITHM)
        val broken = PinManager(keyedMac = { throw IllegalStateException("keystore unavailable") })

        assertNull(broken.checkPin("246810", salt, hash, 1_000, PinManager.KEYED_ALGORITHM))
        assertEquals(false, PinManager(keyedMac = mac(1)).checkPin("135790", salt, hash, 1_000, PinManager.KEYED_ALGORITHM))
        assertEquals(true, PinManager(keyedMac = mac(1)).checkPin("246810", salt, hash, 1_000, PinManager.KEYED_ALGORITHM))
    }
}
