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

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import java.util.UUID
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The real Android Keystore accepts the spare key that comes before a key is created again. */
@RunWith(AndroidJUnit4::class)
class KeystoreKeyReplacementInstrumentedTest {

    @Test
    fun missingKeysAreCreatedAndReadableKeysKept() {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val aliases = List(2) { "AirgateTestKey.${UUID.randomUUID()}" }
        fun open() = KeystoreManager(aliases[0], aliases[1], KeyCreation.REPLACE)
        val aad = ByteArray(1)
        try {
            val (ciphertext, iv) = open().encrypt(byteArrayOf(7), aad)
            val mac = open().hmac(aad)

            assertArrayEquals(byteArrayOf(7), open().decrypt(ciphertext, iv, aad))
            assertArrayEquals(mac, open().hmac(aad))
            PinManager.ensurePinKey { true }
            assertFalse("a healthy PIN key is not damaged", PinManager.isPinKeyDamaged())
            assertTrue("a healthy PIN key is kept", PinManager.pinKeyExists())
            assertFalse("the spare key is deleted", "AirgateKeystoreProbe" in keyStore.aliases().toList())
        } finally {
            aliases.forEach { keyStore.deleteEntry(it) }
        }
    }
}
