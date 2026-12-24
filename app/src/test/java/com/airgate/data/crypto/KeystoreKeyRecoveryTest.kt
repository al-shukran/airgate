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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.UnrecoverableKeyException
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * Every branch of [KeystoreKeyRecovery]: a key is created only when it is missing
 * and may be, and replaced only when it is damaged and the failure lasted. Any
 * other failed read is thrown, and no key is created or deleted.
 */
class KeystoreKeyRecoveryTest {

    private val keys = mutableMapOf<String, SecretKey>()
    private val generated = mutableListOf<String>()
    private val deleted = mutableListOf<String>()

    /** When set, a read throws it instead of returning the stored key. */
    private var readError: Throwable? = null

    /** The lookup fails: no alias is listed, and no key is found. */
    private var lookupFails = false

    /** Runs when the keystore is asked for its aliases. */
    private var onLookup: () -> Unit = {}

    /** The generated key is unreadable too. */
    private var generatedKeyFails = false

    private val recovery = KeystoreKeyRecovery(
        isListed = {
            onLookup()
            !lookupFails && it in keys
        },
        readSecretKey = {
            readError?.let { e -> throw e }
            keys[it].takeIf { !lookupFails }
        },
        deleteAlias = {
            deleted += it
            keys.remove(it)
        },
        generateKey = {
            generated += it
            if (!generatedKeyFails) readError = null
            keys[it] = key("new")
        }
    )

    private fun key(name: String): SecretKey = SecretKeySpec(name.toByteArray(Charsets.UTF_8), "AES")

    private fun assertThrownAndKept(vararg creations: KeyCreation) {
        val before = keys.toMap()
        creations.forEach { creation ->
            assertThrows("$creation", Exception::class.java) { recovery.ensureKey("k", creation) }
        }
        assertTrue("no key may be created: $generated", generated.isEmpty())
        assertTrue("no key may be deleted: $deleted", deleted.isEmpty())
        assertEquals(before, keys)
    }

    @Test
    fun missingKey_isCreated_whenNothingDependsOnIt() {
        assertEquals(key("new"), recovery.ensureKey("k", KeyCreation.MISSING))
        assertEquals(listOf("k"), generated)
        assertTrue(deleted.isEmpty())
    }

    @Test
    fun missingKey_isNotCreated_whenStoredValuesDependOnIt() = assertThrownAndKept(KeyCreation.NEVER)

    @Test
    fun missingKey_isCreated_onceTheFailureLasted() {
        assertEquals(key("new"), recovery.ensureKey("k", KeyCreation.REPLACE))
        assertEquals(listOf("k"), generated)
    }

    @Test
    fun healthyKey_isReturned() {
        val stored = key("stored")
        keys["k"] = stored

        KeyCreation.entries.forEach { assertSame(stored, recovery.ensureKey("k", it)) }

        assertTrue(generated.isEmpty())
        assertTrue(deleted.isEmpty())
    }

    @Test
    fun unreadableKey_isKept_atTheFirstFailure() {
        keys["k"] = key("stored")
        readError = UnrecoverableKeyException("could not be read")

        assertThrownAndKept(KeyCreation.NEVER, KeyCreation.MISSING)
    }

    @Test
    fun damagedKey_isReplaced_onceTheFailureLasted() {
        keys["k"] = key("stored")
        readError = UnrecoverableKeyException("damaged")

        assertEquals(key("new"), recovery.ensureKey("k", KeyCreation.REPLACE))

        assertEquals(listOf("k"), deleted)
        assertEquals(listOf("k"), generated)
    }

    @Test
    fun keystoreThatDoesNotAnswer_keepsTheKey() {
        keys["k"] = key("stored")
        lookupFails = true
        readError = UnrecoverableKeyException("could not be read")

        assertThrownAndKept(*KeyCreation.entries.toTypedArray())
    }

    @Test
    fun keystoreThatDoesNotProveItself_keepsTheKey() {
        keys["k"] = key("stored")
        readError = UnrecoverableKeyException("could not be read")
        onLookup = { throw IllegalStateException("the spare key could not be created") }

        assertThrownAndKept(KeyCreation.REPLACE)
        keys.clear()
        readError = null
        assertThrownAndKept(KeyCreation.REPLACE)
    }

    @Test
    fun keyThatReadsAgainAfterTheProof_isNotReplaced() {
        val stored = key("stored")
        keys["k"] = stored
        readError = UnrecoverableKeyException("could not be read")
        onLookup = { readError = null }

        assertSame(stored, recovery.ensureKey("k", KeyCreation.REPLACE))

        assertTrue(generated.isEmpty())
        assertTrue(deleted.isEmpty())
    }

    @Test
    fun oneFailedReadAfterTheProof_keepsTheKey() {
        val stored = key("stored")
        for (failure in listOf(UnrecoverableKeyException("could not be read"), null)) {
            var lookups = 0
            // Without an error, the key is not listed and not found.
            val once = KeystoreKeyRecovery(
                { ++lookups > 1 || failure != null },
                { if (lookups > 1) stored else failure?.let { e -> throw e } },
                { deleted += it },
                { generated += it }
            )
            assertSame(stored, once.ensureKey("k", KeyCreation.REPLACE))
        }

        assertTrue(generated.isEmpty())
        assertTrue(deleted.isEmpty())
    }

    @Test
    fun listedKeyThatIsNotFound_isKept() {
        val listedOnly = KeystoreKeyRecovery({ true }, { null }, { deleted += it }, { generated += it })

        KeyCreation.entries.forEach {
            assertThrows("$it", UnrecoverableKeyException::class.java) { listedOnly.ensureKey("k", it) }
        }

        assertTrue(generated.isEmpty())
        assertTrue(deleted.isEmpty())
    }

    @Test
    fun replacedKeyThatStillFails_isNotReplacedAgain() {
        keys["k"] = key("stored")
        readError = UnrecoverableKeyException("damaged")
        generatedKeyFails = true

        assertThrows(UnrecoverableKeyException::class.java) { recovery.ensureKey("k", KeyCreation.REPLACE) }

        assertEquals(listOf("k"), deleted)
        assertEquals(listOf("k"), generated)
    }

    @Test
    fun otherFailures_keepTheKey() {
        keys["k"] = key("stored")
        readError = IllegalStateException("keystore error")

        assertThrownAndKept(*KeyCreation.entries.toTypedArray())
    }
}
