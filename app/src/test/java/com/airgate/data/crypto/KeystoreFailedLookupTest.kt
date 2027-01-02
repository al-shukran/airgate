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
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.StoredPin
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import java.security.KeyStore
import java.security.ProviderException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * On a phone a keystore lookup that fails finds no alias and lists none. Every
 * value the app holds as an alias is then unread, not missing: the read throws
 * and nothing is created, replaced or removed. One test per value.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreFailedLookupTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    /** Runs [act] while lookups fail: it must throw and change no key. */
    private fun assertUnread(act: () -> Unit) {
        val before = HashMap(FakeAndroidKeyStore.Registry.keys)
        FakeAndroidKeyStore.failLookups()
        try {
            assertThrows(Exception::class.java) { act() }
        } finally {
            FakeAndroidKeyStore.failLookups(false)
        }
        assertEquals(before, HashMap(FakeAndroidKeyStore.Registry.keys))
    }

    @Test
    fun `the state marker`() {
        val keystore = KeystoreManager()
        assertFalse(keystore.isStateAnchored())
        keystore.anchorState()

        assertUnread { keystore.isStateAnchored() }
        assertUnread { keystore.anchorState() }

        assertTrue(keystore.isStateAnchored())
    }

    @Test
    fun `the live-armed marker`() {
        val keystore = KeystoreManager()
        assertFalse(keystore.isLiveArmed())
        keystore.recordLiveArmed(true)

        assertUnread { keystore.isLiveArmed() }
        assertUnread { keystore.recordLiveArmed(false) }
        assertUnread { keystore.recordLiveArmed(true) }

        assertTrue(keystore.isLiveArmed())
    }

    @Test
    fun `the wipe deadline`() {
        val keystore = KeystoreManager()
        assertNull(keystore.wipeDeadline())
        assertNull(keystore.wipeDeadlineLive())
        keystore.recordWipeDeadline(60_000, live = true)

        assertUnread { keystore.wipeDeadline() }
        assertUnread { keystore.wipeDeadlineLive() }
        assertUnread { keystore.recordWipeDeadline(0) }
        assertUnread { keystore.recordWipeDeadline(90_000) }

        assertEquals(60_000L, keystore.wipeDeadline())
        assertEquals(true, keystore.wipeDeadlineLive())
    }

    @Test
    fun `a new wipe deadline whose key cannot be created keeps the earlier one`() {
        val keystore = KeystoreManager()
        keystore.recordWipeDeadline(60_000)

        FakeAndroidKeyStore.failKeyUse()
        assertThrows(Exception::class.java) { keystore.recordWipeDeadline(90_000) }
        // Recorded already: no key is needed.
        keystore.recordWipeDeadline(60_000)
        FakeAndroidKeyStore.failKeyUse(false)

        assertEquals(60_000L, keystore.wipeDeadline())
        keystore.recordWipeDeadline(90_000)
        assertEquals(90_000L, keystore.wipeDeadline())
        keystore.recordWipeDeadline(70_000)
        assertEquals("an earlier deadline replaces a later one", 70_000L, keystore.wipeDeadline())
        keystore.recordWipeDeadline(0)
        assertNull(keystore.wipeDeadline())
    }

    @Test
    fun `the write generation`() {
        val keystore = KeystoreManager()
        keystore.recordStateGeneration(7)

        assertUnread { keystore.stateGeneration() }
        assertUnread { keystore.recordStateGeneration(3) }

        assertEquals(7L, keystore.stateGeneration())
    }

    @Test
    fun `the clock floor`() {
        val keystore = KeystoreManager()
        keystore.recordClockFloor(5_000_000)

        assertUnread { keystore.clockFloor() }
        assertUnread { keystore.recordClockFloor(60_000) }

        assertEquals(5_000_000L, keystore.clockFloor())
    }

    @Test
    fun `the refused clock anchor`() {
        val keystore = KeystoreManager()
        val anchor = ClockAnchor(5_000_000, 60_000, "boot")
        keystore.recordRefusedClockAnchor(anchor)

        assertUnread { keystore.refusedClockAnchor() }
        assertUnread { keystore.recordRefusedClockAnchor(ClockAnchor(6_000_000, 70_000, "boot")) }

        assertEquals(anchor, keystore.refusedClockAnchor())
    }

    @Test
    fun `the pending tamper mark`() {
        val keystore = KeystoreManager()
        assertFalse(keystore.isTamperPending())
        keystore.recordTamperPending()
        assertTrue(keystore.isTamperPending())

        assertUnread { keystore.isTamperPending() }
        assertUnread { keystore.recordTamperPending() }
        assertUnread { keystore.answerTamperPending() }

        assertTrue(keystore.isTamperPending())
        keystore.answerTamperPending()
        assertFalse(keystore.isTamperPending())
    }

    @Test
    fun `an initialization interrupted before its marker is made is not a pending tamper`() {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.deleteEntry("AirgateTamperInit")
        keyStore.deleteEntry("AirgateTamperClear")
        var interrupted = false
        FakeAndroidKeyStore.Registry.onGenerate = { alias ->
            if (alias == "AirgateTamperClear" && !interrupted) {
                interrupted = true
                throw ProviderException("the process ended")
            }
        }
        try {
            assertThrows(Exception::class.java) { KeystoreManager() }
        } finally {
            FakeAndroidKeyStore.Registry.onGenerate = {}
        }
        assertTrue(interrupted)
        assertFalse("a fresh install cut short is no tamper", KeystoreManager().isTamperPending())
    }

    @Test
    fun `the PIN key`() {
        KeystoreManager()
        assertFalse(PinManager.pinKeyExists())
        PinManager.ensurePinKey { true }

        assertUnread { PinManager.pinKeyExists() }

        assertTrue(PinManager.pinKeyExists())
    }

    @Test
    fun `settings and PIN are read again once lookups work`() {
        val prefs = InMemorySharedPreferences()
        val keystore = KeystoreManager()
        fun open() = SecurityStateRepository(prefs, keystore, elapsedRealtimeProvider = { 5_000L })
        val live = AppConfig(isEnabled = true, dryRunMode = false)
        val salt = ByteArray(16) { 6 }
        ProtectedPrefsStore.consumeProcessTamperFlag()
        val hash = PinManager().hashNewPin("135790", salt) { true }
        assertTrue(open().savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        assertEquals(live, open().saveConfig(live, armedPinVerified = true))

        FakeAndroidKeyStore.failLookups()
        val repository = open()
        assertNull(repository.readConfig())
        assertEquals(StoredPin.CouldNotCheck, repository.readPin())
        FakeAndroidKeyStore.failLookups(false)

        assertEquals(live, repository.readConfig())
        assertTrue(repository.isPinUsable())
        assertFalse("a failed lookup is not tamper", repository.consumeStateTamperFlag())
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }
}
