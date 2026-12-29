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
 */package com.airgate.data.repository

import com.airgate.data.crypto.PinManager
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.ui.components.AuthPinSubmitDecision
import com.airgate.ui.components.decideAuthPinSubmit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A Keystore that fails while the PIN is read leaves the PIN unchecked: it is
 * not a lost PIN, unlocks nothing and changes no stored setting.
 */
class PinCheckOnKeystoreErrorTest {

    private val prefs = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()
    private var pinKeyFails = false
    private var keyReadFails = false

    private val live = AppConfig(isEnabled = true, dryRunMode = false)

    @Before
    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun open() = SecurityStateRepository(
        prefs,
        crypto,
        pinKeyAvailable = {
            if (pinKeyFails) throw java.security.KeyStoreException("keystore busy")
            if (keyReadFails) throw java.security.UnrecoverableKeyException("read failed")
            true
        },
        elapsedRealtimeProvider = { 5_000L }
    )

    private fun savePin(repository: SecurityStateRepository, fill: Byte = 1, currentPinVerified: Boolean = false) = repository.savePin(
        ByteArray(32) { fill }, ByteArray(16), PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM, currentPinVerified
    )

    /** A PIN set over another one without it: it waits for an audit check to answer how it was set. */
    private fun waiting(): SecurityStateRepository = armed().also {
        assertTrue(savePin(it, fill = 2))
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun armed(): SecurityStateRepository = open().also {
        assertTrue(savePin(it))
        assertEquals(live, it.saveConfig(live))
        assertEquals(live, it.getConfig())
    }

    private fun submit(repository: SecurityStateRepository) =
        decideAuthPinSubmit(repository, { _, _, _, _, _ -> true }, "246810")

    private fun assertNotChecked(repository: SecurityStateRepository) {
        assertEquals(AuthPinSubmitDecision.CheckFailed, submit(repository))
        assertFalse(repository.isPinUsable())
        assertFalse("a Keystore failure is no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    /** Puts [value] in the file as 0.1.4 stored a PIN record: the mark, then the record or "lost". */
    private fun storedBy014(value: String): SecurityStateRepository {
        assertTrue(ProtectedPrefsStore(prefs, crypto).protectedPutAll(listOf("pin_record" to value)))
        ProtectedPrefsStore.consumeProcessTamperFlag()
        return open()
    }

    private val record014 = "v1:AAAAAAAAAAAAAAAAAAAAAA==:600000:" +
        "S2V5c3RvcmVIbWFjU0hBMjU2K1BCS0RGMldpdGhIbWFjU0hBMjU2:" +
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

    @Test
    fun `an unanswered record of 0_1_4 waits for an audit check and reads a damaged key as lost`() {
        val repository = storedBy014("unanswered:$record014")
        assertTrue(repository.readPin() is StoredPin.Usable)
        assertTrue("an audit check has to answer it", repository.consumeStateTamperFlag())
        keyReadFails = true
        assertEquals(StoredPin.Lost, repository.readPin())

        keyReadFails = false
        repository.answerTamper()
        assertFalse("it was answered", repository.consumeStateTamperFlag())
        assertTrue(repository.readPin() is StoredPin.Usable)
        keyReadFails = true
        assertEquals("the mark is gone", StoredPin.CouldNotCheck, repository.readPin())
    }

    @Test
    fun `an answered record of 0_1_4 starts no response again`() {
        val repository = storedBy014("answered:$record014")
        assertTrue(repository.readPin() is StoredPin.Usable)
        assertFalse(repository.consumeStateTamperFlag())
        keyReadFails = true
        assertEquals(StoredPin.Lost, repository.readPin())
        assertTrue(savePin(repository, fill = 3))
        assertFalse("a PIN set over an answered loss", repository.consumeStateTamperFlag())
    }

    @Test
    fun `a given up PIN of 0_1_4 stays lost with its mark`() {
        for ((value, waits) in listOf("unanswered:lost" to true, "answered:lost" to false)) {
            val repository = storedBy014(value)
            assertEquals(value, StoredPin.Lost, repository.readPin())
            assertFalse(value, ProtectedPrefsStore.consumeProcessTamperFlag())
            assertEquals(value, waits, repository.consumeStateTamperFlag())
        }
    }

    @Test
    fun `a failed key lookup leaves the PIN unchecked`() {
        val repository = armed()
        pinKeyFails = true
        assertNotChecked(repository)

        pinKeyFails = false
        assertEquals(AuthPinSubmitDecision.Unlock, submit(repository))
    }

    @Test
    fun `a record whose MAC cannot be computed leaves the PIN unchecked`() {
        val repository = armed()
        crypto.failMacFor += "pin_record"
        assertNotChecked(repository)

        crypto.failMacFor.clear()
        assertEquals(AuthPinSubmitDecision.Unlock, submit(repository))
    }

    @Test
    fun `a record that cannot be decrypted leaves the PIN unchecked`() {
        val repository = armed()
        crypto.failDecryptFor += "pin_record"
        assertNotChecked(repository)
    }

    @Test
    fun `a record of an earlier version that cannot be read leaves the PIN unchecked`() {
        val store = ProtectedPrefsStore(prefs, crypto)
        prefs.edit()
            .putString("pin_hash", store.protectString("pin_hash", "AQID"))
            .putString("pin_salt", store.protectString("pin_salt", "BAUG"))
            .commit()
        val repository = open()
        assertEquals(AuthPinSubmitDecision.Unlock, submit(repository))

        crypto.failMacFor += "pin_salt"
        assertNotChecked(repository)
    }

    @Test
    fun `a missing record with an unreadable manifest leaves the PIN unchecked`() {
        armed()
        prefs.edit().remove("pin_record").commit()
        val repository = open()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        crypto.failMacFor += "protected_key_manifest"
        // A new instance holds no decoded manifest.
        assertNotChecked(open().also { ProtectedPrefsStore.consumeProcessTamperFlag() })

        crypto.failMacFor.clear()
        assertEquals("a deleted record is lost", AuthPinSubmitDecision.PinUnreadable, submit(repository))
    }

    @Test
    fun `an empty file is no first run while the marker cannot be read`() {
        armed()
        prefs.edit().clear().commit()
        crypto.failMarkers = true
        val repository = open()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        assertNotChecked(repository)
    }

    @Test
    fun `a stricter save while the PIN cannot be checked keeps the stored config`() {
        val repository = armed()
        pinKeyFails = true

        assertEquals(live, repository.saveConfig(live.copy(wipeThreshold = 1)))
        assertEquals(live, open().getConfig())
    }

    @Test
    fun `a weaker save while the PIN record cannot be read keeps the stored config`() {
        val repository = armed()
        crypto.failMacFor += "pin_record"

        assertEquals(live, repository.saveConfig(live.copy(isEnabled = false)))
        assertEquals(live, repository.saveConfig(live.copy(dryRunMode = true)))
        crypto.failMacFor.clear()
        assertEquals(live, open().getConfig())
    }

    @Test
    fun `a save while the stored config cannot be read keeps it`() {
        armed()
        val repository = open()
        crypto.failDecryptFor += "config_dry_run_mode"
        crypto.failMarkers = true

        repository.saveConfig(live.copy(dryRunMode = true))

        crypto.failDecryptFor.clear()
        crypto.failMarkers = false
        assertEquals(live, open().getConfig())
    }

    @Test
    fun `one failed key read leaves a waiting PIN unchecked`() {
        val repository = waiting()
        keyReadFails = true

        assertEquals(StoredPin.CouldNotCheck, repository.readPin())
        assertFalse("it is not given up", repository.releasePinKey())
        assertTrue(savePin(repository, fill = 3))
        assertTrue("setting one without the old one is still noticed", ProtectedPrefsStore.consumeProcessTamperFlag())

        keyReadFails = false
        assertTrue(repository.readPin() is StoredPin.Usable)
    }

    @Test
    fun `a response decided while a waiting PIN cannot be checked does not mark it lost`() {
        val repository = waiting()
        pinKeyFails = true
        assertTrue(repository.consumeStateTamperFlag())
        repository.answerTamper()
        pinKeyFails = false

        keyReadFails = true
        assertEquals(StoredPin.CouldNotCheck, repository.readPin())
        assertFalse("it was answered", repository.consumeStateTamperFlag())
    }

    @Test
    fun `a waiting PIN whose key an audit check found damaged is lost`() {
        val repository = waiting()
        keyReadFails = true

        repository.markPinLoss(keyDamaged = true)

        assertEquals(StoredPin.Lost, repository.readPin())
    }

    @Test
    fun `no PIN is saved while the mark of a waiting one cannot be read`() {
        val repository = waiting()
        crypto.failDecryptFor += "pin_record"

        assertFalse(savePin(repository, fill = 3, currentPinVerified = true))

        crypto.failDecryptFor.clear()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        assertTrue("it still waits", repository.consumeStateTamperFlag())
    }

    @Test
    fun `a PIN replaced without the old one latches tamper`() {
        val repository = armed()
        assertFalse("the first PIN is no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())

        assertTrue(savePin(repository, fill = 2))

        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
