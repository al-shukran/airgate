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

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test

/** The guard below the UI: an armed config is never weakened without the Armed PIN. */
class ArmedWeakeningSaveConfigTest {

    private lateinit var repository: SecurityStateRepository
    private val prefs = InMemorySharedPreferences()
    private val armed = AppConfig(isEnabled = true, dryRunMode = false, includeFRPData = true)

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repository = SecurityStateRepository(prefs, JvmPrefsCrypto()) { 0L }
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), 1, "PBKDF2WithHmacSHA256")
        assertEquals(armed, repository.saveConfig(armed))
    }

    @Test
    fun `a weakening change without the PIN leaves the stored config`() {
        listOf(
            armed.copy(isEnabled = false),
            armed.copy(dryRunMode = true),
            armed.copy(wipeThreshold = 9),
            armed.copy(includeFRPData = false),
            armed.copy(blockDebuggingFeatures = false)
        ).forEach { weaker ->
            assertEquals(armed, repository.saveConfig(weaker))
            assertEquals(armed, repository.getConfig())
        }
    }

    @Test
    fun `a weakening change with the PIN verified is saved`() {
        val weaker = armed.copy(dryRunMode = true, wipeThreshold = 9)
        assertEquals(weaker, repository.saveConfig(weaker, armedPinVerified = true))
        assertEquals(weaker, repository.getConfig())
    }

    @Test
    fun `with an unreadable PIN a pause is saved, so the owner is never left armed`() {
        prefs.edit().putString("pin_record", "enc:broken").commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        assertFalse(repository.saveConfig(armed.copy(isEnabled = false)).isEnabled)
        assertFalse(repository.saveConfig(armed.copy(dryRunMode = true)).isEnabled)
        assertFalse(repository.getConfig().isEnabled)
    }

    @Test
    fun `a strengthening change needs no PIN`() {
        val stronger = armed.copy(wipeThreshold = 1, graceWindowSeconds = 0)
        assertEquals(stronger, repository.saveConfig(stronger))
    }

    @Test
    fun `a paused config changes freely`() {
        val paused = armed.copy(isEnabled = false)
        repository.saveConfig(paused, armedPinVerified = true)
        val weaker = paused.copy(dryRunMode = true, wipeThreshold = 9)
        assertEquals(weaker, repository.saveConfig(weaker))
    }
}
