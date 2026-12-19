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

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class ReviewFollowUpStoreTest {

    private class GenerationCrypto(private val delegate: JvmPrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by delegate {
        var anchored = false
        var generation: Long? = null
        var records = 0
        override fun stateGeneration(): Long? = generation
        override fun recordStateGeneration(generation: Long) {
            records++
            if ((this.generation ?: 0L) < generation) this.generation = generation
        }
        override fun isStateAnchored(): Boolean = anchored
        override fun anchorState() {
            anchored = true
        }
    }

    private val prefs = InMemorySharedPreferences()
    private val crypto = GenerationCrypto()

    private fun repository() = SecurityStateRepository(prefs, crypto) { 0L }

    private fun snapshot(): Map<String, Any?> = HashMap(prefs.all)

    private fun restore(copy: Map<String, Any?>) {
        val editor = prefs.edit().clear()
        copy.forEach { (key, value) ->
            when (value) {
                is String -> editor.putString(key, value)
                is Long -> editor.putLong(key, value)
                is Int -> editor.putInt(key, value)
                is Boolean -> editor.putBoolean(key, value)
            }
        }
        editor.commit()
    }

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `an older file carrying the newer generation value latches tamper`() {
        val repository = repository()
        repository.saveConfig(AppConfig(dryRunMode = true))
        val old = snapshot()
        repository.saveConfig(AppConfig(dryRunMode = false))
        val newer = prefs.getString("protected_state_generation", null)!!

        restore(old + ("protected_state_generation" to newer))
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repository()

        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `opening a file ahead of the keystore records its generation`() {
        val repository = repository()
        repository.setStreak(1)
        val old = snapshot()
        ProtectedPrefsStore.awaitGenerationRecords()
        val recorded = crypto.generation
        repository.setStreak(2)
        ProtectedPrefsStore.awaitGenerationRecords()
        crypto.generation = recorded // the process died before the keystore moved

        repository()
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
        restore(old)
        repository()

        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `clearing the streak keeps a refused wipe and its banner`() {
        val repository = repository()
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setWipeRetryPending(true)

        repository.resetStreak()

        assertTrue(repository.isWipeRetryPending())
        assertEquals(SecurityState.ALARM_ACTIVE, repository.getSecurityState())
    }

    @Test
    fun `clearing the streak keeps a running countdown`() {
        val repository = repository()
        repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)

        repository.resetStreak()

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
    }

    @Test
    fun `clearing an absent alarm writes nothing`() {
        val repository = repository()
        repository.setStreak(1)
        ProtectedPrefsStore.awaitGenerationRecords()
        val before = crypto.records

        repository.clearPendingAlarm()
        ProtectedPrefsStore.awaitGenerationRecords()

        assertEquals(before, crypto.records)
    }
}
