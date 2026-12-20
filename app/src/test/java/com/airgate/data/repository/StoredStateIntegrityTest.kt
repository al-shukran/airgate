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
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Deleted protected state must not read back as a fresh install. Each test
 * writes state through the repository, removes keys the way a file edit would,
 * and checks that the tamper flag is latched and nothing weaker than the
 * written state is reported. The last tests pin the paths that must stay
 * silent (fresh install, keys removed by the app itself).
 */
class StoredStateIntegrityTest {

    /** JVM crypto whose outside-the-file marker survives a prefs wipe, like a keystore alias. */
    private class AnchoringCrypto(private val delegate: JvmPrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by delegate {
        var anchored = false
        var failingAnchorWrites = 0
        var generation: Long? = null
        override fun stateGeneration(): Long? = generation
        override fun recordStateGeneration(generation: Long) {
            if ((this.generation ?: 0L) < generation) this.generation = generation
        }
        override fun isStateAnchored(): Boolean = anchored
        override fun anchorState() {
            if (failingAnchorWrites > 0) {
                failingAnchorWrites--
                throw IllegalStateException("keystore unavailable")
            }
            anchored = true
        }
    }

    private val prefs = InMemorySharedPreferences()
    private val crypto = AnchoringCrypto()

    private fun repository() = SecurityStateRepository(prefs, crypto) { 0L }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun savePin(repository: SecurityStateRepository) {
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        assertTrue(
            repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        )
    }

    private fun deleteKey(key: String) {
        prefs.edit().remove(key).apply()
    }

    @Test
    fun `deleting the pin record does not reopen first-run setup`() {
        val repository = repository()
        savePin(repository)
        ProtectedPrefsStore.consumeProcessTamperFlag()

        deleteKey("pin_record")

        val reopened = repository()
        assertTrue("a deleted PIN must still count as set", reopened.isPinSet())
        assertFalse(reopened.isPinUsable())
        assertTrue("deleting the PIN must latch tamper", reopened.consumeStateTamperFlag())
    }

    @Test
    fun `deleting the dry-run and enabled flags latches tamper and keeps a live device armed and live`() {
        val repository = repository()
        savePin(repository)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = false))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        deleteKey("config_is_enabled")
        deleteKey("config_dry_run_mode")

        val config = repository().getConfig()
        assertTrue("deleted config must latch tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        // The tamper response must not turn into a simulated wipe or a disarm.
        assertFalse("a deleted dry-run flag must not make a live device dry", config.dryRunMode)
        assertTrue("a deleted enabled flag must not disarm", config.isEnabled)
    }

    @Test
    fun `a corrupted dry-run flag stays dry`() {
        val repository = repository()
        savePin(repository)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        prefs.edit().putString("config_dry_run_mode", "enc:broken").apply()

        assertTrue("an unreadable dry-run flag must never lead to a real wipe", repository().getConfig().dryRunMode)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleting the streak or security state latches tamper`() {
        val repository = repository()
        repository.setStreak(2)
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        ProtectedPrefsStore.consumeProcessTamperFlag()

        deleteKey("streak")
        deleteKey("security_state")

        val reopened = repository()
        assertEquals(
            "a deleted security state must not read as compliant",
            SecurityState.ALARM_ACTIVE,
            reopened.getSecurityState()
        )
        reopened.getStreak()
        assertTrue(reopened.consumeStateTamperFlag())
    }

    @Test
    fun `deleting the whole preferences file is detected once state was written`() {
        val repository = repository()
        savePin(repository)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = false))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        prefs.edit().clear().apply()

        val reopened = repository()
        assertTrue("a wiped file must not read as a fresh install", reopened.isPinSet())
        assertFalse("a wiped file must not make a live device dry", reopened.getConfig().dryRunMode)
        assertTrue(reopened.consumeStateTamperFlag())
    }

    @Test
    fun `state written before the manifest existed is recorded on the next write`() {
        val repository = repository()
        savePin(repository)
        // An install from before the manifest: values present, no manifest, no marker.
        deleteKey("protected_key_manifest")
        crypto.anchored = false
        ProtectedPrefsStore.consumeProcessTamperFlag()

        val upgraded = repository()
        upgraded.setStreak(1)
        deleteKey("pin_record")

        val reopened = repository()
        assertTrue(reopened.isPinSet())
        assertFalse(reopened.isPinUsable())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a key deleted after an upgrade but before any new write is detected`() {
        savePin(repository())
        // An install from before the manifest: values present, no manifest, no marker.
        deleteKey("protected_key_manifest")
        crypto.anchored = false
        ProtectedPrefsStore.consumeProcessTamperFlag()

        repository() // the upgraded app starts and only reads
        deleteKey("pin_record")

        val reopened = repository()
        assertTrue(reopened.isPinSet())
        assertFalse(reopened.isPinUsable())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a marker that failed to be set is retried`() {
        crypto.failingAnchorWrites = 1
        savePin(repository())
        assertFalse("the first marker write failed", crypto.anchored)

        repository()
        assertTrue("opening the store again must retry the marker", crypto.anchored)

        ProtectedPrefsStore.consumeProcessTamperFlag()
        prefs.edit().clear().apply()
        assertTrue(repository().isPinSet())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a fresh install reads defaults without tamper`() {
        val repository = repository()

        assertFalse(repository.isPinSet())
        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(0, repository.getStreak())
        assertTrue("dry-run stays the fresh-install default", repository.getConfig().dryRunMode)
        assertFalse(repository.consumeStateTamperFlag())
    }

    @Test
    fun `keys the app removes itself never read as deleted`() {
        val repository = repository()
        savePin(repository)
        repository.setPendingAlarm(com.airgate.domain.model.PendingAlarm("C", "D", 1L, false))
        repository.clearPendingAlarm()
        repository.saveConfig(AppConfig(isEnabled = true))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        val reopened = repository()
        assertEquals(null, reopened.getPendingAlarm())
        reopened.getConfig()
        reopened.getStreak()
        reopened.getSecurityState()
        assertTrue(reopened.isPinUsable())
        assertFalse(reopened.consumeStateTamperFlag())
    }

    // --- An older copy of the whole file ---

    private fun snapshot(): Map<String, Any?> = HashMap(prefs.all)

    private fun restore(copy: Map<String, Any?>) {
        val editor = prefs.edit().clear()
        copy.forEach { (key, value) ->
            when (value) {
                is String -> editor.putString(key, value)
                is Int -> editor.putInt(key, value)
                is Long -> editor.putLong(key, value)
                is Boolean -> editor.putBoolean(key, value)
            }
        }
        editor.commit()
    }

    @Test
    fun `putting back an older copy of the file latches tamper`() {
        val repository = repository()
        savePin(repository)
        repository.saveConfig(AppConfig(isEnabled = false, dryRunMode = true))
        val older = snapshot()
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        restore(older)

        repository()
        assertTrue("an older copy of the file must latch tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an older copy from before the generation existed latches tamper`() {
        val repository = repository()
        savePin(repository)
        val older = snapshot().filterKeys { it != "protected_state_generation" }
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        restore(older)

        repository()
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `reopening the current file stays silent`() {
        val repository = repository()
        savePin(repository)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        repository.clearPendingAlarm()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        repository()

        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a crash before the outside generation moves stays silent`() {
        val repository = repository()
        savePin(repository)
        ProtectedPrefsStore.consumeProcessTamperFlag()
        // The file is one write ahead of the outside record, as after a crash
        // between the file commit and the keystore update.
        crypto.generation = crypto.generation!! - 1

        repository()

        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an install from before the generation is not judged`() {
        val repository = repository()
        savePin(repository)
        prefs.edit().remove("protected_state_generation").commit()
        crypto.generation = null
        ProtectedPrefsStore.consumeProcessTamperFlag()

        repository()

        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
