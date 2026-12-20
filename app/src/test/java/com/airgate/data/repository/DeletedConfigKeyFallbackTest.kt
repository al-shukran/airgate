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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Deleting or corrupting the stored Armed or Dry-Run value cannot disarm the
 * watchdog or turn the tamper response of a live one into a simulated wipe; on
 * a device that was not live, it never makes a wipe real.
 */
class DeletedConfigKeyFallbackTest {

    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private val live = AppConfig(isEnabled = true, dryRunMode = false)

    private fun store() = AppConfigStore(prefs, ProtectedPrefsStore(prefs, crypto))

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun damage(vararg keys: String, corrupt: Boolean) {
        val editor = prefs.edit()
        keys.forEach { if (corrupt) editor.putString(it, "enc:broken") else editor.remove(it) }
        editor.commit()
    }

    @Test
    fun `deleting the keys of a live armed config keeps it armed and live`() {
        store().saveConfig(live)
        damage("config_is_enabled", "config_dry_run_mode", corrupt = false)

        val read = store().getConfig()
        assertTrue("still armed", read.isEnabled)
        assertFalse("still live", read.dryRunMode)
        assertTrue("the deletion latches tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `corrupting the keys of a live armed config keeps it armed and live`() {
        store().saveConfig(live)
        damage("config_is_enabled", "config_dry_run_mode", corrupt = true)

        val read = store().getConfig()
        assertTrue(read.isEnabled)
        assertFalse(read.dryRunMode)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleting the keys of a dry-run config keeps it armed and never makes a wipe real`() {
        store().saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        damage("config_is_enabled", "config_dry_run_mode", corrupt = false)

        val read = store().getConfig()
        assertTrue(read.dryRunMode)
        assertTrue("still armed", read.isEnabled)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `corrupting the Armed value of a dry-run config keeps it armed and dry`() {
        store().saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        damage("config_is_enabled", corrupt = true)

        val read = store().getConfig()
        assertTrue(read.isEnabled)
        assertTrue(read.dryRunMode)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleting the Armed value of a paused config arms it`() {
        store().saveConfig(AppConfig(isEnabled = false, dryRunMode = true))
        damage("config_is_enabled", corrupt = false)

        val read = store().getConfig()
        assertTrue("a deleted Armed value never disarms", read.isEnabled)
        assertTrue(read.dryRunMode)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleting the Armed value of a paused live config arms it dry`() {
        store().saveConfig(live.copy(isEnabled = false))
        damage("config_is_enabled", corrupt = false)

        val read = store().getConfig()
        assertTrue("a deleted Armed value never disarms", read.isEnabled)
        assertTrue("a paused config never becomes a real wipe", read.dryRunMode)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `corrupting the Armed value of a paused live config arms it dry`() {
        store().saveConfig(live.copy(isEnabled = false))
        damage("config_is_enabled", corrupt = true)

        val read = store().getConfig()
        assertTrue(read.isEnabled)
        assertTrue("a paused config never becomes a real wipe", read.dryRunMode)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an older readable dry copy cannot make a live device dry`() {
        val configs = store()
        configs.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        val dryCopy = prefs.all.filterKeys { it.startsWith("config_") }
        configs.saveConfig(live)

        val editor = prefs.edit()
        dryCopy.forEach { (key, value) -> editor.putString(key, value as String) }
        editor.commit()

        val read = store().getConfig()
        assertTrue(read.isEnabled)
        assertFalse(read.dryRunMode)
    }

    @Test
    fun `a dry-run save is refused while the marker cannot be cleared`() {
        val configs = store()
        configs.saveConfig(live)
        crypto.failClear = true

        configs.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))

        assertTrue(crypto.liveArmed)
        assertEquals(live, store().getConfig())
    }

    @Test
    fun `pausing clears the marker`() {
        val configs = store()
        configs.saveConfig(live)
        configs.saveConfig(live.copy(isEnabled = false))
        damage("config_is_enabled", "config_dry_run_mode", corrupt = false)

        assertFalse(crypto.liveArmed)
        assertTrue("without the marker a deleted Dry-Run value reads dry", store().getConfig().dryRunMode)
    }

    @Test
    fun `a live config stored before the marker existed gains it on read`() {
        store().saveConfig(live)
        crypto.liveArmed = false

        assertEquals(live, store().getConfig())
        damage("config_dry_run_mode", corrupt = false)

        assertFalse(store().getConfig().dryRunMode)
    }

    private val enforcementKeys = arrayOf(
        "config_wipe_threshold", "config_grace_window_secs", "config_safety_net_mins", "config_clock_skew_mins",
        "config_include_frp", "config_device_protection_alarm", "config_aggressive_mode", "config_block_debugging_features"
    )

    private val lenient = AppConfig(
        isEnabled = false,
        wipeThreshold = 7,
        graceWindowSeconds = 300,
        safetyNetIntervalMinutes = 30,
        clockSkewToleranceMinutes = 10,
        includeFRPData = false,
        deviceProtectionAlarmEnabled = false,
        aggressiveMode = false,
        blockDebuggingFeatures = false
    )

    private fun assertStrictest(read: AppConfig) {
        assertEquals(1, read.wipeThreshold)
        assertEquals(0, read.graceWindowSeconds)
        assertEquals(1, read.safetyNetIntervalMinutes)
        assertEquals(1, read.clockSkewToleranceMinutes)
        assertTrue(read.includeFRPData)
        assertTrue(read.deviceProtectionAlarmEnabled)
        assertTrue(read.aggressiveMode)
        assertTrue(read.blockDebuggingFeatures)
        assertTrue("the damage latches tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleted enforcement settings read as the strictest values`() {
        store().saveConfig(lenient)
        damage(*enforcementKeys, corrupt = false)

        assertStrictest(store().getConfig())
    }

    @Test
    fun `corrupted enforcement settings read as the strictest values`() {
        store().saveConfig(lenient)
        damage(*enforcementKeys, corrupt = true)

        assertStrictest(store().getConfig())
    }

    @Test
    fun `enforcement settings never written read as the defaults`() {
        val read = store().getConfig()

        assertEquals(AppConfig(), read)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
