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
 */package com.airgate.domain.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Which setting changes weaken an armed watchdog and so need the Armed PIN. */
class ArmedWeakeningTest {

    private val armed = AppConfig(
        isEnabled = true,
        dryRunMode = false,
        aggressiveMode = true,
        deviceProtectionAlarmEnabled = true,
        includeFRPData = true
    )

    private val weakening = mapOf(
        "pausing" to armed.copy(isEnabled = false),
        "Dry-Run on" to armed.copy(dryRunMode = true),
        "Paranoid preset off" to armed.copy(aggressiveMode = false),
        "Threat Limit raised" to armed.copy(wipeThreshold = armed.wipeThreshold + 1),
        "Grace Window raised" to armed.copy(graceWindowSeconds = armed.graceWindowSeconds + 30),
        "Safety Net cadence raised" to armed.copy(safetyNetIntervalMinutes = armed.safetyNetIntervalMinutes + 1),
        "Clock Skew Tolerance raised" to armed.copy(clockSkewToleranceMinutes = armed.clockSkewToleranceMinutes + 1),
        "Device Protection alarms off" to armed.copy(deviceProtectionAlarmEnabled = false),
        "FRP reset data off" to armed.copy(includeFRPData = false),
        "self-tamper response milder" to armed.copy(selfTamperTier = ResponseTier.ALARM_STREAK),
        "debugging block off" to armed.copy(blockDebuggingFeatures = false)
    )

    private val strengthening = mapOf(
        "Dry-Run off" to armed.copy(dryRunMode = false),
        "Threat Limit lowered" to armed.copy(wipeThreshold = armed.wipeThreshold - 1),
        "Grace Window lowered" to armed.copy(graceWindowSeconds = 0),
        "Safety Net cadence lowered" to armed.copy(safetyNetIntervalMinutes = 1),
        "Clock Skew Tolerance lowered" to armed.copy(clockSkewToleranceMinutes = 1),
        "alarm pacing changed" to armed.copy(notificationsPerBreach = 2, notificationTailMinutes = 1440),
        "unchanged" to armed
    )

    @Test
    fun `every weakening change of an armed config needs the PIN`() {
        weakening.forEach { (name, next) -> assertTrue(name, armed.isWeakenedBy(next)) }
    }

    @Test
    fun `a change that only strengthens needs no PIN`() {
        strengthening.forEach { (name, next) -> assertFalse(name, armed.isWeakenedBy(next)) }
        assertFalse(
            "a stricter self-tamper response",
            armed.copy(selfTamperTier = ResponseTier.ALARM_STREAK).isWeakenedBy(armed)
        )
    }

    @Test
    fun `no change of a paused config needs the PIN`() {
        val paused = armed.copy(isEnabled = false)
        weakening.values.forEach { next -> assertFalse(paused.isWeakenedBy(next.copy(isEnabled = false))) }
    }

    @Test
    fun `the user guide lists every setting that needs the PIN while armed`() {
        val guide = listOf(File("../user-guide.md"), File("user-guide.md")).first { it.exists() }.readText()
        val section = guide.substringAfter("### Changes that need the Armed PIN", "")
        assertTrue("user-guide.md must have the gated-settings section", section.isNotEmpty())
        listOf(
            "Dry-Run Simulation Mode",
            "Paranoid Mode Preset",
            "Threat Limit",
            "Pre-Wipe Grace Window",
            "Safety Net Check Cadence",
            "Clock Skew Tolerance",
            "Device Protection Bypassed",
            "Include FRP Reset Data",
            "Self-Tamper Response",
            "Block Debugging Features"
        ).forEach { assertTrue("user guide must list $it", section.substringBefore("\n## ").contains(it)) }
    }

    @Test
    fun `rebase keeps a setting saved meanwhile and applies only the change's own settings`() {
        val base = AppConfig(isEnabled = true, blockDebuggingFeatures = false)
        val pending = base.copy(dryRunMode = true)
        val latest = base.copy(blockDebuggingFeatures = true, wipeThreshold = 2)

        assertEquals(latest.copy(dryRunMode = true), pending.rebase(base, onto = latest))
    }

    @Test
    fun `rebase onto an unchanged config is the change itself`() {
        val base = AppConfig(isEnabled = true)
        val pending = base.copy(graceWindowSeconds = 300, includeFRPData = false)

        assertEquals(pending, pending.rebase(base, onto = base))
    }
}
