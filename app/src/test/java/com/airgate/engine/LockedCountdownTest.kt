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
 */package com.airgate.engine

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.WipeResult
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The countdown before the first unlock, on the device-protected record alone:
 * time left is set again exactly, a passed deadline runs a real wipe once, a
 * simulated countdown runs nothing, and a restart (another boot id, the
 * elapsed clock back at 0) neither restarts nor drops the countdown.
 */
@RunWith(AndroidJUnit4::class)
class LockedCountdownTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private class DummyContext : android.content.ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
    }

    private class RecordingScheduler : GraceWipeScheduler(DummyContext(), { 0L }) {
        val delays = mutableListOf<Long>()
        override fun scheduleDelay(delayMs: Long): WipeScheduleResult {
            delays += delayMs
            return WipeScheduleResult.EXACT_SCHEDULED
        }
    }

    private val prefs = InMemorySharedPreferences()
    private var boot = 7
    private var elapsed = 500_000L
    private fun countdown() = LockedBootCountdown(prefs, { boot }, { elapsed }) { "boot-$boot" }

    private val scheduler = RecordingScheduler()
    private val wipes = mutableListOf<AppConfig>()
    private var result = WipeResult.ACCEPTED
    private fun run() = LockedCountdown.run(countdown(), scheduler, { wipes += it; result })

    /** A restart: a new boot id, and the elapsed clock starts again near 0. */
    private fun restart(bootTimeMs: Long = 20_000L) {
        boot++
        elapsed = bootTimeMs
    }

    @Test
    fun noRecord_doesNothing() {
        run()

        assertTrue(scheduler.delays.isEmpty())
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun timeLeftAfterARestart_isSetAgainForExactlyThatTime() {
        countdown().record(wipeDeadline = 1L, remainingMs = 120_000L, live = true, includeFrp = false)
        elapsed += 30_000L
        countdown().checkpoint()
        restart(bootTimeMs = 20_000L)

        run()

        // 120 s - 30 s before the restart - 20 s of boot.
        assertEquals(listOf(70_000L), scheduler.delays)
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun repeatedRestarts_keepTheTimeOfEachLockedBoot() {
        countdown().record(wipeDeadline = 1L, remainingMs = 60_000L, live = true, includeFrp = false)
        restart(bootTimeMs = 20_000L)
        run()
        restart(bootTimeMs = 20_000L)
        run()

        assertEquals(listOf(40_000L, 20_000L), scheduler.delays)
    }

    @Test
    fun recordingTheSameCountdownAgain_neverExtendsIt() {
        countdown().record(wipeDeadline = 1L, remainingMs = 60_000L, live = true, includeFrp = false)
        countdown().record(wipeDeadline = 1L, remainingMs = 90_000L, live = true, includeFrp = false)

        assertEquals(60_000L, countdown().pending()?.remainingMs)
    }

    @Test
    fun recordingAnotherCountdown_replacesTheOldOne() {
        countdown().record(wipeDeadline = 1L, remainingMs = 5_000L, live = true, includeFrp = false)
        countdown().record(wipeDeadline = 2L, remainingMs = 90_000L, live = true, includeFrp = false)

        assertEquals(90_000L, countdown().pending()?.remainingMs)
    }

    @Test
    fun aPassedDeadline_runsTheRealWipeWithTheRecordedScope() {
        countdown().record(wipeDeadline = 1L, remainingMs = 10_000L, live = true, includeFrp = true)
        restart(bootTimeMs = 25_000L)

        run()

        assertEquals(1, wipes.size)
        assertEquals(false, wipes.single().dryRunMode)
        assertEquals(true, wipes.single().includeFRPData)
        assertTrue(scheduler.delays.isEmpty())
    }

    @Test
    fun aPassedDeadline_usesTheModeKeptOutsideOverAFlippedRecord() {
        // A real countdown whose record flag was flipped to simulated.
        countdown().record(wipeDeadline = 1L, remainingMs = 0L, live = false, includeFrp = false)
        LockedCountdown.run(countdown(), scheduler, { wipes += it; result }) { true }

        assertEquals(1, wipes.size)
        assertEquals(false, wipes.single().dryRunMode)

        // A simulated countdown whose record flag was flipped to real.
        wipes.clear()
        countdown().record(wipeDeadline = 1L, remainingMs = 0L, live = true, includeFrp = false)
        LockedCountdown.run(countdown(), scheduler, { wipes += it; result }) { false }

        assertTrue(wipes.isEmpty())
    }

    @Test
    fun aPassedDeadline_usesTheKeystoreModeWhenTheRecordDeadlineWasEdited() {
        for (keystoreLive in listOf(true, false)) for (edit in listOf("zeroed", "mismatched")) {
            val name = "keystoreLive=$keystoreLive $edit"
            prefs.edit().clear().commit()
            wipes.clear()
            KeystoreManager().recordWipeDeadline(128L, live = keystoreLive)
            // The record of that countdown with its mode flag flipped and its pairing deadline edited.
            countdown().record(wipeDeadline = 128L, remainingMs = 0L, live = !keystoreLive, includeFrp = false)
            prefs.edit().putLong("countdown_wipe_deadline", if (edit == "zeroed") 0L else 999L).commit()

            run()

            if (keystoreLive) {
                assertEquals(name, 1, wipes.size)
                assertEquals(name, false, wipes.single().dryRunMode)
            } else {
                assertTrue(name, wipes.isEmpty())
            }
        }
    }

    @Test
    fun aSimulatedCountdown_runsNoWipe() {
        countdown().record(wipeDeadline = 1L, remainingMs = 10_000L, live = false, includeFrp = false)
        restart(bootTimeMs = 25_000L)

        run()

        assertTrue(wipes.isEmpty())
        assertTrue(scheduler.delays.isEmpty())
    }

    @Test
    fun aCountdownWithoutARecordedMode_runsNoWipe() {
        countdown().record(wipeDeadline = 1L, remainingMs = 10_000L, live = true, includeFrp = false)
        countdown().record(wipeDeadline = 1L, remainingMs = 10_000L, live = null, includeFrp = false)
        restart(bootTimeMs = 25_000L)

        run()

        assertEquals("not read as simulated", null, countdown().pending()?.live)
        assertTrue(wipes.isEmpty())
        assertTrue(scheduler.delays.isEmpty())
    }

    @Test
    fun aRefusedWipe_isTriedAgainLater() {
        countdown().record(wipeDeadline = 1L, remainingMs = 0L, live = true, includeFrp = false)
        result = WipeResult.REJECTED

        run()

        assertEquals(1, wipes.size)
        assertEquals(listOf(LockedCountdown.RETRY_MS), scheduler.delays)
    }

    @Test
    fun aClearedRecord_isGone() {
        countdown().record(wipeDeadline = 1L, remainingMs = 10_000L, live = true, includeFrp = false)
        countdown().clear()

        assertNull(countdown().pending())
        run()
        assertTrue(wipes.isEmpty())
    }
}
