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

package com.airgate.defense

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The limits of the self-protection blocks and of the Keystore-backed state
 * checks are documented as design limits.
 */
class PlatformLimitsDocTest {

    private fun doc(name: String) = listOf(File("../$name"), File(name)).first { it.exists() }.readText()

    private val limits = doc("SECURITY.md").substringAfter("## Design limits", "").substringBefore("\n## ")

    @Test
    fun `SECURITY md states when stopping the app is not blocked`() {
        assertTrue(limits.contains("only on Android 11 or later"))
        assertTrue(limits.contains("while paused, while Dhizuku is unavailable"))
        assertTrue(limits.contains("stores a protected heartbeat"))
        assertTrue(limits.contains("a gap of more than two minutes of awake time"))
        assertTrue(limits.contains("kept in memory for the running process"))
        assertTrue(limits.contains("a gap or missing-marker verdict whose heartbeat write is refused is kept for the running process too"))
        assertTrue(limits.contains("the response starts once the storage accepts the write"))
        assertTrue(limits.contains("cannot be told apart from a stopped watchdog"))
    }

    @Test
    fun `SECURITY md states what the stored state checks rely on`() {
        assertTrue(limits.contains("Stored state relies on the Android Keystore"))
        assertTrue(limits.contains("A deleted or unreadable Armed value reads as armed"))
        assertTrue(limits.contains("an unreadable Armed or Dry-Run value reads as Dry-Run on"))
        assertTrue(limits.contains("an older clock record put back is detected only when it is older than one step"))
        assertTrue(limits.contains("a cleared or reinstalled Airgate starts as a fresh install"))
    }

    @Test
    fun `SECURITY md states what runs before the first unlock after a restart`() {
        assertTrue(limits.contains("Before the first unlock after a restart, the watchdog service runs only a running countdown"))
        assertTrue(limits.contains("the direct-boot-aware watchdog service starts at locked boot"))
        assertTrue(limits.contains("learns whether a countdown runs, its mode and when it ends"))
        assertTrue(limits.contains("whether the boot receiver recorded the current boot"))
        assertTrue(limits.contains("A countdown can be cancelled only after unlocking"))
        assertTrue(limits.contains("each restart delays the wipe by about 10 seconds at most"))
        assertTrue(limits.contains("a start-up interrupted before that point is not counted"))
        assertTrue(limits.contains("A boot that ends before the first unlock does not count for them"))
    }

    @Test
    fun `the user guide says how to cancel a countdown after a restart`() {
        assertTrue(doc("user-guide.md").contains("unlock the phone and disarm with your Armed PIN before the deadline"))
        assertTrue(doc("user-guide.md").contains("the watchdog service starts at boot"))
    }

    @Test
    fun `the user guide points to the limits`() {
        assertTrue(doc("user-guide.md").contains("what a stopped app cannot report, is listed under \"Design limits\" in `SECURITY.md`"))
    }
}
