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

package com.airgate.domain.model

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The user guide must state the defaults the app actually ships with. */
class DocumentedDefaultsTest {

    private val guide = listOf(File("../user-guide.md"), File("user-guide.md")).first { it.exists() }.readText()

    @Test
    fun `the user guide states the default grace window`() {
        val seconds = AppConfig().graceWindowSeconds
        assertTrue(
            "user-guide.md must document the default grace window of $seconds s",
            guide.contains("**Pre-Wipe Grace Window** ($seconds s,")
        )
    }
}
