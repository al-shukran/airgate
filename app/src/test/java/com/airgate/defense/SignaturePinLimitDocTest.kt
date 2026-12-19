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
 */package com.airgate.defense

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The in-APK signature pin is documented as a design limit (#11). */
class SignaturePinLimitDocTest {

    private fun doc(name: String) = listOf(File("../$name"), File(name)).first { it.exists() }.readText()

    @Test
    fun `SECURITY md states that the signature pin can be patched in a re-signed APK`() {
        val limits = doc("SECURITY.md").substringAfter("## Design limits", "").substringBefore("\n## ")
        assertTrue("SECURITY.md must have a Design limits section", limits.isNotBlank())
        assertTrue(limits.contains("EXPECTED_SIGNATURE_HASH"))
        assertTrue(limits.contains("can change the constant to match a new signing key"))
        assertTrue(limits.contains("cannot detect a modified, re-signed build"))
    }

    @Test
    fun `the user guide and README point to the limit`() {
        assertTrue(doc("user-guide.md").contains("see \"Design limits\" in `SECURITY.md`"))
        assertTrue(doc("README.md").contains("documented design limit (see `SECURITY.md`)"))
    }
}
