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

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The clock tells a reboot from a changed boot count by the kernel's boot id. Without it the
 * clock falls back to the elapsed clock alone, so the app must be able to read it.
 */
@RunWith(AndroidJUnit4::class)
class BootIdInstrumentedTest {

    @Test
    fun theAppReadsTheKernelBootId() {
        val id = SecurityStateRepository.bootId
        assertTrue("boot id read: $id", id != null && Regex("[0-9a-f-]{36}").matches(id))
    }
}
