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

package com.airgate.data.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.testutil.FreshStateAnchorRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** The write generation held in the real Android Keystore only moves up. */
@RunWith(AndroidJUnit4::class)
class KeystoreStateGenerationInstrumentedTest {

    @get:Rule
    val freshStateAnchor = FreshStateAnchorRule()

    @Test
    fun generationOnlyMovesUp() {
        val keystore = KeystoreManager()
        assertNull(keystore.stateGeneration())

        keystore.recordStateGeneration(3)
        keystore.recordStateGeneration(2)
        keystore.recordStateGeneration(4)

        assertEquals(4L, KeystoreManager().stateGeneration())
    }
}
