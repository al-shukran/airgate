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

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.KeystoreManager
import com.airgate.testutil.FreshStateAnchorRule
import com.airgate.testutil.PrivateKeystoreCrypto
import java.security.KeyStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A repository over a test's own preferences file shares no Android Keystore
 * record with the app, so a write by the app between two reads cannot reach it.
 */
@RunWith(AndroidJUnit4::class)
class PrivateRepositoryKeystoreInstrumentedTest {

    @get:Rule
    val freshStateAnchor = FreshStateAnchorRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun theAppsRecordsWrittenBetweenTwoReads_doNotReachAPrivateRepository() {
        val prefs = context.getSharedPreferences("private_repository_${System.nanoTime()}", Context.MODE_PRIVATE)
        val crypto = PrivateKeystoreCrypto()
        val repository = SecurityStateRepository(prefs, crypto)
        val deadline = repository.getMonotonicNow() + 60_000L
        assertTrue(repository.setWipeDeadline(deadline))
        assertEquals(deadline, repository.getWipeDeadline())

        // What the app's own store writes: its anchor, a later generation, a
        // clock floor ahead of this timeline and another wipe deadline.
        val app = KeystoreManager()
        val appFloor = deadline + 3_600_000L
        ProtectedPrefsStore.consumeProcessTamperFlag()
        try {
            app.anchorState()
            app.recordStateGeneration(1_000_000L)
            app.recordClockFloor(appFloor)
            app.recordWipeDeadline(deadline / 2)

            assertEquals(deadline, repository.getWipeDeadline())
            val reopened = SecurityStateRepository(prefs, crypto)
            assertEquals(deadline, reopened.getWipeDeadline())
            assertTrue("the app's floor must not move this clock", reopened.getMonotonicNow() < deadline)
            assertFalse(reopened.consumeStateTamperFlag())
            assertEquals("the deadline is still held beside the file", deadline, crypto.wipeDeadline())
        } finally {
            // A clock floor is never lowered and no rule drops it.
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("AirgateClockFloor.$appFloor")
        }
    }
}
