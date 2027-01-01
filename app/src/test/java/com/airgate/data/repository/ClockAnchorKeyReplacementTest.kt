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
import com.airgate.data.crypto.KeystoreManager
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The clock anchor carries a MAC under the store's MAC key. After that key is
 * replaced, the anchor still stored from before must latch no tamper, neither
 * while the loss of the replaced key is not stored yet nor after the anchor was
 * rewritten under the new key.
 */
@RunWith(AndroidJUnit4::class)
class ClockAnchorKeyReplacementTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private var elapsed = 5_000L

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @Test
    fun `a clock anchor MAC check after a key replacement latches no tamper`() {
        val disk = FailingCommits()
        val repository = SecurityStateRepository(disk, elapsedRealtimeProvider = { elapsed })
        repository.setPinLockoutUntil(repository.getMonotonicNow() + 60_000L)
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        // The key is replaced while the loss cannot be stored yet: the anchor and
        // its MAC are still the ones written under the old key.
        disk.failCommits = true
        FakeAndroidKeyStore.damage(HMAC_KEY)
        repeat(3) {
            ProtectedPrefsStore.markOperationalFailure()
            repository.consumeKeystoreOutage()
        }
        assertTrue("the MAC key was replaced", KeystoreManager.keyReplaced.get())

        // A reading in the window, by the running repository and by a fresh instance.
        elapsed += 1_000L
        repository.getMonotonicNow()
        assertFalse("a reading in the window latches no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        MonotonicClock(disk, store = ProtectedPrefsStore(disk), elapsedRealtimeProvider = { elapsed }).now()
        assertFalse("a fresh instance in the window latches no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())

        // The loss is stored and the anchor rewritten under the new key.
        disk.failCommits = false
        repository.consumeStateTamperFlag()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        elapsed += 1_000L
        MonotonicClock(disk, store = ProtectedPrefsStore(disk), elapsedRealtimeProvider = { elapsed }).now()
        assertFalse(
            "a fresh instance after the rewrite latches no tamper",
            ProtectedPrefsStore.consumeProcessTamperFlag()
        )
    }

    private companion object {
        const val HMAC_KEY = "AirgateHmacKey"
    }
}
