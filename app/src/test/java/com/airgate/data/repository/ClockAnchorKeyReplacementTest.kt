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

import android.content.SharedPreferences
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.KeyCreation
import com.airgate.data.crypto.KeystoreManager
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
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
 * rewritten under the new key. Storing the loss and rewriting the anchor is one
 * step for a clock reading, without a lock order cycle with the streak point.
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

    @Test
    fun `the key loss store and a score point take no locks in a cycle`() {
        val disk = InMemorySharedPreferences()
        val armed = AtomicBoolean(false)
        val pausedOnce = AtomicBoolean(false)
        val insideLoss = CountDownLatch(1)
        val releaseLoss = CountDownLatch(1)
        val paused = object : SharedPreferences by disk {
            override fun getAll(): MutableMap<String, *> {
                if (armed.get() && pausedOnce.compareAndSet(false, true)) {
                    insideLoss.countDown()
                    releaseLoss.await(5, TimeUnit.SECONDS)
                }
                return disk.all
            }
        }
        val repository = SecurityStateRepository(paused, elapsedRealtimeProvider = { elapsed })
        repository.setStreak(1)
        assertEquals(1, repository.getStreak())
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        FakeAndroidKeyStore.damage(HMAC_KEY)
        repeat(2) {
            ProtectedPrefsStore.markOperationalFailure()
            assertFalse(repository.consumeKeystoreOutage())
        }
        // The third check replaces the MAC key and pauses in its loss store, while
        // it holds the store write lock (and the clock lock that orders the rewrite).
        armed.set(true)
        val loser = thread(isDaemon = true) {
            ProtectedPrefsStore.markOperationalFailure()
            repository.consumeKeystoreOutage()
        }
        assertTrue("the loss store must be reached", insideLoss.await(5, TimeUnit.SECONDS))

        // A score point holds the streak lock and the counter lock before it reads
        // the clock; the loss store must not wait for the streak lock while it
        // holds the clock lock.
        val scorer = thread(isDaemon = true) {
            repository.countScoringGroupPoint(ViolationType.DO_RESTRICTION_MISSING)
        }
        val deadline = System.nanoTime() + 5_000_000_000L
        while (scorer.isAlive && scorer.state != Thread.State.BLOCKED && System.nanoTime() < deadline) {
            Thread.sleep(2)
        }
        releaseLoss.countDown()
        scorer.join(5_000)
        loser.join(5_000)

        assertFalse("no deadlock: the score point finishes", scorer.isAlive)
        assertFalse("no deadlock: the key loss finishes", loser.isAlive)
        assertFalse("the loss was stored", KeystoreManager.keyReplaced.get())
        drainProtectedWrites()
    }

    private companion object {
        const val HMAC_KEY = "AirgateHmacKey"
    }
}
