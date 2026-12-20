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

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The manifest cache pairs the decoded key set with the raw manifest it was decoded
 * from. Concurrent protected writes and reads must never leave a reader without the
 * key it has just written: a reader must see the manifest its own write produced.
 */
class ProtectedPrefsStoreManifestCacheTest {

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `a reader after its own protected write always finds the key recorded under concurrent writes`() {
        val store = ProtectedPrefsStore(InMemorySharedPreferences(), JvmPrefsCrypto())
        val writers = 4
        val rounds = 200
        val failures = ConcurrentLinkedQueue<String>()
        val start = CountDownLatch(1)
        val threads = (0 until writers).map { w ->
            Thread {
                start.await()
                for (r in 0 until rounds) {
                    val key = "key_${w}_$r"
                    store.protectedPutString(key, "v")
                    if (!store.isRecorded(key)) failures.add(key)
                }
            }
        }
        threads.forEach { it.start() }
        start.countDown()
        threads.forEach { it.join(TimeUnit.SECONDS.toMillis(60)) }

        assertTrue("writer threads must finish", threads.none { it.isAlive })
        assertEquals("keys missing from their own manifest", emptyList<String>(), failures.toList())
        for (w in 0 until writers) {
            for (r in 0 until rounds) {
                assertTrue("key_${w}_$r must be recorded", store.isRecorded("key_${w}_$r"))
            }
        }
        assertEquals(false, ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
