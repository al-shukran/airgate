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
 */package com.airgate.data.repository

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Raising the generation held outside the preferences file costs one Android
 * Keystore key generation, so a protected write must not wait for it on the
 * writing thread (settings saves and alarm handling write from the main
 * thread). Older-copy detection must keep working.
 */
class GenerationRecordThreadTest {

    /** Crypto whose generation record blocks until [release] opens. */
    private class SlowRecordCrypto(private val delegate: JvmPrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by delegate {
        val release = CountDownLatch(1)
        @Volatile var generation: Long? = null
        @Volatile var recordThread: Thread? = null
        override fun stateGeneration(): Long? = generation
        override fun recordStateGeneration(generation: Long) {
            recordThread = Thread.currentThread()
            release.await(10, TimeUnit.SECONDS)
            if ((this.generation ?: 0L) < generation) this.generation = generation
        }
    }

    private val prefs = InMemorySharedPreferences()
    private val crypto = SlowRecordCrypto()
    private val writer = Executors.newSingleThreadExecutor()

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @After
    fun tearDown() {
        crypto.release.countDown()
        writer.shutdownNow()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `a protected write does not wait for the generation record`() {
        val store = ProtectedPrefsStore(prefs, crypto)

        val write = writer.submit<Boolean> { store.protectedPutString("k", "v") }

        assertTrue("the write must return while the record is still running", write.get(2, TimeUnit.SECONDS))
        val writingThread = writer.submit<Thread> { Thread.currentThread() }.get()
        assertNotEquals(writingThread, crypto.recordThread)

        crypto.release.countDown()
        ProtectedPrefsStore(prefs, crypto).ensureManifest()
        assertEquals(1L, crypto.generation)
    }

    @Test
    fun `an older copy of the file is still detected`() {
        crypto.release.countDown()
        val store = ProtectedPrefsStore(prefs, crypto)
        store.protectedPutString("k", "old")
        val old = prefs.all.toMap()
        store.protectedPutString("k", "new")

        prefs.edit().clear().apply {
            old.forEach { (key, value) -> putString(key, value as String) }
        }.commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        ProtectedPrefsStore(prefs, crypto).ensureManifest()

        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
