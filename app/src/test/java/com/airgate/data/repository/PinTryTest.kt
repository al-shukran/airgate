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

import android.content.SharedPreferences
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * A PIN is checked only once the try can be counted: it is saved as a wrong one
 * first and taken back when the PIN is right or could not be checked.
 */
class PinTryTest {

    /** Like a full disk while [failCommits] is set: the change is made in memory, and the commit fails. */
    private class FailingCommits(private val inner: SharedPreferences) : SharedPreferences by inner {
        var failCommits = false
        override fun edit(): SharedPreferences.Editor {
            val editor = inner.edit()
            return object : SharedPreferences.Editor by editor {
                override fun putString(key: String?, value: String?): SharedPreferences.Editor { editor.putString(key, value); return this }
                override fun remove(key: String?): SharedPreferences.Editor { editor.remove(key); return this }
                override fun commit(): Boolean = editor.commit() && !failCommits
            }
        }
    }

    private class ProcessDeath : RuntimeException()

    private val prefs = FailingCommits(InMemorySharedPreferences())
    private val crypto = FailingReadsCrypto()
    private var elapsed = 1_000_000L
    private var checks = 0

    /** A new repository, as after the process started again. */
    private fun open() = SecurityStateRepository(prefs, crypto) { elapsed }

    private fun SecurityStateRepository.tryRight() = tryPin { checks++; true }
    private fun SecurityStateRepository.tryWrong() = tryPin { checks++; false }

    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun assertRefusedUntilWritesWork(fail: (Boolean) -> Unit) {
        var repository = open()
        repeat(3) { repository.tryWrong() }
        checks = 0

        fail(true)
        repeat(6) {
            assertEquals(PinTry.NotCounted, repository.tryRight())
            assertEquals(PinTry.NotCounted, repository.tryWrong())
            repository = open()
        }
        assertEquals("no PIN is checked", 0, checks)

        fail(false)
        assertEquals("only the checked tries count", PinTry.Wrong(4, null), repository.tryWrong())
        assertEquals(PinTry.Correct, repository.tryRight())
        assertEquals(0, open().getPinFailedAttempts())
        assertFalse("a failed write is not tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `no PIN is checked while the Keystore cannot protect the count, also after a restart`() =
        assertRefusedUntilWritesWork { if (it) crypto.failEncryptFor += COUNT else crypto.failEncryptFor.clear() }

    @Test
    fun `no PIN is checked while the count cannot be written to the disk, also after a restart`() =
        assertRefusedUntilWritesWork { prefs.failCommits = it }

    @Test
    fun `no PIN is checked while the lockout of the try cannot be saved`() {
        val repository = open()
        repeat(PinLockoutPolicy.MAX_ATTEMPTS - 1) { repository.tryWrong() }
        checks = 0

        crypto.failEncryptFor += LOCKOUT
        repeat(3) { assertEquals(PinTry.NotCounted, repository.tryRight()) }
        crypto.failEncryptFor.clear()

        assertEquals(0, checks)
        assertEquals(PinLockoutPolicy.MAX_ATTEMPTS - 1, open().getPinFailedAttempts())
        val until = elapsed + PinLockoutPolicy.lockoutMs(PinLockoutPolicy.MAX_ATTEMPTS)
        assertEquals(PinTry.Wrong(PinLockoutPolicy.MAX_ATTEMPTS, until), repository.tryWrong())
        assertEquals(PinTry.Locked(until), open().tryRight())
    }

    @Test
    fun `a try cut off by the end of the process stays counted`() {
        repeat(PinLockoutPolicy.MAX_ATTEMPTS) { runCatching { open().tryPin { throw ProcessDeath() } } }

        val repository = open()
        assertEquals(PinLockoutPolicy.MAX_ATTEMPTS, repository.getPinFailedAttempts())
        assertEquals(PinTry.Locked(repository.getPinLockoutUntil()), repository.tryRight())
        assertEquals(0, checks)
    }

    @Test
    fun `tries started together are counted and locked like tries one after the other`() {
        val gate = CountDownLatch(1)
        val checked = AtomicInteger()
        val repositories = List(2) { open() }
        List(12) { n ->
            thread {
                gate.await()
                repositories[n % 2].tryPin { checked.incrementAndGet(); Thread.sleep(20); false }
            }
        }.also { gate.countDown() }.forEach { it.join() }

        assertEquals(PinLockoutPolicy.MAX_ATTEMPTS, checked.get())
        assertEquals(PinLockoutPolicy.MAX_ATTEMPTS, open().getPinFailedAttempts())
    }

    @Test
    fun `a right PIN is not counted when the count cannot be reset`() {
        val repository = open()
        repeat(PinLockoutPolicy.MAX_ATTEMPTS - 1) { repository.tryWrong() }

        assertEquals(PinTry.Correct, repository.tryPin { crypto.failEncryptFor += COUNT; true })
        assertEquals("the next try is refused, not locked", PinTry.NotCounted, repository.tryRight())

        crypto.failEncryptFor.clear()
        assertEquals(PinTry.Wrong(1, null), repository.tryWrong())
        assertEquals(1, open().getPinFailedAttempts())
        assertEquals(0L, open().getPinLockoutUntil())
    }

    @Test
    fun `a PIN the Keystore could not check is not counted`() {
        val repository = open()
        repeat(PinLockoutPolicy.MAX_ATTEMPTS - 1) { repository.tryWrong() }

        assertEquals(PinTry.NotChecked, repository.tryPin { null })
        assertEquals(PinLockoutPolicy.MAX_ATTEMPTS - 1, open().getPinFailedAttempts())

        // The Keystore fails from the check on, so the try cannot be taken back in the file now.
        assertEquals(PinTry.NotChecked, repository.tryPin { crypto.failEncryptFor += COUNT; null })
        crypto.failEncryptFor.clear()
        assertEquals(PinTry.Correct, repository.tryRight())
        assertEquals(0, open().getPinFailedAttempts())
    }

    private companion object {
        const val COUNT = "pin_failed_attempts_protected"
        const val LOCKOUT = "pin_lockout_until_protected"
    }
}
