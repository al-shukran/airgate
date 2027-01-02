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
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The threat score cached after a write is paired with the bytes that write
 * committed: a key replacement after the write does not pair the writer's score
 * with the lost mark, and a refused clear is not published as the known score.
 */
@RunWith(AndroidJUnit4::class)
class StreakWritePairingTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    /**
     * Runs [afterCommit] once when a raw read follows a successful commit, as the
     * read-back after the write did before the write returned its committed bytes.
     */
    private class CommitHookPrefs(private val inner: InMemorySharedPreferences) : SharedPreferences by inner {
        @Volatile
        var armed = false

        @Volatile
        var commitDone = false

        @Volatile
        var ran = false

        var afterCommit: () -> Unit = {}

        override fun edit(): SharedPreferences.Editor {
            val editor = inner.edit()
            return object : SharedPreferences.Editor {
                override fun putString(key: String?, value: String?): SharedPreferences.Editor =
                    apply { editor.putString(key, value) }

                override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor =
                    apply { editor.putStringSet(key, values) }

                override fun putInt(key: String?, value: Int): SharedPreferences.Editor =
                    apply { editor.putInt(key, value) }

                override fun putLong(key: String?, value: Long): SharedPreferences.Editor =
                    apply { editor.putLong(key, value) }

                override fun putFloat(key: String?, value: Float): SharedPreferences.Editor =
                    apply { editor.putFloat(key, value) }

                override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor =
                    apply { editor.putBoolean(key, value) }

                override fun remove(key: String?): SharedPreferences.Editor =
                    apply { editor.remove(key) }

                override fun clear(): SharedPreferences.Editor =
                    apply { editor.clear() }

                override fun commit(): Boolean {
                    val committed = editor.commit()
                    if (committed) commitDone = true
                    return committed
                }

                override fun apply() = editor.apply()
            }
        }

        override fun getAll(): MutableMap<String, *> {
            if (armed && commitDone && !ran) {
                ran = true
                afterCommit()
            }
            return inner.all
        }

        fun replaceKeys() {
            FakeAndroidKeyStore.damage(HMAC_KEY)
            assertTrue(ProtectedPrefsStore(this).replaceLostKeys({ emptyMap() }, MARK))
        }
    }

    @Before
    fun clearLatches() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `setStreak pairs the score with the bytes its write committed`() = checkWritesPairCommittedBytes { it.setStreak(NEW_SCORE) }

    @Test
    fun `incrementStreak pairs the score with the bytes its write committed`() = checkWritesPairCommittedBytes { it.incrementStreak(1) }

    private fun checkWritesPairCommittedBytes(write: (EnforcementStateStore) -> Unit) {
        val hook = CommitHookPrefs(InMemorySharedPreferences())
        val writerStore = ProtectedPrefsStore(hook)
        val writer = EnforcementStateStore(hook, writerStore)
        writer.setStreak(2)
        hook.armed = true
        hook.commitDone = false
        hook.ran = false
        hook.afterCommit = { hook.replaceKeys() }

        write(writer)
        if (!hook.ran) {
            hook.armed = false
            hook.ran = true
            hook.replaceKeys()
        }

        assertTrue("the replacement must run", hook.ran)
        assertEquals("the writer reads the lost mark as the limit", AppConfig.MAX_WIPE_THRESHOLD, writer.getStreak())
        assertEquals(
            "a new repository reads the lost mark as the limit",
            AppConfig.MAX_WIPE_THRESHOLD,
            EnforcementStateStore(hook, ProtectedPrefsStore(hook)).getStreak()
        )
        assertTrue("the writer's score is not known after the loss", writer.knownValues().isEmpty())
    }

    @Test
    fun `a refused clear of the score read by another repository is not kept at a key loss`() {
        val disk = FailingCommits()
        val writerStore = ProtectedPrefsStore(disk)
        val writer = EnforcementStateStore(disk, writerStore)
        writer.setStreak(2)
        disk.failCommits = true
        writer.setStreak(0)
        // Another repository reads the 0 the refused commit left in memory.
        val reader = EnforcementStateStore(disk, ProtectedPrefsStore(disk))
        assertEquals(0, reader.getStreak())

        disk.failCommits = false
        FakeAndroidKeyStore.damage(HMAC_KEY)
        assertTrue(ProtectedPrefsStore(disk).replaceLostKeys(writer::knownValues, MARK))

        assertEquals(
            "the refused clear is not kept as the known score",
            AppConfig.MAX_WIPE_THRESHOLD,
            EnforcementStateStore(disk, ProtectedPrefsStore(disk)).getStreak()
        )
        assertFalse("no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private companion object {
        const val HMAC_KEY = "AirgateHmacKey"
        const val MARK = "test_loss_mark"
        const val NEW_SCORE = 5
    }
}
