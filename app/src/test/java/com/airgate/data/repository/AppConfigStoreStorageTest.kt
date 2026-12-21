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
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.domain.model.AppConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.Rule

/**
 * JVM verification (Robolectric SharedPreferences + fake AndroidKeyStore over
 * real JCE crypto) that the
 * removed "reset streak on unlock" setting leaves no trace: saving config never
 * writes its key, an older install's value under that key is purged on save, and
 * a lingering value never disturbs config reads. Uses a throwaway prefs file so
 * no real app state is touched.
 */
@RunWith(AndroidJUnit4::class)
class AppConfigStoreStorageTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @Before
    fun resetProcessTamperFlag() {
        // The tamper flag is process-wide; Robolectric keeps one JVM alive for the
        // whole class, so each test must start with a clean latch to avoid
        // cross-test contamination.
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    private val legacyKey = "config_user_unlock_resets"

    @Test
    fun savingConfig_neverWritesTheRemovedSettingKey_onRealStorage() {
        val prefs = newPrefs()
        val repository = SecurityStateRepository(prefs, null, notificationsAllowedProvider = { true })
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)

        repository.saveConfig(AppConfig(wipeThreshold = 5))

        assertFalse("the removed key must not be persisted on save", prefs.contains(legacyKey))
        assertEquals(5, repository.getConfig().wipeThreshold)
    }

    @Test
    fun savingConfig_purgesALegacyValue_onRealStorage() {
        val prefs = newPrefs()
        // A standalone protected store on the same prefs stands in for the write
        // an older install made under the removed key.
        ProtectedPrefsStore(prefs, null).protectedPutBoolean(legacyKey, true)
        assertTrue("the legacy value must be present before the save", prefs.contains(legacyKey))

        val repository = SecurityStateRepository(prefs, null, notificationsAllowedProvider = { true })
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig())

        assertFalse("saving config must purge the legacy value on the JVM", prefs.contains(legacyKey))
    }

    @Test
    fun aLegacyValue_doesNotDisturbConfigReads_onRealStorage() {
        val prefs = newPrefs()
        val repository = SecurityStateRepository(prefs, null, notificationsAllowedProvider = { true })
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(wipeThreshold = 7))

        ProtectedPrefsStore(prefs, null).protectedPutBoolean(legacyKey, true)

        // The legacy key sits outside the config fingerprint, so reads keep
        // returning the saved config and the key stays until the next save.
        assertEquals(7, repository.getConfig().wipeThreshold)
        assertTrue(prefs.contains(legacyKey))
    }

    // --- Cache correctness under write failures (real storage, fake keystore) ---

    @Test
    fun failedSave_doesNotCacheRequestedConfig_onRealStorage() {
        // A healthy save persists a config, then a write-failing save on the same
        // prefs must neither overwrite the disk value nor prime the cache: the
        // requested wipeThreshold is never observable afterwards.
        val prefs = newPrefs()
        val repository = SecurityStateRepository(prefs, null, notificationsAllowedProvider = { true })
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(wipeThreshold = 13))
        assertEquals(13, repository.getConfig().wipeThreshold)

        // A second repository over the same prefs whose crypto can read but whose
        // writes always fail. Same KeystoreManager aliases decrypt the healthy
        // save's blobs, so a cache miss falls through to the persisted value.
        val writeThrowing = EncryptThrowingButReadableCrypto()
        val failingRepository = SecurityStateRepository(prefs, writeThrowing, notificationsAllowedProvider = { true })

        failingRepository.saveConfig(AppConfig(wipeThreshold = 99))

        assertEquals(
            "a failed save must not surface the refused value",
            13,
            failingRepository.getConfig().wipeThreshold
        )
        assertFalse("a Keystore or disk failure is not tamper", failingRepository.consumeStateTamperFlag())
        assertTrue("it is recorded as a Keystore failure", ProtectedPrefsStore.isOperationalFailurePending())
    }

    @Test
    fun healthySave_roundTripsThroughRealStorage_andLetsAnotherInstanceRead() {
        // The positive control for the cache gate: a fully successful save is
        // readable by a second repository instance (simulating a process restart)
        // and does not latch a tamper flag.
        val prefs = newPrefs()
        val repository = SecurityStateRepository(prefs, null, notificationsAllowedProvider = { true })
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(wipeThreshold = 21))

        val reloaded = SecurityStateRepository(prefs, null, notificationsAllowedProvider = { true })

        assertEquals(21, reloaded.getConfig().wipeThreshold)
        assertFalse("a healthy save must not latch the tamper flag", reloaded.consumeStateTamperFlag())
    }

    @Test
    fun partialFailureSave_refusesWholeBatch_andDoesNotCache_onRealStorage() {
        // Crypto that fails on the third write. The config is persisted as one
        // atomic batch, so a failure on any field refuses the whole batch: even
        // the fields protected before the failure must not land on disk, and the
        // cache must not be primed.
        var writes = 0
        val delegate = KeystoreManager()
        val partialCrypto = object : PrefsCrypto {
            override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
                writes++
                if (writes == 3) throw IllegalStateException("injected failure")
                return delegate.encrypt(data, aad)
            }
            override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray =
                delegate.decrypt(ciphertext, iv, aad)
            override fun hmac(data: ByteArray): ByteArray = delegate.hmac(data)
        }
        val prefs = newPrefs()
        val repository = SecurityStateRepository(prefs, partialCrypto, notificationsAllowedProvider = { true })
        // Opening the repository stores its protected records; count only the config writes.
        writes = 0

        // isEnabled stays false, so the arming guards in saveConfig do not apply
        // and no PIN material is needed — the encrypt counter then counts only
        // the config writes.
        repository.saveConfig(AppConfig(wipeThreshold = 99, notificationsPerBreach = 77))

        val config = repository.getConfig()
        assertEquals(
            "the field whose write failed must come back as its default, never the cached request",
            AppConfig().notificationsPerBreach,
            config.notificationsPerBreach
        )
        assertEquals(
            "a field protected before the failure must not persist either — the batch is atomic",
            AppConfig().wipeThreshold,
            config.wipeThreshold
        )
        assertFalse("a Keystore or disk failure is not tamper", repository.consumeStateTamperFlag())
        assertTrue("it is recorded as a Keystore failure", ProtectedPrefsStore.isOperationalFailurePending())
    }

    @Test
    fun writeThatDoesNotReadBack_isNotCached_onRealStorage() {
        // Crypto that encrypts successfully (the batch commits) but stores a
        // wrong plaintext. The commit alone "succeeds", but the write-and-read
        // verification must refuse to prime the cache: getConfig() returns the
        // actual on-disk (corrupt) values, never the requested ones.
        val delegate = KeystoreManager()
        val encryptWrongCrypto = object : PrefsCrypto {
            override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> =
                delegate.encrypt("WRONG".toByteArray(Charsets.UTF_8), aad)
            override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray =
                delegate.decrypt(ciphertext, iv, aad)
            override fun hmac(data: ByteArray): ByteArray = delegate.hmac(data)
        }
        val prefs = newPrefs()
        val repository = SecurityStateRepository(prefs, encryptWrongCrypto, notificationsAllowedProvider = { true })

        repository.saveConfig(AppConfig(wipeThreshold = 99))

        val config = repository.getConfig()
        assertEquals(
            "a write that does not read back must not be cached: the unreadable limit reads as the strictest",
            AppConfig.aggressivePreset().wipeThreshold,
            config.wipeThreshold
        )
    }

    /**
     * A [PrefsCrypto] whose reads delegate to the real keystore-backed manager
     * (so existing blobs decrypt) but whose encrypt always throws — standing in
     * for a keystore that can read but cannot write new values.
     */
    private class EncryptThrowingButReadableCrypto : PrefsCrypto {
        private val delegate = KeystoreManager()
        override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> =
            throw IllegalStateException("encrypt failed")
        override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray =
            delegate.decrypt(ciphertext, iv, aad)
        override fun hmac(data: ByteArray): ByteArray = delegate.hmac(data)
    }

    private fun newPrefs(): android.content.SharedPreferences {
        val prefs = context.getSharedPreferences(
            "app_config_instrumented_${System.currentTimeMillis()}",
            Context.MODE_PRIVATE
        )
        prefs.edit().clear().commit()
        return prefs
    }
}
