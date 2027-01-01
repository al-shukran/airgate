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
import com.airgate.data.crypto.PinManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.crypto.FakeAndroidKeyStore.SpareKeyStep
import com.airgate.ui.components.PinGateDecision
import com.airgate.ui.components.resolvePinGate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.SecretKey
import kotlin.concurrent.thread

/**
 * A key that stored values depend on is never created, replaced or deleted
 * because one Keystore call failed. A key that is really damaged or gone is given
 * up at the third failed audit check, when the tamper response starts.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreKeyReplacementTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private var prefs: SharedPreferences = InMemorySharedPreferences()
    private val keys get() = FakeAndroidKeyStore.Registry.keys

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun appKeys() = listOf(MASTER_KEY, MAC_KEY, PIN_KEY).associateWith { keys[it] }

    private fun storedConfig() = SecurityStateRepository(prefs).readConfig()

    /** One audit check whose reads fail; true when it starts the tamper response. */
    private fun failedCheck(repository: SecurityStateRepository): Boolean {
        assertNull(repository.readConfig())
        return repository.consumeKeystoreOutage()
    }

    private fun createPinKey() = PinManager.ensurePinKey { true }

    private fun storePin(repository: SecurityStateRepository, algorithm: String) {
        createPinKey()
        val salt = ByteArray(16)
        val hash = PinManager().hashPin(PIN, salt, PinManager.DEFAULT_ITERATIONS, algorithm)
        assertTrue(repository.savePin(hash, salt, PinManager.DEFAULT_ITERATIONS, algorithm))
    }

    /** Without [save], up to the save. */
    private fun setPin(repository: SecurityStateRepository, save: Boolean = false) {
        val salt = ByteArray(16)
        val hash = PinManager().hashNewPin(PIN, salt, repository::releasePinKey)
        assertTrue(PinManager().verifyPin(PIN, salt, hash, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        if (save) assertTrue(repository.savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
    }

    @Test
    fun `a failed lookup creates no key over the stored ones`() {
        SecurityStateRepository(prefs).saveConfig(CONFIG)
        createPinKey()
        val before = appKeys()
        for (silent in listOf(false, true)) {
            FakeAndroidKeyStore.failLookups(silent = silent)
            assertNull(storedConfig())
            assertThrows(Exception::class.java) { PinManager.ensurePinKey { true } }
            FakeAndroidKeyStore.failLookups(false)

            assertEquals("silent: $silent", before, appKeys())
            assertEquals(CONFIG, storedConfig())
        }
    }

    @Test
    fun `a damaged key is kept until the failure lasted`() {
        SecurityStateRepository(prefs).saveConfig(CONFIG)
        val before = appKeys()
        for (alias in listOf(MASTER_KEY, MAC_KEY)) {
            FakeAndroidKeyStore.damage(alias)
            val repository = SecurityStateRepository(prefs)
            repeat(2) { assertFalse(failedCheck(repository)) }
            assertEquals(before, appKeys())

            FakeAndroidKeyStore.repair(alias)
            assertEquals(CONFIG, repository.readConfig())
            repeat(2) { repository.consumeKeystoreOutage() }
        }
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a damaged or missing key is created again when the tamper response starts`() {
        val losses = listOf<(String) -> Unit>({ FakeAndroidKeyStore.damage(it) }, { keys.remove(it) })
        for (alias in listOf(MASTER_KEY, MAC_KEY)) for (lose in losses) {
            SecurityStateRepository(prefs).saveConfig(CONFIG)
            // The settings a running app had read are kept: here it has read none.
            prefs = prefs.afterRestart()
            val before = keys[alias]
            lose(alias)
            val repository = SecurityStateRepository(prefs)
            repeat(2) { assertFalse(failedCheck(repository)) }
            assertTrue(failedCheck(repository))

            assertNotSame(before, keys[alias])
            assertEquals("values kept under the lost key read as damaged", 1, repository.readConfig()!!.wipeThreshold)
            assertFalse("but latch no tamper of their own", ProtectedPrefsStore.consumeProcessTamperFlag())
            assertTrue("the loss waits for its response", repository.consumeStateTamperFlag())
            repository.answerTamper()
            assertFalse(repository.consumeStateTamperFlag())
            repository.saveConfig(CONFIG)
            assertEquals("values can be stored again", CONFIG, storedConfig())
        }
    }

    @Test
    fun `a loss whose response was not decided is still answered after a restart, once`() {
        SecurityStateRepository(prefs).saveConfig(CONFIG)
        keys.remove(MAC_KEY)
        val repository = SecurityStateRepository(prefs)
        repeat(3) { failedCheck(repository) }

        ProtectedPrefsStore.consumeProcessTamperFlag()
        val restarted = SecurityStateRepository(prefs.afterRestart())
        repeat(2) { assertTrue(restarted.consumeStateTamperFlag()) }
        restarted.answerTamper()
        assertFalse(restarted.consumeStateTamperFlag())
    }

    /** Runs [during] on another thread once and waits for it a moment: it may have to wait for the caller. */
    private fun meanwhile(during: () -> Unit): Thread = thread { during() }.also { it.join(1_000) }

    /** Audit checks that met a failing Keystore, up to the one that replaces the damaged key; other handles of it still work. */
    private fun failTwice(repository: SecurityStateRepository) {
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
        FakeAndroidKeyStore.damage(MAC_KEY)
        repeat(2) {
            ProtectedPrefsStore.markOperationalFailure()
            assertFalse(repository.consumeKeystoreOutage())
        }
    }

    private fun assertNothingLatchesTamper() {
        val reader = SecurityStateRepository(prefs)
        reader.readConfig()
        reader.getStreak()
        reader.getSecurityState()
        assertFalse("a value lost with the key latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `settings saved while a key is replaced are not put back to older ones`() {
        val watchdog = SecurityStateRepository(prefs)
        watchdog.saveConfig(CONFIG)
        val app = SecurityStateRepository(prefs)
        assertEquals(CONFIG, app.readConfig())
        failTwice(watchdog)
        val saved = CONFIG.copy(notificationTailMinutes = CONFIG.notificationTailMinutes + 5)
        var saver: Thread? = null
        FakeAndroidKeyStore.Registry.onGenerate = {
            if (it == MAC_KEY && saver == null) saver = meanwhile { app.saveConfig(saved) }
        }
        ProtectedPrefsStore.markOperationalFailure()
        assertTrue(watchdog.consumeKeystoreOutage())
        saver!!.join()

        assertEquals(saved, storedConfig())
        assertNothingLatchesTamper()
    }

    @Test
    fun `a write that began under the old key does not land after the loss is stored`() {
        val writes = listOf<(SecurityStateRepository) -> Unit>({ it.setStreak(1) }, { it.setSecurityState(SecurityState.ALARM_ACTIVE) })
        for (write in writes) {
            keyStoreRule.reset()
            prefs.edit().clear().commit()
            val key = keys.getValue(MAC_KEY)
            var onUse: () -> Unit = {}
            keys[MAC_KEY] = object : SecretKey by key {
                override fun getEncoded(): ByteArray = key.encoded.also { onUse() }
            }
            val watchdog = SecurityStateRepository(prefs)
            watchdog.saveConfig(CONFIG)
            val app = SecurityStateRepository(prefs)
            write(app)
            failTwice(watchdog)

            var check: Thread? = null
            onUse = {
                onUse = {}
                check = meanwhile {
                    ProtectedPrefsStore.markOperationalFailure()
                    assertTrue(watchdog.consumeKeystoreOutage())
                }
            }
            write(app)
            check!!.join()
            assertNotSame(key, keys[MAC_KEY])
            assertNothingLatchesTamper()
        }
    }

    @Test
    fun `a repository opens and a write lands while a key is being replaced`() {
        val watchdog = SecurityStateRepository(prefs)
        watchdog.saveConfig(CONFIG)
        val app = SecurityStateRepository(prefs)
        assertEquals(CONFIG, app.readConfig())
        failTwice(watchdog)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val hooked = AtomicBoolean(false)
        FakeAndroidKeyStore.Registry.onGenerate = { alias ->
            if (alias == MAC_KEY && hooked.compareAndSet(false, true)) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val replaced = AtomicBoolean(false)
        val replacement = thread {
            ProtectedPrefsStore.markOperationalFailure()
            replaced.set(watchdog.consumeKeystoreOutage())
        }
        var opener: Thread? = null
        var writer: Thread? = null
        try {
            assertTrue("the replacement starts", entered.await(5, TimeUnit.SECONDS))
            opener = thread { SecurityStateRepository(prefs) }
            opener.join(1_000)
            assertFalse("opening a repository waits for the key replacement", opener.isAlive)
            val saved = CONFIG.copy(notificationTailMinutes = CONFIG.notificationTailMinutes + 5)
            val wrote = AtomicBoolean(false)
            writer = thread { wrote.set(app.saveConfig(saved) == saved) }
            writer.join(1_000)
            assertFalse("a protected write waits for the key replacement", writer.isAlive)
            release.countDown()
            replacement.join(10_000)
            opener.join(10_000)
            writer.join(10_000)
            assertFalse("the replacement finishes", replacement.isAlive)
            assertTrue("the response starts", replaced.get())
            assertTrue("the write lands", wrote.get())
            assertEquals(saved, SecurityStateRepository(prefs).readConfig())
            assertFalse("a value lost with the key latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        } finally {
            release.countDown()
            replacement.join(10_000)
            opener?.join(10_000)
            writer?.join(10_000)
            FakeAndroidKeyStore.Registry.onGenerate = {}
        }
    }

    @Test
    fun `a protected value outside the known ones written while a key is replaced is kept`() {
        val watchdog = SecurityStateRepository(prefs)
        watchdog.saveConfig(CONFIG)
        val values = ProtectedPrefsStore(prefs)
        val keptKey = "protected_value_kept"
        val batchKey = "protected_value_batch"
        val removedKey = "protected_value_removed"
        assertTrue(values.protectedPutString(keptKey, "before"))
        assertTrue(values.protectedPutString(removedKey, "before"))
        assertEquals("before", values.protectedGetString(keptKey, ""))
        failTwice(watchdog)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val hooked = AtomicBoolean(false)
        FakeAndroidKeyStore.Registry.onGenerate = { alias ->
            if (alias == MAC_KEY && hooked.compareAndSet(false, true)) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val replaced = AtomicBoolean(false)
        val replacement = thread {
            ProtectedPrefsStore.markOperationalFailure()
            replaced.set(watchdog.consumeKeystoreOutage())
        }
        val wrote = AtomicBoolean(false)
        var writer: Thread? = null
        try {
            assertTrue("the replacement starts", entered.await(5, TimeUnit.SECONDS))
            writer = thread {
                val put = values.protectedPutString(keptKey, "kept")
                val batch = values.protectedPutAll(listOf(batchKey to "batched", keptKey to "updated"))
                values.removeProtected(removedKey)
                wrote.set(put && batch)
            }
            writer.join(1_000)
            assertFalse("a protected write waits for the key replacement", writer.isAlive)
            release.countDown()
            replacement.join(10_000)
            writer.join(10_000)
            assertFalse("the replacement finishes", replacement.isAlive)
            assertFalse("the write finishes", writer.isAlive)
            assertTrue("the response starts", replaced.get())
            assertTrue("the write lands", wrote.get())
            val reader = ProtectedPrefsStore(prefs)
            assertEquals("updated", reader.protectedGetString(keptKey, ""))
            assertEquals("batched", reader.protectedGetString(batchKey, ""))
            assertFalse("a removal during the replacement stays removed", prefs.contains(removedKey))
            assertNull("a removed value reads as absent", reader.readProtectedValueOrNull(removedKey))
            assertFalse("a value lost with the key latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        } finally {
            release.countDown()
            replacement.join(10_000)
            writer?.join(10_000)
            FakeAndroidKeyStore.Registry.onGenerate = {}
        }
    }

    @Test
    fun `a repository opens and a write lands while the lost values are rewritten`() {
        val memory = InMemorySharedPreferences()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val hooked = AtomicBoolean(false)
        val calls = AtomicInteger(0)
        val storage = object : SharedPreferences by memory {
            override fun getAll(): MutableMap<String, *> {
                val all = memory.all
                if (KeystoreManager.keyReplaced.get() && calls.incrementAndGet() == 2 && hooked.compareAndSet(false, true)) {
                    entered.countDown()
                    release.await(5, TimeUnit.SECONDS)
                }
                return all
            }
        }
        val watchdog = SecurityStateRepository(storage)
        watchdog.saveConfig(CONFIG)
        val app = SecurityStateRepository(storage)
        assertEquals(CONFIG, app.readConfig())
        failTwice(watchdog)
        val replaced = AtomicBoolean(false)
        val replacement = thread {
            ProtectedPrefsStore.markOperationalFailure()
            replaced.set(watchdog.consumeKeystoreOutage())
        }
        var opener: Thread? = null
        var writer: Thread? = null
        try {
            assertTrue("the rewrite starts", entered.await(5, TimeUnit.SECONDS))
            opener = thread { SecurityStateRepository(storage) }
            opener.join(1_000)
            assertFalse("opening a repository waits for the rewrite", opener.isAlive)
            val wrote = AtomicBoolean(false)
            writer = thread {
                app.setStreak(7)
                wrote.set(true)
            }
            writer.join(1_000)
            assertFalse("a protected write waits for the rewrite", writer.isAlive)
            release.countDown()
            replacement.join(10_000)
            opener.join(10_000)
            writer.join(10_000)
            assertFalse("the replacement finishes", replacement.isAlive)
            assertTrue("the response starts", replaced.get())
            assertTrue("the write lands", wrote.get())
            val reader = SecurityStateRepository(storage)
            assertEquals(CONFIG, reader.readConfig())
            assertEquals(7, reader.getStreak())
            assertFalse("a value lost with the key latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        } finally {
            release.countDown()
            replacement.join(10_000)
            opener?.join(10_000)
            writer?.join(10_000)
        }
    }

    @Test
    fun `a key replacement races with a save, an open and a clock read without deadlock`() {
        val storage = InMemorySharedPreferences()
        prefs = storage
        val watchdog = SecurityStateRepository(storage)
        watchdog.saveConfig(CONFIG)
        val app = SecurityStateRepository(storage)
        assertEquals(CONFIG, app.readConfig())
        failTwice(watchdog)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val hooked = AtomicBoolean(false)
        FakeAndroidKeyStore.Registry.onGenerate = { alias ->
            if (alias == MAC_KEY && hooked.compareAndSet(false, true)) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val replaced = AtomicBoolean(false)
        val replacement = thread {
            ProtectedPrefsStore.markOperationalFailure()
            replaced.set(watchdog.consumeKeystoreOutage())
        }
        val saved = CONFIG.copy(notificationTailMinutes = CONFIG.notificationTailMinutes + 5)
        val wrote = AtomicBoolean(false)
        var saver: Thread? = null
        var opener: Thread? = null
        var reader: Thread? = null
        var clockReader: Thread? = null
        try {
            assertTrue("the replacement starts", entered.await(5, TimeUnit.SECONDS))
            saver = thread {
                wrote.set(app.saveConfig(saved) == saved)
                app.setStreak(9)
            }
            opener = thread { SecurityStateRepository(storage) }
            reader = thread { app.consumeStateTamperFlag() }
            clockReader = thread { app.getMonotonicNow() }
            Thread.sleep(50)
            release.countDown()
            for (running in listOf(replacement, saver, opener, reader, clockReader)) running.join(10_000)
            assertFalse("the replacement finishes", replacement.isAlive)
            assertFalse("the save finishes", saver.isAlive)
            assertFalse("the open finishes", opener.isAlive)
            assertFalse("the tamper check finishes", reader.isAlive)
            assertFalse("the clock read finishes", clockReader.isAlive)
            assertTrue("the response starts", replaced.get())
            assertTrue("the save lands", wrote.get())
            val stored = SecurityStateRepository(storage)
            assertEquals(saved, stored.readConfig())
            assertEquals(9, stored.getStreak())
        } finally {
            release.countDown()
            for (running in listOfNotNull(replacement, saver, opener, reader, clockReader)) running.join(10_000)
            FakeAndroidKeyStore.Registry.onGenerate = {}
        }
    }

    @Test
    fun `a value deleted before the loss still reads as its strictest one`() {
        val repository = SecurityStateRepository(prefs)
        repository.saveConfig(CONFIG)
        assertEquals(CONFIG, repository.readConfig())
        prefs.edit().remove("config_wipe_threshold").commit()
        failTwice(repository)
        ProtectedPrefsStore.markOperationalFailure()
        assertTrue(repository.consumeKeystoreOutage())

        assertEquals(1, repository.readConfig()!!.wipeThreshold)
        assertEquals(1, storedConfig()!!.wipeThreshold)
    }

    @Test
    fun `an answer the Keystore refuses is kept and stored later`() {
        val crypto = FailingReadsCrypto()
        val mark = EnforcementStateStore.KEY_LOSS_UNANSWERED
        val store = ProtectedPrefsStore(prefs, crypto)
        val state = EnforcementStateStore(prefs, store)
        store.protectedPutString(mark, "true")
        assertTrue(state.isKeyLossUnanswered())
        crypto.failAll()
        state.answerKeyLoss()
        crypto.failAll(false)
        assertFalse(state.isKeyLossUnanswered())
        assertEquals("true", store.readProtectedValue(mark))

        state.storeUnstored()
        assertEquals("false", store.readProtectedValue(mark))
    }

    @Test
    fun `an earlier answer still to be stored does not hide a new loss`() {
        val crypto = FailingReadsCrypto()
        val store = ProtectedPrefsStore(prefs, crypto)
        val state = EnforcementStateStore(prefs, store)
        crypto.failAll()
        state.answerKeyLoss()
        crypto.failAll(false)
        store.protectedPutString(EnforcementStateStore.KEY_LOSS_UNANSWERED, "true")
        state.forgetEarlierKeyLossAnswer()

        assertTrue(state.isKeyLossUnanswered())
        state.storeUnstored()
        assertTrue(state.isKeyLossUnanswered())
    }

    private fun unansweredLookupsKeepEveryKey(silent: Boolean) {
        SecurityStateRepository(prefs).saveConfig(CONFIG)
        createPinKey()
        val before = appKeys()
        FakeAndroidKeyStore.failLookups(silent = silent)
        val repository = SecurityStateRepository(prefs)
        repeat(2) { assertFalse(failedCheck(repository)) }
        assertTrue(failedCheck(repository))
        FakeAndroidKeyStore.failLookups(false)

        assertEquals(before, appKeys())
        assertEquals(CONFIG, repository.readConfig())
    }

    @Test
    fun `a Keystore that does not answer keeps every key`() = unansweredLookupsKeepEveryKey(silent = false)

    @Test
    fun `a Keystore that does not answer and gives no error keeps every key`() = unansweredLookupsKeepEveryKey(silent = true)

    /** The keys look damaged or missing, and one step of the proof with the spare key fails. */
    private fun aFailedStepKeepsEveryKey(step: SpareKeyStep) {
        val stored = SecurityStateRepository(prefs)
        stored.saveConfig(CONFIG)
        setPin(stored, save = true)
        val before = appKeys()
        try {
            for (alias in listOf(MASTER_KEY, MAC_KEY, PIN_KEY)) {
                FakeAndroidKeyStore.failSpareKey(step)
                FakeAndroidKeyStore.damage(alias)
                assertThrows("$alias", Exception::class.java) {
                    if (alias == PIN_KEY) PinManager.isPinKeyDamaged() else KeystoreManager(creation = KeyCreation.REPLACE)
                }
                assertEquals(alias, before, appKeys())
                FakeAndroidKeyStore.repair(alias)
            }
        } finally {
            FakeAndroidKeyStore.failSpareKey(null)
        }
        assertEquals(CONFIG, storedConfig())
        assertTrue(SecurityStateRepository(prefs).isPinUsable())
    }

    @Test
    fun `a spare key that cannot be created keeps every key`() = aFailedStepKeepsEveryKey(SpareKeyStep.CREATE)

    @Test
    fun `a spare key that is not listed keeps every key`() = aFailedStepKeepsEveryKey(SpareKeyStep.LIST)

    @Test
    fun `a spare key that cannot be read keeps every key`() = aFailedStepKeepsEveryKey(SpareKeyStep.READ)

    @Test
    fun `a spare key that cannot be used keeps every key`() = aFailedStepKeepsEveryKey(SpareKeyStep.USE)

    @Test
    fun `a spare key that cannot be deleted keeps every key`() = aFailedStepKeepsEveryKey(SpareKeyStep.DELETE)

    @Test
    fun `one failed read right after the proof keeps every key`() {
        createPinKey()
        val before = appKeys()
        for (alias in listOf(MASTER_KEY, MAC_KEY)) {
            FakeAndroidKeyStore.failNextRead(alias)
            KeystoreManager(creation = KeyCreation.REPLACE)
            assertEquals(alias, before, appKeys())
        }
        FakeAndroidKeyStore.failNextRead(PIN_KEY)
        assertFalse(PinManager.isPinKeyDamaged())
    }

    @Test
    fun `the first run creates the keys in an empty Keystore`() {
        keys.clear()
        SecurityStateRepository(prefs).saveConfig(CONFIG)

        assertEquals(CONFIG, storedConfig())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a Keystore that lists its keys but cannot use them keeps every key`() {
        val open = SecurityStateRepository(prefs)
        open.saveConfig(CONFIG)
        setPin(open, save = true)
        val before = HashMap(keys)
        FakeAndroidKeyStore.failKeyUse()
        for (repository in listOf(open, SecurityStateRepository(prefs))) {
            repeat(7) { check ->
                assertEquals(StoredPin.CouldNotCheck, repository.readPin())
                assertEquals("the response starts at every third check", check % 3 == 2, repository.consumeKeystoreOutage())
                assertEquals(before, HashMap(keys))
            }
            repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        }
        FakeAndroidKeyStore.failKeyUse(false)

        for (repository in listOf(open, SecurityStateRepository(prefs))) {
            assertEquals(CONFIG, repository.readConfig())
            val pin = repository.usablePinData()!!
            assertTrue(PinManager().verifyPin(PIN, pin.salt, pin.hash, pin.iterations, pin.algorithm))
        }
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private fun allKeysLostAreCreatedAgain(left: Map<String, SecretKey>) {
        val before = SecurityStateRepository(prefs)
        before.saveConfig(CONFIG)
        setPin(before, save = true)
        keys.clear()
        keys.putAll(left)
        val repository = SecurityStateRepository(prefs)
        repeat(2) {
            assertFalse(failedCheck(repository))
            assertEquals("no key is created before the failure lasted", left, HashMap(keys))
        }
        assertTrue(failedCheck(repository))

        assertTrue(keys.containsKey(MASTER_KEY) && keys.containsKey(MAC_KEY))
        assertFalse("the spare key is deleted", keys.containsKey(SPARE_KEY))
        assertEquals(StoredPin.Lost, repository.readPin())
        setPin(repository, save = true)
        assertTrue(repository.isPinUsable())
        repository.saveConfig(CONFIG, armedPinVerified = true)
        assertEquals("values can be stored again", CONFIG, storedConfig())
    }

    @Test
    fun `all keys lost at once are created again when the tamper response starts`() = allKeysLostAreCreatedAgain(emptyMap())

    @Test
    fun `a spare key a killed process left is no key of the app`() {
        val spare = keys.getValue(MASTER_KEY)
        val keystore = KeystoreManager()
        allKeysLostAreCreatedAgain(mapOf(SPARE_KEY to spare))

        keys.clear()
        keys[SPARE_KEY] = spare
        assertThrows("the lookup counts as failed", Exception::class.java) { keystore.isLiveArmed() }
    }

    @Test
    fun `every open store uses the new key`() {
        val open = SecurityStateRepository(prefs)
        open.saveConfig(CONFIG)
        FakeAndroidKeyStore.damage(MAC_KEY)
        val repository = SecurityStateRepository(prefs)
        repeat(3) { failedCheck(repository) }
        val changed = CONFIG.copy(wipeThreshold = 1)
        repository.saveConfig(changed)

        assertEquals(changed, open.readConfig())
    }

    @Test
    fun `a damaged PIN key of the stored PIN is not replaced when a PIN is set`() {
        val repository = SecurityStateRepository(prefs)
        storePin(repository, PinManager.KEYED_ALGORITHM)
        val before = appKeys()
        FakeAndroidKeyStore.damage(PIN_KEY)

        assertThrows(Exception::class.java) { setPin(repository) }

        assertEquals(before, appKeys())
    }

    @Test
    fun `a damaged PIN key is not replaced while the stored PIN cannot be read`() {
        val crypto = FailingReadsCrypto()
        val repository = SecurityStateRepository(prefs, crypto)
        storePin(repository, PinManager.DEFAULT_ALGORITHM)
        val before = appKeys()
        crypto.failMacFor += "pin_record"
        FakeAndroidKeyStore.damage(PIN_KEY)

        assertThrows(Exception::class.java) { setPin(repository) }

        assertEquals(before, appKeys())
    }

    @Test
    fun `a damaged PIN key no stored PIN uses is replaced when a PIN is set`() {
        val repository = SecurityStateRepository(prefs)
        createPinKey()
        FakeAndroidKeyStore.damage(PIN_KEY)
        setPin(repository)

        storePin(repository, PinManager.DEFAULT_ALGORITHM)
        FakeAndroidKeyStore.damage(PIN_KEY)
        setPin(repository)
    }

    @Test
    fun `a damaged PIN key of the stored PIN counts as lost when the tamper response starts`() {
        val repository = SecurityStateRepository(prefs)
        storePin(repository, PinManager.KEYED_ALGORITHM)
        val before = keys[PIN_KEY]
        FakeAndroidKeyStore.damage(PIN_KEY)
        repeat(2) {
            assertEquals(StoredPin.CouldNotCheck, repository.readPin())
            assertFalse(repository.consumeKeystoreOutage())
            assertSame(before, keys[PIN_KEY])
        }
        assertEquals(StoredPin.CouldNotCheck, repository.readPin())
        assertTrue(repository.consumeKeystoreOutage())

        assertEquals("the PIN can be set again", StoredPin.Lost, repository.readPin())
        setPin(repository)
    }

    /** A PIN set over a lost one, up to the save: the save is refused, or the process ends before it. */
    private fun aNewPinNotSavedLeavesALostPin(lose: (SecurityStateRepository) -> Unit) {
        val repository = SecurityStateRepository(prefs)
        storePin(repository, PinManager.KEYED_ALGORITHM)
        lose(repository)
        assertEquals(StoredPin.Lost, repository.readPin())

        setPin(repository)

        for (reader in listOf(repository, SecurityStateRepository(prefs))) {
            assertEquals(StoredPin.Lost, reader.readPin())
            assertEquals(PinGateDecision.PinUnreadable, resolvePinGate(reader))
        }
    }

    @Test
    fun `a new PIN that is not saved leaves a lost PIN, not a wrong one, after a missing key`() =
        aNewPinNotSavedLeavesALostPin { keys.remove(PIN_KEY) }

    @Test
    fun `a new PIN that is not saved leaves a lost PIN, not a wrong one, after a damaged key`() =
        aNewPinNotSavedLeavesALostPin { repository ->
            FakeAndroidKeyStore.damage(PIN_KEY)
            repeat(3) {
                repository.readPin()
                repository.consumeKeystoreOutage()
            }
        }

    @Test
    fun `no PIN key is created while the lost PIN cannot be given up`() {
        val disk = FailingCommits()
        val repository = SecurityStateRepository(disk)
        storePin(repository, PinManager.KEYED_ALGORITHM)
        keys.remove(PIN_KEY)
        disk.failCommits = true

        assertThrows(Exception::class.java) { setPin(repository) }

        assertNull(keys[PIN_KEY])
    }

    private companion object {
        const val MASTER_KEY = "AirgateMasterKey"
        const val MAC_KEY = "AirgateHmacKey"
        const val PIN_KEY = "AirgatePinKey"
        const val SPARE_KEY = "AirgateKeystoreProbe"
        const val PIN = "246810"
        val CONFIG = AppConfig(wipeThreshold = 2)
    }
}
