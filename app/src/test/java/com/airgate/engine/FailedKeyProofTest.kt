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

package com.airgate.engine

import android.content.ComponentName
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.service.AuditLoop
import com.airgate.service.PostureAudit
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.crypto.FakeAndroidKeyStore.SpareKeyStep
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A key is replaced only after the Keystore proved that it works. When that proof fails during a
 * real loss, the response starts all the same and the key is tried again three failed checks later.
 */
@RunWith(AndroidJUnit4::class)
class FailedKeyProofTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val keys get() = FakeAndroidKeyStore.Registry.keys
    private val prefs = InMemorySharedPreferences()
    private var wipes = 0

    private val dhizuku = DhizukuManager(context, object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }, transactionTimeoutMs = 30_000)

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private val watchdog by lazy { SecurityStateRepository(prefs) }

    @Before
    fun arm() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        val config = AppConfig(
            isEnabled = true, dryRunMode = false, graceWindowSeconds = 0,
            selfTamperTier = ResponseTier.INSTANT_WIPE
        )
        // An armed phone has a PIN, whose record every audit check reads.
        assertTrue(
            watchdog.savePin(ByteArray(32) { 9 }, ByteArray(16) { 6 }, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        )
        watchdog.saveConfig(config, armedPinVerified = true)
        auditChecks(1)
        assertEquals(0, wipes)
    }

    /** Audit checks as the watchdog runs them. */
    private fun auditChecks(times: Int) = repeat(times) {
        AuditLoop.tick(
            ensureNetworkRegistration = {}, checkWifiRadioState = {}, checkRadioState = {}, checkSettingsState = {},
            checkTamperOnly = {
                val engine = ThreatEngine(context, watchdog, dhizuku, alarmNotifier = notifier)
                PostureAudit(context, watchdog, dhizuku, engine, expectedSignatureHash = "x").checkTamperOnly()
            },
            checkpointClock = { watchdog.checkpointClock() }
        )
        drainProtectedWrites()
    }

    /** The keys are gone, as on a phone: here an open store holds them until a replacement ran. */
    private fun lose(vararg aliases: String) {
        val other = SecurityStateRepository(prefs)
        repeat(3) {
            ProtectedPrefsStore.markOperationalFailure()
            other.consumeKeystoreOutage()
        }
        // A check with no failure: the count starts again for the checks of the test.
        ProtectedPrefsStore.consumeOperationalFailureStreak()
        aliases.forEach(keys::remove)
    }

    @Test
    fun `a failed proof delays the replacement by three checks and the response still starts`() {
        lose(MAC_KEY)
        FakeAndroidKeyStore.failSpareKey(SpareKeyStep.CREATE)
        auditChecks(2)
        assertEquals(0, wipes)
        auditChecks(1)
        assertEquals("the response starts though the key could not be replaced", 1, wipes)
        assertNull(keys[MAC_KEY])

        FakeAndroidKeyStore.failSpareKey(null)
        auditChecks(2)
        assertNull("no new try before three more failed checks", keys[MAC_KEY])
        auditChecks(1)
        assertTrue(keys.containsKey(MAC_KEY))
    }

    @Test
    fun `with two lost keys and a failed second proof the settings key is replaced first`() {
        lose(MASTER_KEY, MAC_KEY)
        val settingsKey = keys[MASTER_KEY]
        FakeAndroidKeyStore.Registry.onGenerate = {
            if (it == MASTER_KEY) FakeAndroidKeyStore.failSpareKey(SpareKeyStep.CREATE)
        }
        auditChecks(3)
        assertEquals(1, wipes)
        assertNotSame(settingsKey, keys[MASTER_KEY])
        assertNull(keys[MAC_KEY])
        assertNull("the lost values are not stored yet", SecurityStateRepository(prefs).readConfig())

        FakeAndroidKeyStore.Registry.onGenerate = {}
        FakeAndroidKeyStore.failSpareKey(null)
        val replaced = keys[MASTER_KEY]
        auditChecks(2)
        assertNull(keys[MAC_KEY])
        auditChecks(1)
        assertTrue(keys.containsKey(MAC_KEY))
        assertSame(replaced, keys[MASTER_KEY])
        assertNotNull("the lost values are stored again", SecurityStateRepository(prefs).readConfig())
    }

    @Test
    fun `the keystore rule ends the failures a test set`() {
        FakeAndroidKeyStore.failSpareKey(SpareKeyStep.READ)
        FakeAndroidKeyStore.failNextRead(MAC_KEY)

        keyStoreRule.reset()

        assertNull(FakeAndroidKeyStore.Registry.failedStep)
        assertTrue(FakeAndroidKeyStore.Registry.failNextRead.isEmpty())
    }

    private companion object {
        const val MASTER_KEY = "AirgateMasterKey"
        const val MAC_KEY = "AirgateHmacKey"
    }
}
