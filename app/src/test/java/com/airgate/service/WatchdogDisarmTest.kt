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

package com.airgate.service

import android.content.ComponentName
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** The uninstall and force-stop blocks are lifted for a stored pause only. */
@RunWith(AndroidJUnit4::class)
class WatchdogDisarmTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val lifted = CountDownLatch(1)
    private var managers = 0

    private val binder = object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int) = true
        override fun setUninstallBlocked(admin: ComponentName, packageName: String, blocked: Boolean): Boolean {
            if (!blocked) lifted.countDown()
            return true
        }
    }

    /** Over the app's own preferences, with every access that arming needs granted. */
    private fun save(config: AppConfig) {
        val repository = SecurityStateRepository(context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE))
        if (!repository.isPinSet()) {
            repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        }
        assertEquals(config, repository.saveConfig(config, armedPinVerified = true))
    }

    private fun disarm() {
        WatchdogDisarm.disarm(context) { managers++; DhizukuManager(it, binder) }
        drainProtectedWrites()
    }

    @Test
    fun whileTheStoredSettingsAreArmed_theBlocksStay() {
        save(AppConfig(isEnabled = true, dryRunMode = false))
        disarm()
        assertEquals("the Device Owner is not asked", 0, managers)
    }

    @Test
    fun afterAStoredPause_theBlocksAreLifted() {
        save(AppConfig(isEnabled = true, dryRunMode = false))
        save(AppConfig(isEnabled = false))
        disarm()
        assertTrue(lifted.await(10, TimeUnit.SECONDS))
    }
}
