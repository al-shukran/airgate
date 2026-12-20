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

package com.airgate.ui

import android.content.Context
import android.content.SharedPreferences
import android.os.Looper
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import com.airgate.ui.screens.AuthPinScreen
import com.airgate.ui.screens.DashboardScreen
import com.airgate.ui.screens.SettingsScreen
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/**
 * Reads made while a screen composes run on the main thread. A read that has
 * to repair or complete protected state (a deleted PIN lockout deadline, the
 * live-armed marker, the clock's MAC marker) stores it on the write thread,
 * so no keystore key is generated on the main thread; and Settings saves its
 * last change when it pauses, not only when it is disposed.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ReadPathWritesOffMainThreadTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val elapsed = longArrayOf(1_000_000L)

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun pinScreen_repairsADeletedLockoutDeadlineOffTheMainThread() {
        val prefs = freshPrefs()
        val repository = repository(prefs)
        setPin(repository)
        drainProtectedWrites()
        prefs.edit().remove(KEY_LOCKOUT).commit()
        FakeAndroidKeyStore.clearGeneratedOn()

        composeRule.setContent { AuthPinScreen(repository = repository, onAuthenticated = {}) }
        composeRule.waitForIdle()

        assertStateWritesOffMainThread()
        assertTrue("the repaired deadline is stored", prefs.contains(KEY_LOCKOUT))
        assertTrue(repository.getPinLockoutRemainingMs() > 0L)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun aRepairedLockoutDeadlineIsKeptUntilItLandsAndNeverPushedOut() {
        val prefs = freshPrefs()
        val repository = repository(prefs)
        val other = repository(prefs)
        drainProtectedWrites()
        prefs.edit().remove(KEY_LOCKOUT).commit()
        val release = CountDownLatch(1)
        SecurityStateRepository.writeAsync { release.await(5, TimeUnit.SECONDS) }

        val first = repository.getPinLockoutUntil()
        assertTrue(first > repository.getMonotonicNow())
        assertFalse("nothing is stored on the reading thread", prefs.contains(KEY_LOCKOUT))
        elapsed[0] += 30_000L
        assertEquals("a later read does not push the lockout out", first, repository.getPinLockoutUntil())
        assertEquals("another repository reads the same lockout", first, other.getPinLockoutUntil())

        release.countDown()
        drainProtectedWrites()
        elapsed[0] += 30_000L
        assertTrue(prefs.contains(KEY_LOCKOUT))
        assertEquals("the stored lockout is the one read before", first, repository.getPinLockoutUntil())
        assertEquals(first, other.getPinLockoutUntil())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun aResetWhileTheRepairWaitsIsNotUndoneByIt() {
        val prefs = freshPrefs()
        val repository = repository(prefs)
        drainProtectedWrites()
        prefs.edit().remove(KEY_LOCKOUT).commit()
        val release = CountDownLatch(1)
        SecurityStateRepository.writeAsync { release.await(5, TimeUnit.SECONDS) }

        assertTrue(repository.getPinLockoutUntil() > 0L)
        repository.clearPinFailures()
        assertEquals(0L, repository.getPinLockoutUntil())

        release.countDown()
        drainProtectedWrites()
        assertEquals("the queued repair does not overwrite the reset", 0L, repository.getPinLockoutUntil())
    }

    @Test
    fun dashboard_storesAMissingLiveArmedMarkerOffTheMainThread() {
        val prefs = freshPrefs()
        val saving = repository(prefs)
        setPin(saving)
        val live = AppConfig(isEnabled = true, dryRunMode = false)
        assertEquals(live, saving.saveConfig(live))
        // An install from before the marker, or a live save whose marker write failed.
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateLiveArmed") }
        val repository = repository(prefs)
        drainProtectedWrites()
        FakeAndroidKeyStore.clearGeneratedOn()

        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
        }
        composeRule.waitUntil(15_000) {
            composeRule.onAllNodesWithTag("master_activation_switch").fetchSemanticsNodes().isNotEmpty()
        }
        drainProtectedWrites()

        val generated = FakeAndroidKeyStore.generatedOn()
        assertTrue("the marker is stored: $generated", generated.keys.any { it.startsWith("AirgateLiveArmed") })
        assertNoKeyGeneratedOnMain(generated)
        assertTrue(repository.getConfig().isEnabled)
        assertFalse(repository.getConfig().dryRunMode)
    }

    @Test
    fun clock_storesItsMacMarkerOffTheMainThread() {
        val prefs = freshPrefs()
        val repository = repository(prefs)
        drainProtectedWrites()
        // An anchor written in an earlier boot by a build without the MAC marker.
        prefs.edit()
            .putLong("monotonic_clock_anchor", 9_000_000_000L)
            .putLong("monotonic_clock_anchor_elapsed", elapsed[0] + 1_000_000L)
            .putInt("monotonic_clock_anchor_boot", -1)
            .remove("monotonic_clock_anchor_mac")
            .commit()
        assertFalse(prefs.contains(KEY_MAC_ON))
        FakeAndroidKeyStore.clearGeneratedOn()

        assertTrue(repository.getMonotonicNow() >= 9_000_000_000L)
        drainProtectedWrites()

        assertStateWritesOffMainThread()
        assertTrue("the MAC marker is stored", prefs.contains(KEY_MAC_ON))
        assertFalse("the upgrade raises no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun settings_savesTheLastChangeWhenTheScreenPauses() {
        val repository = repository(freshPrefs())
        setPin(repository)
        val owner = object : LifecycleOwner {
            val registry = LifecycleRegistry.createUnsafe(this)
            override val lifecycle: Lifecycle get() = registry
        }
        owner.registry.currentState = Lifecycle.State.RESUMED
        composeRule.setContent {
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                SettingsScreen(
                    repository = repository,
                    onNavigateToPinManagement = {},
                    onBack = {},
                    useSystemColors = false,
                    onUseSystemColorsChange = {}
                )
            }
        }

        val slider = composeRule.onNodeWithTag("threat_limit_slider").performScrollTo()
        // The debounce timer (on the test clock) must not fire before the pause.
        composeRule.mainClock.autoAdvance = false
        slider.performSemanticsAction(SemanticsActions.SetProgress) { it(2f) }
        drainProtectedWrites()
        assertNotEquals("the debounced save has not run yet", 2, repository.getConfig().wipeThreshold)

        owner.registry.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
        drainProtectedWrites()

        assertEquals(2, repository.getConfig().wipeThreshold)
    }

    private fun assertStateWritesOffMainThread() {
        drainProtectedWrites()
        val generated = FakeAndroidKeyStore.generatedOn()
        assertTrue("no protected write ran: $generated", generated.keys.any { it.startsWith("AirgateStateGen.") })
        assertNoKeyGeneratedOnMain(generated)
    }

    private fun assertNoKeyGeneratedOnMain(generated: Map<String, Thread>) {
        val onMain = generated.filterValues { it == Looper.getMainLooper().thread }.keys
        assertTrue("keys generated on the main thread: $onMain", onMain.isEmpty())
    }

    private fun freshPrefs(): SharedPreferences {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        return prefs
    }

    private fun repository(prefs: SharedPreferences) =
        SecurityStateRepository(prefs, null, { true }) { elapsed[0] }

    private fun setPin(repository: SecurityStateRepository) {
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
    }

    private companion object {
        const val PREFS_NAME = "read_path_writes_test_prefs"
        const val PIN = "246810"
        const val KEY_LOCKOUT = "pin_lockout_until_protected"
        const val KEY_MAC_ON = "monotonic_clock_anchor_mac_on"
    }
}
