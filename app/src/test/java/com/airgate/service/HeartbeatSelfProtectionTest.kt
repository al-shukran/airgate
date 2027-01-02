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
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.engine.AlarmNotifier
import com.airgate.engine.GraceWipeScheduler
import com.airgate.engine.ThreatEngine
import com.airgate.policy.DevicePolicyEnforcer
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import java.io.File
import java.time.Duration
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.shadows.ShadowSystemClock

/**
 * The watchdog heartbeat: an unexplained gap beyond the threshold while armed, a
 * start after a force stop across a reboot, and a changed or deleted heartbeat
 * start the normal self-tamper response. Normal restarts, a reboot with no
 * marker while armed and a paused gap do not; a fresh first setup stores a
 * heartbeat without a response.
 */
@RunWith(AndroidJUnit4::class)
class HeartbeatSelfProtectionTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private class Binder : DhizukuBinderWrapper {
        var wipes = 0
        var uninstallBlocked = false
        var userControlDisabled = listOf<String>()

        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun setUninstallBlocked(admin: ComponentName, packageName: String, blocked: Boolean): Boolean {
            uninstallBlocked = blocked
            return true
        }
        override fun isUninstallBlocked(admin: ComponentName, packageName: String): Boolean = uninstallBlocked
        override fun setUserControlDisabledPackages(admin: ComponentName, packages: List<String>): Boolean {
            userControlDisabled = packages
            return true
        }
        override fun getUserControlDisabledPackages(admin: ComponentName): List<String> = userControlDisabled
        override fun wipeDevice(flags: Int): Boolean {
            wipes++
            return true
        }
    }

    private class Ctx(private val dir: File) : ContextWrapper(null) {
        override fun getPackageName() = "com.airgate"
        override fun getFilesDir() = dir
        override fun getSystemService(name: String): Any? = null
    }

    private class Notifier(c: Context) : AlarmNotifier(c) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private class Sched : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        val delays = mutableListOf<Long>()
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig): WipeScheduleResult {
            delays += config.graceWindowSeconds * 1000L
            return WipeScheduleResult.EXACT_SCHEDULED
        }
        override fun scheduleDelay(delayMs: Long): WipeScheduleResult {
            delays += delayMs
            return WipeScheduleResult.EXACT_SCHEDULED
        }
        override fun cancel() {}
    }

    private var bootId: String? = "boot-1"
    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private val binder = Binder()
    private lateinit var ctx: Ctx
    private lateinit var notifier: Notifier

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        ctx = Ctx(File(System.getProperty("java.io.tmpdir"), "ag_heartbeat_${UUID.randomUUID()}").apply { mkdirs() })
        notifier = Notifier(ctx)
    }

    private fun open(
        file: SharedPreferences,
        prefsCrypto: PrefsCrypto = crypto,
        id: String? = bootId,
        count: Int? = 1
    ) = SecurityStateRepository(
        file,
        prefsCrypto,
        bootCountProvider = { count },
        bootIdProvider = { id },
        elapsedRealtimeProvider = { SystemClock.elapsedRealtime() }
    )

    private fun repo() = open(prefs)

    private fun audit(repository: SecurityStateRepository): PostureAudit {
        val dhizuku = DhizukuManager(ctx, binder)
        val engine = ThreatEngine(
            ctx, repository, dhizuku,
            customWindowMs = 0L,
            alarmNotifier = notifier,
            graceWipeScheduler = Sched()
        )
        return PostureAudit(
            ctx, repository, dhizuku, engine,
            policyEnforcer = DevicePolicyEnforcer(ctx, dhizuku),
            expectedSignatureHash = "x"
        )
    }

    private fun arm(repository: SecurityStateRepository): SecurityStateRepository {
        assertTrue(
            repository.savePin(
                ByteArray(32) { 9 }, ByteArray(16) { 6 },
                PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
            )
        )
        val config = AppConfig(
            isEnabled = true,
            dryRunMode = false,
            graceWindowSeconds = 0,
            selfTamperTier = ResponseTier.INSTANT_WIPE
        )
        assertTrue(repository.saveConfig(config, armedPinVerified = true).isEnabled)
        repository.setSecurityState(SecurityState.ARMED_COMPLIANT)
        return repository
    }

    private fun armedRepo(): SecurityStateRepository = arm(repo())

    @Test
    fun `a heartbeat gap beyond the threshold starts the self tamper response`() {
        val repository = armedRepo()
        val audit = audit(repository)
        assertFalse("the first check stores the baseline heartbeat", audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))

        assertTrue("a gap beyond the threshold is tampering", audit.checkTamperOnly())
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertEquals(1, binder.wipes)
        val reason = repository.getVtReason(ViolationType.DO_RESTRICTION_MISSING).orEmpty()
        assertTrue(reason, reason.contains("heartbeat"))
    }

    @Test
    fun `a cleared install with the Device Owner uninstall block still set starts the self tamper response`() {
        binder.uninstallBlocked = true
        val repository = repo()
        assertFalse(repository.isPinSet())

        assertTrue(audit(repository).checkTamperOnly())

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
        val reason = repository.getVtReason(ViolationType.DO_RESTRICTION_MISSING).orEmpty()
        assertTrue(reason, reason.contains("cleared"))
    }

    @Test
    fun `a cleared install with the user control block still set starts the self tamper response`() {
        binder.userControlDisabled = listOf("com.airgate")
        val repository = repo()
        val dhizuku = DhizukuManager(ctx, binder)
        val engine = ThreatEngine(
            ctx, repository, dhizuku,
            customWindowMs = 0L, alarmNotifier = notifier, graceWipeScheduler = Sched()
        )
        val audit = PostureAudit(
            ctx, repository, dhizuku, engine,
            policyEnforcer = DevicePolicyEnforcer(ctx, dhizuku, sdkInt = 30),
            expectedSignatureHash = "x"
        )

        assertTrue(audit.checkTamperOnly())

        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
    }

    @Test
    fun `a fresh first setup stores a heartbeat without a response`() {
        val repository = repo()

        assertFalse(audit(repository).checkTamperOnly())

        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(0, repository.getVtCount(ViolationType.DO_RESTRICTION_MISSING))
        assertTrue(prefs.contains("watchdog_heartbeat"))
    }

    @Test
    fun `a short gap and a normal restart do not start a response`() {
        val repository = armedRepo()
        assertFalse(audit(repository).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(119_000L))
        val restarted = open(prefs.afterRestart())

        assertFalse(audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
    }

    @Test
    fun `a start after a reboot without a boot marker starts the self tamper response`() {
        val repository = armedRepo()
        assertFalse(audit(repository).checkTamperOnly())

        // Force stopped before the reboot: no boot receiver marker for this boot.
        bootId = "boot-2"
        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))

        val restarted = repo()
        assertTrue(audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
    }

    @Test
    fun `a changed or deleted heartbeat record starts the self tamper response`() {
        val repository = armedRepo()
        val audit = audit(repository)
        assertFalse(audit.checkTamperOnly())

        prefs.edit().remove("watchdog_heartbeat").commit()

        assertTrue(audit.checkTamperOnly())
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
    }

    @Test
    fun `a heartbeat gap while paused starts no response`() {
        val repository = armedRepo()
        val audit = audit(repository)
        assertFalse(audit.checkTamperOnly())
        repository.saveConfig(AppConfig(isEnabled = false, dryRunMode = false, graceWindowSeconds = 0), armedPinVerified = true)

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))

        assertFalse(audit.checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
    }

    @Test
    fun `a refused heartbeat write keeps the newest heartbeat and starts no response`() {
        val disk = FailingCommits()
        val localCrypto = JvmPrefsCrypto()
        val first = arm(open(disk, localCrypto, "boot-1", 1))
        val audit = audit(first)
        assertFalse(audit.checkTamperOnly())

        disk.failCommits = true
        repeat(15) {
            ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
            assertFalse("a refused heartbeat write is no gap", audit.checkTamperOnly())
        }
        assertEquals(SecurityState.ARMED_COMPLIANT, first.getSecurityState())
    }
}
