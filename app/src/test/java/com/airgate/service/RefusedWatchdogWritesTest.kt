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
import com.airgate.data.repository.BootMarker
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.defense.SelfDefenseManager
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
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
 * Refused heartbeat and boot marker writes stay in memory and are retried, so a
 * full disk does not start a false self-tamper response, a refused marker still
 * explains a normal reboot while the refusal lasts, and a leftover marker cannot
 * excuse a gap or a force stop. The alarm audit keeps the heartbeat fresh while
 * the service is down.
 */
@RunWith(AndroidJUnit4::class)
class RefusedWatchdogWritesTest {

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
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig): WipeScheduleResult = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long): WipeScheduleResult = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    private val crypto = JvmPrefsCrypto()
    private val binder = Binder()
    private lateinit var ctx: Ctx
    private lateinit var notifier: Notifier

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
        ctx = Ctx(File(System.getProperty("java.io.tmpdir"), "ag_watchdog_${UUID.randomUUID()}").apply { mkdirs() })
        notifier = Notifier(ctx)
    }

    private fun open(
        file: SharedPreferences,
        markerFile: SharedPreferences? = null,
        id: String? = "boot-1",
        count: Int? = 1
    ) = SecurityStateRepository(
        file,
        crypto,
        bootCountProvider = { count },
        bootIdProvider = { id },
        updatedInstallProvider = { false },
        bootMarker = markerFile?.let { BootMarker(it, { id }, { count }) },
        elapsedRealtimeProvider = { SystemClock.elapsedRealtime() }
    )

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

    private fun alarmAudit(repository: SecurityStateRepository): PostureAudit {
        val dhizuku = DhizukuManager(ctx, binder)
        val engine = ThreatEngine(
            ctx, repository, dhizuku,
            customWindowMs = 0L,
            alarmNotifier = notifier,
            graceWipeScheduler = Sched()
        )
        val manager = object : SelfDefenseManager(ctx, dhizuku, engine, "x", repository) {
            override fun performSelfDefenseAudit(): Boolean = true
        }
        return PostureAudit(
            ctx, repository, dhizuku, engine,
            policyEnforcer = DevicePolicyEnforcer(ctx, dhizuku),
            expectedSignatureHash = "x",
            selfDefenseManager = manager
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

    @Test
    fun `a refused heartbeat write does not read as a gap after a restart in the same boot`() {
        val disk = FailingCommits()
        val first = arm(open(disk))
        val audit = audit(first)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        disk.failCommits = true
        repeat(3) {
            ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
            assertFalse("the refusal is still no gap while the process runs", audit.checkTamperOnly())
        }

        val restartedDisk = disk.afterRestart().also { it.failCommits = true }
        ShadowSystemClock.advanceBy(Duration.ofMillis(115_000L))
        val restarted = open(restartedDisk)

        assertFalse("a refused heartbeat is no gap after a restart in the same boot", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
    }

    @Test
    fun `a refused heartbeat write does not mask a later real gap`() {
        val disk = FailingCommits()
        val first = arm(open(disk))
        val audit = audit(first)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        disk.failCommits = true
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        disk.failCommits = false
        assertFalse("the pending heartbeat is stored when the storage accepts writes", audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))
        val forced = open(disk.afterRestart())

        assertTrue("a real gap after refused writes starts the response", audit(forced).checkTamperOnly())
        assertEquals(SecurityState.WIPING, forced.getSecurityState())
    }

    @Test
    fun `a refused heartbeat write followed by a restart with working storage starts the response`() {
        val disk = FailingCommits()
        val first = arm(open(disk))
        val audit = audit(first)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        disk.failCommits = true
        assertFalse(audit.checkTamperOnly())

        val restartedDisk = disk.afterRestart().also { it.failCommits = false }
        ShadowSystemClock.advanceBy(Duration.ofMillis(115_000L))
        val restarted = open(restartedDisk)

        assertTrue("the refused period cannot be told apart from a stopped watchdog", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
    }

    @Test
    fun `a refused boot marker write followed by a restart with working storage starts the response`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        markerFile.failCommits = true
        assertFalse(BootMarker(markerFile, { "boot-2" }, { 2 }).record())

        val restartedDisk = disk.afterRestart().also { it.failCommits = false }
        val restartedMarker = markerFile.afterRestart().also { it.failCommits = false }
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        val restarted = open(restartedDisk, restartedMarker, "boot-2", 2)

        assertTrue("the refused marker cannot be told apart from a force stop", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
    }

    @Test
    fun `a fresh install without Device Owner blocks stores a heartbeat without a response`() {
        val repository = open(FailingCommits())

        assertFalse(audit(repository).checkTamperOnly())

        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(0, binder.wipes)
    }

    @Test
    fun `a refused boot marker write still explains a normal reboot in the same process`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        markerFile.failCommits = true
        assertFalse(BootMarker(markerFile, { "boot-2" }, { 2 }).record())

        val restarted = open(disk, markerFile, "boot-2", 2)
        assertFalse("the refused marker is read back and explains the reboot", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
    }

    @Test
    fun `a refused boot marker write does not start a false response after a restart in the same boot`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        disk.failCommits = true
        markerFile.failCommits = true
        assertFalse(BootMarker(markerFile, { "boot-2" }, { 2 }).record())

        val restartedDisk = disk.afterRestart().also { it.failCommits = true }
        val restartedMarker = markerFile.afterRestart().also { it.failCommits = true }
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        val restarted = open(restartedDisk, restartedMarker, "boot-2", 2)

        assertFalse("a refused marker and heartbeat write is no force-stop verdict", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
    }

    @Test
    fun `a normal reboot explained by the boot marker stores the heartbeat and consumes the marker`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        assertTrue(BootMarker(markerFile, { "boot-2" }, { 2 }).record())
        val restartedMarker = markerFile.afterRestart()
        val restarted = open(disk.afterRestart(), restartedMarker, "boot-2", 2)

        assertFalse(audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
        assertFalse(
            "the marker is cleared once the post-reboot heartbeat is stored",
            restartedMarker.afterRestart().getBoolean("boot_marker", false)
        )
        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        assertFalse(audit(restarted).checkTamperOnly())
    }

    @Test
    fun `a leftover boot marker does not excuse a gap in the same boot`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())
        assertTrue(BootMarker(markerFile, { "boot-1" }, { 1 }).record())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))
        val restarted = open(disk.afterRestart(), markerFile.afterRestart(), "boot-1", 1)

        assertTrue("a marker for the same boot does not excuse a gap", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
    }

    @Test
    fun `a reboot without a boot marker starts the self tamper response`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        // Force stopped before the reboot: the boot receiver did not record a marker for boot-2.
        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        val restarted = open(disk.afterRestart(), markerFile.afterRestart(), "boot-2", 2)

        assertTrue("a boot with no marker for its own boot is a force stop", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
    }

    @Test
    fun `a leftover boot marker from an earlier boot does not explain a reboot or mask a force stop`() {
        val disk = FailingCommits()
        val markerFile = InMemorySharedPreferences()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())
        markerFile.edit()
            .putBoolean("boot_marker", true)
            .putString("boot_marker_id", "boot-1")
            .putInt("boot_marker_count", 1)
            .commit()

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        val restarted = open(disk.afterRestart(), markerFile.afterRestart(), "boot-2", 2)

        assertTrue("a marker from another boot does not explain this one", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
    }

    @Test
    fun `a refused gap check starts the response when storage accepts on a later check`() {
        val disk = FailingCommits()
        val repository = arm(open(disk))
        val audit = audit(repository)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))
        disk.failCommits = true
        assertFalse("a refused heartbeat write starts no response yet", audit.checkTamperOnly())
        assertEquals(0, binder.wipes)

        repeat(2) {
            ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
            assertFalse("the storage still refuses the heartbeat write", audit.checkTamperOnly())
            assertEquals(0, binder.wipes)
        }

        disk.failCommits = false
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        assertTrue("the gap response starts once the storage accepts the heartbeat", audit.checkTamperOnly())
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun `a refused missing marker check starts the response when storage accepts on the next check`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        val restartedDisk = disk.afterRestart().also { it.failCommits = true }
        val restartedMarker = markerFile.afterRestart()
        val restarted = open(restartedDisk, restartedMarker, "boot-2", 2)
        val restartedAudit = audit(restarted)

        assertFalse("a refused heartbeat write starts no response yet", restartedAudit.checkTamperOnly())
        assertEquals(0, binder.wipes)

        restartedDisk.failCommits = false
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        assertTrue("the missing-marker response starts once the storage accepts the heartbeat", restartedAudit.checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun `a storeUnstored retry after a refused gap check does not mask the gap verdict`() {
        val disk = FailingCommits()
        val repository = arm(open(disk))
        val audit = audit(repository)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        disk.failCommits = true
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))
        assertFalse("the gap check waits while the storage refuses", audit.checkTamperOnly())
        assertEquals(0, binder.wipes)

        disk.failCommits = false
        repository.storeUnstored()
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        assertTrue("the gap response starts after the pending retry", audit.checkTamperOnly())
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun `an alarm audit while storage still refuses does not mask a refused gap check`() {
        val disk = FailingCommits()
        val repository = arm(open(disk))
        val audit = audit(repository)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))
        disk.failCommits = true
        assertFalse("the gap check waits while the storage refuses", audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        alarmAudit(repository).executeCheck()
        assertEquals("a refused heartbeat write starts no response yet", 0, binder.wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())

        disk.failCommits = false
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        assertTrue("the gap response starts once the storage accepts the heartbeat", audit.checkTamperOnly())
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun `an alarm audit when storage accepts starts a refused gap response`() {
        val disk = FailingCommits()
        val repository = arm(open(disk))
        val audit = audit(repository)
        assertFalse(audit.checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(121_000L))
        disk.failCommits = true
        assertFalse("the gap check waits while the storage refuses", audit.checkTamperOnly())
        assertEquals(0, binder.wipes)

        disk.failCommits = false
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        alarmAudit(repository).executeCheck()
        assertEquals("the alarm audit starts the gap response once storage accepts", 1, binder.wipes)
        assertEquals(SecurityState.WIPING, repository.getSecurityState())
    }

    @Test
    fun `a missing marker alarm audit waits for storage to accept the heartbeat before responding`() {
        val disk = FailingCommits()
        val markerFile = FailingCommits()
        val first = arm(open(disk, markerFile))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMillis(5_000L))
        val restartedDisk = disk.afterRestart().also { it.failCommits = true }
        val restartedMarker = markerFile.afterRestart()
        val restarted = open(restartedDisk, restartedMarker, "boot-2", 2)

        alarmAudit(restarted).executeCheck()
        assertEquals("a refused heartbeat write starts no response yet", 0, binder.wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())

        restartedDisk.failCommits = false
        ShadowSystemClock.advanceBy(Duration.ofMillis(10_000L))
        assertTrue("the missing-marker response starts once the storage accepts the heartbeat", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.WIPING, restarted.getSecurityState())
        assertEquals(1, binder.wipes)
    }

    @Test
    fun `the alarm audit records a heartbeat so a later service check does not read the alarm interval as a gap`() {
        val disk = FailingCommits()
        val first = arm(open(disk))
        assertFalse(audit(first).checkTamperOnly())

        ShadowSystemClock.advanceBy(Duration.ofMinutes(15))
        assertTrue(alarmAudit(first).executeCheck())
        assertEquals(SecurityState.ARMED_COMPLIANT, first.getSecurityState())
        assertEquals(0, binder.wipes)

        ShadowSystemClock.advanceBy(Duration.ofMinutes(10))
        val restarted = open(disk.afterRestart())
        assertFalse("an alarm heartbeat allows the alarm cadence", audit(restarted).checkTamperOnly())
        assertEquals(SecurityState.ARMED_COMPLIANT, restarted.getSecurityState())
    }
}
