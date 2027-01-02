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

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import androidx.core.content.ContextCompat
import com.airgate.BuildConfig
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.NetworkDetector
import com.airgate.detector.RadioStateDetector
import com.airgate.detector.SignalListener
import com.airgate.detector.SystemSettingsDetector
import com.airgate.detector.UsbDetector
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.engine.LockedCountdown
import com.airgate.engine.ThreatEngine
import com.airgate.policy.DevicePolicyEnforcer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class WatchdogService : Service(), SignalListener {

    companion object {
        private const val POLL_INTERVAL_MS = LockedBootCountdown.CHECKPOINT_MS

        /** How often the running siren checks the stored alarm state for a stored disarm or acknowledgement. */
        private const val ALARM_STOP_CHECK_MS = 500L

        /** True once the audit loop, which saves the countdown clock, runs in this process; false before the first unlock. */
        @Volatile
        internal var isRunning = false

        fun startService(context: Context) {
            // minSdk is 26 (O), so startForegroundService is always supported.
            context.startForegroundService(Intent(context, WatchdogService::class.java))
        }
    }

    private lateinit var repository: SecurityStateRepository
    private lateinit var threatEngine: ThreatEngine
    private lateinit var postureAudit: PostureAudit
    private lateinit var alarmSiren: AlarmSiren
    private val alarmWatchScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    private lateinit var networkDetector: NetworkDetector
    private lateinit var radioStateDetector: RadioStateDetector
    private lateinit var usbDetector: UsbDetector
    private lateinit var systemSettingsDetector: SystemSettingsDetector

    // The 10s settings poll must never run on the main thread; it performs
    // binder/file/query work. Run it on a dedicated HandlerThread instead. The
    // tamper check rides the same loop: tamper circuits stay awake whether or
    // not the watchdog is enabled, so a paused monitor still escalates any
    // tampering with its own persisted state.
    private var auditThread: HandlerThread? = null
    private var auditHandler: Handler? = null

    // The detectors' broadcasts are delivered on this thread, never on the main
    // thread: their handling reads the config, which can store the live-armed
    // marker, and every protected write generates a keystore key.
    private var receiverThread: HandlerThread? = null

    // Enforcement (breach processing, wipe reconciliation, the boot self-defense
    // audit) must never run on the main thread: it reaches the Dhizuku binder,
    // which may block when the Dhizuku server is slow or wedged. Every entry
    // point below enqueues to this single worker and returns immediately, so a
    // detector broadcast or service callback can never stall the UI thread.
    private val breachExecutor: ExecutorService =
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "watchdog-enforcement").apply { isDaemon = true }
        }

    /** True once the credential-encrypted state was opened; false while the phone is locked. */
    @Volatile
    private var initialized = false

    /** True once the locked boot path ran in this service instance. */
    private var lockedBootHandled = false
    private val auditRunnable = object : Runnable {
        override fun run() {
            AuditLoop.tick(
                ensureNetworkRegistration = { networkDetector.ensureRegistered() },
                replayDroppedState = {
                    networkDetector.replayDroppedState()
                    usbDetector.replayDroppedState()
                },
                checkWifiRadioState = { networkDetector.checkWifiRadioState() },
                checkRadioState = { radioStateDetector.checkRadioState() },
                checkSettingsState = { systemSettingsDetector.checkSettingsState() },
                checkTamperOnly = { postureAudit.checkTamperOnly() },
                checkpointClock = { repository.checkpointClock() }
            )
            auditHandler?.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

    override fun onCreate() {
        super.onCreate()
        // Before the first unlock after a restart, credential-encrypted storage and the
        // Keystore cannot be read: show the foreground notification now and run only
        // the device-protected countdown path in onStartCommand.
        if (LockedCountdown.isUserUnlocked(applicationContext)) {
            initializeUnlocked()
        } else {
            startForegroundWithWatchdogNotification()
        }
    }

    /** Opens the credential-encrypted state and starts the full watchdog; only once the phone is unlocked. */
    private fun initializeUnlocked() {
        repository = SecurityStateRepository(applicationContext)
        alarmSiren = AlarmSiren.obtain(applicationContext)
        AlarmSiren.install(alarmSiren)
        startAlarmWatch()
        val dhizukuManager = DhizukuManager(applicationContext)
        threatEngine = ThreatEngine(applicationContext, repository, dhizukuManager)
        postureAudit = PostureAudit(
            applicationContext, repository, dhizukuManager, threatEngine,
            DevicePolicyEnforcer(applicationContext, dhizukuManager)
        )

        // The service always runs and registers its detectors; whether detected
        // events are ENFORCED (alarm / streak / wipe / hardening) is decided solely
        // by config.isEnabled in ThreatEngine / PostureAudit / SafetyNetScheduler.
        val isArmed = { repository.getConfig().isEnabled }
        networkDetector = NetworkDetector(applicationContext, this, isArmed = isArmed)
        radioStateDetector = RadioStateDetector(
            applicationContext, this,
            // On the enforcement worker, so it stays in order with the breaches queued there.
            onSeenOff = { type -> enqueueEnforcement { repository.endUpdateExemption(type) } },
            isArmed = isArmed
        )
        usbDetector = UsbDetector(applicationContext, this, isArmed)
        systemSettingsDetector = SystemSettingsDetector(applicationContext, this, repository)
        initialized = true

        startForegroundWithWatchdogNotification()

        // Register detectors for system broadcasts. These are system broadcasts
        // (airplane mode, USB attach, time/SIM changes), so RECEIVER_EXPORTED lets
        // the system deliver them while ContextCompat keeps registration safe on
        // all supported API levels.
        networkDetector.startMonitoring()
        val receiverHandler = Handler(HandlerThread("watchdog-receivers").also { it.start(); receiverThread = it }.looper)
        listOf(
            radioStateDetector to radioStateDetector.getIntentFilter(),
            usbDetector to usbDetector.getIntentFilter(),
            systemSettingsDetector to systemSettingsDetector.getIntentFilter()
        ).forEach { (receiver, filter) ->
            ContextCompat.registerReceiver(this, receiver, filter, null, receiverHandler, ContextCompat.RECEIVER_EXPORTED)
        }

        // Perform self-defense check. The pinned signature
        // hash is baked into BuildConfig from the signing certificate at build time.
        val selfDefenseManager = com.airgate.defense.SelfDefenseManager(
            applicationContext, dhizukuManager, threatEngine, BuildConfig.EXPECTED_SIGNATURE_HASH, repository
        )
        // The audit performs a Dhizuku binder availability check; never run it on
        // the main thread (a slow Dhizuku server at boot must not block service start).
        enqueueEnforcement { selfDefenseManager.performSelfDefenseAudit() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!LockedCountdown.isUserUnlocked(applicationContext)) {
            // Started before the first unlock (at LOCKED_BOOT_COMPLETED): only the
            // device-protected countdown record can be read. Its path sets the alarm
            // again for the time left or runs a due wipe; the rest of the watchdog
            // starts at the first unlock, when the boot receiver starts the service again.
            if (!lockedBootHandled) {
                lockedBootHandled = true
                val appContext = applicationContext
                LockedCountdown.background(Runnable { LockedCountdown.run(appContext) })
            }
            return START_STICKY
        }
        if (!initialized) initializeUnlocked()
        // Start the periodic background posture audit (AlarmManager-driven, survives
        // process death). The in-process 10s settings poll runs on a background thread.
        // Note: SafetyNetScheduler.schedule() and the poll both no-op when
        // config.isEnabled is false, so a disabled install stays passive without
        // the service needing to be torn down.
        SafetyNetScheduler.schedule(applicationContext)

        // Reconcile a wipe countdown that may have survived a restart/reboot: a
        // reboot clears AlarmManager alarms, so the persisted deadline is used to
        // re-arm the wipe for the remaining grace or execute it if it elapsed.
        // The reconciliation may fire the wipe itself, so it runs off the main thread.
        enqueueEnforcement { threatEngine.reconcilePendingWipe() }

        startAuditLoop()
        isRunning = true
        return START_STICKY
    }

    private fun startAuditLoop() {
        if (auditThread != null) return
        val thread = HandlerThread("watchdog-audit").also { it.start() }
        auditThread = thread
        auditHandler = Handler(thread.looper).apply {
            post(auditRunnable)
        }
    }

    /**
     * Stops the alarm siren once the stored alarm is over: a disarm or acknowledgement
     * clears the pending alarm, and a wipe that reaches WIPING ends it too. The state flow
     * signals those transitions at once; the pending-alarm marker has no flow, so while the
     * siren runs the stored marker is checked, fail-audible on an unreadable value.
     */
    private fun startAlarmWatch() {
        val siren = alarmSiren
        alarmWatchScope.launch {
            launch {
                repository.securityStateFlow.drop(1).collect { state ->
                    if (state == SecurityState.WIPING || state == SecurityState.ARMED_COMPLIANT) {
                        siren.stop()
                    }
                }
            }
            launch {
                while (isActive) {
                    delay(ALARM_STOP_CHECK_MS)
                    if (siren.isRunning && alarmEnded()) siren.stop()
                }
            }
        }
    }

    private fun alarmEnded(): Boolean {
        val state = repository.readNow { repository.getSecurityState() } ?: return false
        if (state == SecurityState.WIPING) return true
        val pending = repository.readNow { repository.getPendingAlarm() != null } ?: return false
        return !pending
    }

    override fun onDestroy() {
        super.onDestroy()
        isRunning = false
        alarmWatchScope.cancel()
        if (initialized) {
            alarmSiren.stop()
            AlarmSiren.uninstall(alarmSiren)
            try {
                networkDetector.stopMonitoring()
                unregisterReceiver(radioStateDetector)
                unregisterReceiver(usbDetector)
                unregisterReceiver(systemSettingsDetector)
            } catch (e: Exception) {
                // Ignore unregister errors
            }
        }
        // Safety-net alarm is intentionally NOT cancelled here: it must
        // survive service lifecycle events so the periodic posture audit
        // continues firing even if the service is destroyed and restarted.
        auditHandler?.removeCallbacks(auditRunnable)
        auditHandler = null
        auditThread?.quitSafely()
        auditThread = null
        breachExecutor.shutdown()
        receiverThread?.quitSafely()
        receiverThread = null
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onBreachDetected(event: BreachEvent) {
        if (!initialized) return
        // Enforcement reaches the Dhizuku binder, so it must never run inline on
        // a detector's broadcast or poll thread. Enqueue and return immediately.
        enqueueEnforcement { threatEngine.processBreach(event) }
    }

    /**
     * Enqueues [task] on the enforcement worker. A task submitted while the
     * service is tearing down (the executor is shut down in onDestroy, and a
     * broadcast already in flight can still arrive in that window) is dropped
     * instead of crashing the caller with a rejected-submission exception.
     */
    internal fun enqueueEnforcement(task: Runnable) {
        try {
            breachExecutor.execute(task)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            // The watchdog is stopping; a breach landing in the teardown window is dropped.
        }
    }
}
