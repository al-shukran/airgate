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

import android.Manifest
import android.app.AlarmManager
import android.app.NotificationManager
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.app.NotificationManagerCompat
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.ScoringGroup
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.engine.AlarmNotifier
import java.security.UnrecoverableKeyException
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/** A threat point that could not be stored, kept in memory for its scoring group. */
private class WaitingPoint(val type: ViolationType, val windowMs: Long)

/**
 * How a threat point counted toward the Threat Limit; see
 * [SecurityStateRepository.countThreatPoint].
 */
internal class ThreatPointCount(
    /**
     * The threat score the limit is compared with: stored points plus one for every
     * point that could not be stored, or null when the stored score cannot be read now.
     */
    val score: Int?,
    /** The point is stored, or its scoring group's daily point was already claimed. */
    val stored: Boolean,
    /** The point could not be stored and is kept in memory for its scoring group. */
    val waiting: Boolean
)

/**
 * Facade over the shared prefs-backed stores. Each responsibility lives in its own
 * store:
 *  - [ProtectedPrefsStore]: AndroidKeyStore-backed typed prefs access + tamper flag
 *  - [PinStore]: PIN credential material and lockout state
 *  - [EnforcementStateStore]: SecurityState, threat-score streak, pending-alarm marker
 *  - [AppConfigStore]: AppConfig persistence
 *  - [ViolationTracker]: per-violation-type breach scoring and alert rate limiting
 *  - [SelfDefenseStateStore]: Dhizuku transient-failure state
 *  - [UpdateExemptionStore]: signals not yet scored after an update
 */
class SecurityStateRepository(
    private val prefs: SharedPreferences,
    crypto: PrefsCrypto? = null,
    private val notificationsAllowedProvider: () -> Boolean = { true },
    private val bluetoothConnectAllowedProvider: () -> Boolean = { true },
    private val exactAlarmAllowedProvider: () -> Boolean = { true },
    private val bootCountProvider: () -> Int? = { null },
    private val bootIdProvider: () -> String? = { null },
    private val pinKeyAvailable: () -> Boolean = PinManager::pinKeyExists,
    private val lockedBootCountdown: LockedBootCountdown? = null,
    updatedInstallProvider: () -> Boolean = { false },
    private val uptimeMillisProvider: () -> Long = {
        runCatching { android.os.SystemClock.uptimeMillis() }.getOrDefault(0L)
    },
    private val bootMarker: BootMarker? = null,
    elapsedRealtimeProvider: () -> Long = { android.os.SystemClock.elapsedRealtime() }
) {
    constructor(context: Context) : this(
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        null,
        { canPostAlarmNotifications(context) },
        { hasBluetoothConnectPermission(context) },
        { canScheduleExactAlarms(context) },
        bootCountProvider = { bootCount(context) },
        bootIdProvider = { bootId },
        lockedBootCountdown = LockedBootCountdown(context),
        updatedInstallProvider = { isUpdatedInstall(context) },
        bootMarker = BootMarker(context)
    )

    companion object {
        private const val PREFS_NAME = "airgate_secure_prefs"

        /** Serializes every PIN record write across repository instances. */
        private val pinWriteLock = Any()
        private const val ONE_DAY_MS = 24 * 60 * 60 * 1000L

        /**
         * Threat points that could not be stored, one per scoring group, kept in memory
         * for this process, by preferences file. Guarded by [waitingPointsLock].
         */
        private val waitingPointsLock = Any()
        private val waitingPoints =
            java.util.WeakHashMap<SharedPreferences, MutableMap<ScoringGroup, WaitingPoint>>()

        /**
         * The one thread that runs protected writes started on the main thread.
         * A protected write raises the generation held in the Android Keystore
         * (a key generation) before it returns, so older-copy detection never
         * trails a write; that keystore work must not run on the main thread.
         * One thread keeps these writes in the order they were started, and the
         * process-wide scope lets a write finish after the screen that started
         * it is gone.
         */
        private val writeScope = CoroutineScope(
            SupervisorJob() + Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "protected-writes").apply { isDaemon = true }
            }.asCoroutineDispatcher()
        )

        /** Starts [block] on the write thread now; its result arrives once the write has landed. */
        fun <T> writeAsync(block: () -> T): Deferred<T> = writeScope.async { block() }

        /** Held for every read-then-write of the security state that can start or drop a wipe. */
        val wipeTransitionLock = Any()

        private val queuedClockBaselines = java.util.WeakHashMap<SharedPreferences, String>()

        /** Runs [block] on the write thread and waits for it without blocking the calling thread. */
        suspend fun <T> write(block: () -> T): T = writeAsync(block).await()

        /**
         * Runs [action] on the main thread once every write started before this
         * call has landed: a side effect that reads the stored state back (for
         * example starting the watchdog, which reads whether it is armed) sees
         * the change that came before it.
         */
        fun afterWrites(action: () -> Unit) {
            writeScope.launch { Handler(Looper.getMainLooper()).post(action) }
        }

        /**
         * The kernel's random id of this boot, or null when it cannot be read.
         * Unlike the boot count (a global setting the shell can write), neither
         * apps nor the shell can change it. A process never outlives its boot.
         */
        val bootId: String? by lazy {
            runCatching { java.io.File("/proc/sys/kernel/random/boot_id").readText().trim() }
                .getOrNull()?.takeIf { it.isNotEmpty() }
        }

        /** The platform boot count, or null when the device does not report one. */
        fun bootCount(context: Context): Int? = runCatching {
            android.provider.Settings.Global.getInt(context.contentResolver, android.provider.Settings.Global.BOOT_COUNT)
        }.getOrNull()

        /**
         * True unless this install is known to be the first one. Android sets the
         * install and update times to the same value on a first install and only
         * moves the update time on an update. They are compared for equality, so a
         * clock set back in between does not matter.
         */
        fun isUpdatedInstall(context: Context): Boolean = runCatching {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            info.lastUpdateTime != info.firstInstallTime
        }.getOrDefault(true)

        /**
         * The alarm's full-screen notification path is usable only when the app can
         * post notifications AND can send full-screen intents AND the alarm channel
         * is not lowered. On Android 14+ the full-screen-intent permission is
         * independently revocable (it is not reflected by
         * [android.app.NotificationManager.areNotificationsEnabled]), and so is the
         * channel's importance, so arming must require all three.
         */
        fun canPostAlarmNotifications(context: Context): Boolean {
            val compat = NotificationManagerCompat.from(context)
            return compat.areNotificationsEnabled() && compat.canUseFullScreenIntent() &&
                !isAlarmChannelLowered(context)
        }

        /**
         * True when the alarm channel exists below high importance (turned down or
         * off in system settings). A channel not created yet is not lowered.
         */
        fun isAlarmChannelLowered(context: Context): Boolean {
            val channel = NotificationManagerCompat.from(context).getNotificationChannel(AlarmNotifier.CHANNEL_ID)
            return channel != null && channel.importance < NotificationManager.IMPORTANCE_HIGH
        }

        /**
         * True when the app holds [android.Manifest.permission.BLUETOOTH_CONNECT] on
         * the platform versions that require it. On Android 12+ (S+) both receiving
         * the Bluetooth state broadcasts and reading the live adapter state are gated
         * behind this runtime permission, so a device armed without it is blind to
         * Bluetooth activity. On older versions the legacy BLUETOOTH permission
         * (install-time granted) is what applies and no runtime grant exists.
         */
        fun hasBluetoothConnectPermission(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
            return context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) ==
                PackageManager.PERMISSION_GRANTED
        }

        /**
         * True when the app can schedule exact alarms on this device. On Android
         * 12+ (S) this requires the SCHEDULE_EXACT_ALARM special access (the
         * "Alarms & reminders" toggle in Settings), which is denied by default on
         * fresh Android 13+ installs; below S exact alarms are always available.
         * A missing AlarmManager is treated as unavailable so callers fail closed.
         */
        fun canScheduleExactAlarms(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
            val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager
                ?: return false
            return alarmManager.canScheduleExactAlarms()
        }
    }

    private val store = ProtectedPrefsStore(prefs, crypto)
    private val clock = MonotonicClock(prefs, bootCountProvider, store, bootIdProvider, elapsedRealtimeProvider)
    private val pinStore = PinStore(prefs, store, clock)
    private val enforcementStateStore = EnforcementStateStore(prefs, store)
    private val configStore = AppConfigStore(prefs, store)
    private val violationTracker = ViolationTracker(prefs, store, clock) { enforcementStateStore.getStreak() }
    private val selfDefenseStateStore = SelfDefenseStateStore(prefs, store)
    private val updateExemptionStore = UpdateExemptionStore(prefs, store)
    private val heartbeatStore = HeartbeatStore(prefs, store, bootIdProvider, bootCountProvider)

    init {
        // Read before the writes below. State without the exemption record is from
        // an earlier version, whatever the install times say. A state marker that
        // cannot be read now is no used state: a known first install still counts
        // as fresh, so its exemption records are written.
        val unused = store.isUnused()
        val freshInstall = !updatedInstallProvider() && unused != false
        store.ensureManifest()
        // On a fresh install the exemption records are the first protected write:
        // when it is refused nothing else is stored, so the next start still counts
        // as fresh and writes them again. Plain records of earlier builds become
        // protected ones, values unchanged, only after the integrity checks above:
        // a write before them would seal a changed file.
        if (!freshInstall || updateExemptionStore.endAll()) {
            pinStore.migrateLegacyLockout()
            violationTracker.migrate()
            enforcementStateStore.migrateLegacyWipeDeadline()
        }
    }

    /**
     * True when stored state was found tampered with, for a replaced Keystore key
     * whose loss no audit tick answered yet, or for a PIN set without the old one or
     * before an audit tick answered the loss of the old one. The first is cleared
     * here, the others by [answerTamper]. All are taken under the lock of [savePin],
     * so one save is never seen in part and answered twice. First, a loss that could not
     * be stored when the key was replaced is stored: what was read of it since is part of it.
     */
    /**
     * The raw PIN record a tamper response was decided for, captured under
     * [pinWriteLock] when the tamper was consumed: a PIN saved later is a new
     * state whose mark the answer must not remove.
     */
    private var decidedPinRaw: String? = null

    /**
     * The tamper epoch reported by the store when the response was decided: a
     * later tamper has a newer epoch, so [answerTamperPending] cannot clear it.
     */
    private var decidedTamperEpoch: Long? = null

    fun consumeStateTamperFlag(): Boolean = synchronized(pinWriteLock) {
        decidedPinRaw = null
        decidedTamperEpoch = null
        if (store.isLossUnstored()) {
            val mark = EnforcementStateStore.KEY_LOSS_UNANSWERED to enforcementStateStore.isKeyLossUnanswered().toString()
            // Storing the loss and the clock rewrite that follows are one step for
            // a clock reading: it sees the anchor before or after them, never between.
            val written = clock.underLock {
                store.storeLostValues(::knownValues, mark).also { if (it.stored) rewriteClockAnchor() }
            }
            if (written.stored) {
                keyLossStored()
                // A change made since a refused write latched tamper of its own: keep it.
                if (!written.changed) ProtectedPrefsStore.consumeProcessTamperFlag()
            }
        }
        val unanswered = pinStore.isUnanswered() || enforcementStateStore.isKeyLossUnanswered()
        decidedPinRaw = pinStore.rawRecordNow()
        val tamperEpoch = store.consumeTamperFlagWithEpoch()
        if (tamperEpoch != null) decidedTamperEpoch = tamperEpoch
        tamperEpoch != null || unanswered
    }

    /**
     * Called once per audit tick: true when the Keystore failed in each of the
     * last [ProtectedPrefsStore.OPERATIONAL_FAILURE_TICKS] ticks. The caller
     * starts the tamper response, so a settings key that is gone or damaged is
     * replaced now, and only now. The values lost with it and a lost or damaged PIN key
     * are marked before the response, which [answerTamper] then answers.
     */
    fun consumeKeystoreOutage(): Boolean {
        if (!ProtectedPrefsStore.consumeOperationalFailureStreak()) return false
        // In one step for [consumeStateTamperFlag]: a loss it stores in between would be kept as answered.
        val written = synchronized(pinWriteLock) {
            // The replacement, the loss store and the clock rewrite that follows
            // are one step for a clock reading: it sees the anchor before or after
            // them, never between.
            val result = clock.underLock {
                store.replaceLostKeysAndStore(::knownValues, EnforcementStateStore.KEY_LOSS_UNANSWERED).also {
                    if (it.stored) rewriteClockAnchor()
                }
            }
            if (result.stored) keyLossStored()
            else if (store.isLossUnstored()) enforcementStateStore.keepKeyLossUnanswered()
            result
        }
        markPinLoss(keyDamaged = runCatching { PinManager.isPinKeyDamaged() }.getOrDefault(false))
        synchronized(pinWriteLock) { decidedPinRaw = pinStore.rawRecordNow() }
        // What another thread read before the loss was stored is part of it; a change made
        // since a refused write keeps its own tamper latch.
        if (written.stored && !written.changed) ProtectedPrefsStore.consumeProcessTamperFlag()
        return true
    }

    /** What this process read before a key was replaced, and is still stored: the settings and the threat score. */
    private fun knownValues(): Map<String, String> = configStore.knownValues() + enforcementStateStore.knownValues()

    /**
     * Rewrites the clock anchor under the replaced MAC key. The caller holds
     * [MonotonicClock.underLock] across the loss store and this rewrite, so a
     * clock reading sees the anchor before or after them, never between.
     */
    private fun rewriteClockAnchor() {
        // The clock anchor is kept under the MAC key too, outside the protected values.
        ProtectedPrefsStore.withoutTamperLatch { clock.persistNow() }
    }

    /**
     * After the loss and the clock anchor were stored: forgets an earlier answer
     * and reads a kept score under the new key, so it is known at a next loss too.
     * Never runs under the clock lock: it takes the streak lock, and a score write
     * holds the streak lock while it reads the clock.
     */
    private fun keyLossStored() {
        enforcementStateStore.forgetEarlierKeyLossAnswer()
        ProtectedPrefsStore.withoutTamperLatch {
            // Reads a kept score under the new key, so it is known at a next loss too.
            enforcementStateStore.getStreak()
        }
    }

    /**
     * The result of [read], or null when the Keystore failed while it ran. A
     * decision (a wipe, a countdown, a state change) reads through this: the
     * strict fallbacks the plain getters return during a failure are no values.
     */
    fun <T : Any> readNow(read: () -> T): T? = ProtectedPrefsStore.readNow(read)

    /** Latches tamper again in this process: its response could not be decided while the Keystore failed. */
    fun keepStateTamper() = ProtectedPrefsStore.markProcessTampered()

    /**
     * Called on every audit tick: writes again the enforcement state, the PIN
     * count, the PIN record mark and the pending tamper mark whose write was
     * refused. Until then every repository of this process reads them as they
     * should be stored. The repeats of one refused write do not count toward
     * the outage response.
     */
    fun storeUnstored() = ProtectedPrefsStore.withoutOutageCount {
        store.storeUnstored()
        updateExemptionStore.storeUnstored()
        synchronized(wipeTransitionLock) {
            enforcementStateStore.storeUnstored()
            heartbeatStore.storeUnstored()
        }
        // Under the PIN record lock, so a retried mark never overwrites a PIN saved meanwhile.
        synchronized(pinWriteLock) { pinStore.storeUnstored() }
        bootMarker?.storeUnstored()
    }

    // --- PIN credentials & lockout ---

    fun isPinSet(): Boolean = pinStore.isPinSet()

    /**
     * True when an Armed PIN is configured AND its stored material can actually
     * be read (decoded/decrypted). Arming the watchdog requires a usable PIN,
     * not merely a present one: a present-but-unreadable PIN would leave the
     * owner able to arm the device but never able to pass the disarm gates.
     */
    fun isPinUsable(): Boolean = readPin() is StoredPin.Usable

    /** The stored PIN record when it can be verified ([StoredPin.Usable]), else null. */
    fun usablePinData(): PinData? = (readPin() as? StoredPin.Usable)?.data

    /**
     * The state of the stored PIN. A record is usable when it is readable and,
     * for a keystore-keyed one ([PinManager.KEYED_ALGORITHM]), its keystore key
     * still exists. A keyed record whose key is gone is lost, never a wrong PIN,
     * so it cannot feed the lockout. A lost PIN latches tamper at this read, so
     * a PIN set again before the next audit tick cannot hide the loss, until an
     * audit tick has marked it ([markPinLoss]); a keystore that cannot answer
     * is recorded as an operational failure instead and reads as [StoredPin.CouldNotCheck].
     * A key that is back makes the PIN usable again, unless it was given up ([releasePinKey]).
     */
    fun readPin(): StoredPin {
        val pin = pinStore.readPin()
        if (pin !is StoredPin.Usable || pin.data.algorithm != PinManager.KEYED_ALGORITHM) return pin
        return try {
            if (pinKeyAvailable()) return pin
            // Under the PIN write lock, so an answer or a new PIN saved meanwhile
            // is never overtaken by a stale tamper latch.
            synchronized(pinWriteLock) { if (!pinStore.isMarked()) store.markTampered() }
            StoredPin.Lost
        } catch (e: Exception) {
            // A momentary key error right after the key came back is no lost key: ask once more.
            val keyBack = try {
                pinKeyAvailable()
            } catch (_: Exception) {
                null
            }
            if (keyBack == true) return pin
            if (keyBack == false) {
                val marked = runCatching { pinStore.isMarked() }
                if (marked.isSuccess) {
                    if (!marked.getOrThrow()) store.markTampered()
                    return StoredPin.Lost
                }
            }
            // A damaged key is a lost one only once an audit tick marked it ([markPinLoss]).
            if (e is UnrecoverableKeyException && isPinLossMarked()) return StoredPin.Lost
            ProtectedPrefsStore.markOperationalFailure()
            StoredPin.CouldNotCheck
        }
    }

    /** Null while the Keystore cannot read the mark: the answer is not guessed on a failed read. */
    private fun isPinLossAnswered(): Boolean? = pinStore.isLossAnswered()

    /** True when the PIN key is gone; false when it is there or cannot be told now. */
    private fun isPinKeyMissing(): Boolean = runCatching { !pinKeyAvailable() }.getOrDefault(false)

    private fun isPinLossMarked(): Boolean = runCatching { pinStore.isLossMarked() }.getOrDefault(false)

    /**
     * Called before a PIN key is created ([PinManager.ensurePinKey]): true when
     * no stored PIN can read as made with the new key. None is set, it was set by
     * an earlier version, or it is lost and that is stored now in place of its
     * record. So a new PIN whose save fails or is cut off leaves a lost PIN.
     */
    fun releasePinKey(): Boolean = synchronized(pinWriteLock) {
        when (val pin = readPin()) {
            is StoredPin.NotSet -> true
            is StoredPin.Usable -> pin.data.algorithm != PinManager.KEYED_ALGORITHM
            is StoredPin.Lost -> pinStore.giveUpPin()
            is StoredPin.CouldNotCheck -> false
        }
    }

    /**
     * Called by the audit tick before it starts the tamper response for a lost PIN.
     * From here on reads of the lost PIN latch no tamper, so one loss starts one
     * response, and the stored mark makes every later audit tick start it, also after
     * a restart, until one was decided ([answerTamper]). A loss answered before keeps
     * that mark. [keyDamaged]: its key is there but damaged ([PinManager.isPinKeyDamaged]),
     * which reads as [StoredPin.CouldNotCheck] until now.
     */
    fun markPinLoss(keyDamaged: Boolean = false) {
        synchronized(pinWriteLock) {
            // Read again under the lock: a PIN set meanwhile is kept.
            val pin = ProtectedPrefsStore.withoutTamperLatch { readPin() }
            if (pin is StoredPin.Lost || keyDamaged && pin is StoredPin.CouldNotCheck) pinStore.markLoss()
        }
    }

    /** Called when the PIN was found usable: a loss that was answered is over, and the next one is new. */
    fun endPinLoss() {
        synchronized(pinWriteLock) {
            if (isPinLossAnswered() == true && ProtectedPrefsStore.withoutTamperLatch { readPin() } is StoredPin.Usable) pinStore.endLoss()
        }
    }

    /**
     * Called by the audit tick once a tamper response was decided, and only then: it
     * answers the loss of a replaced Keystore key, and the loss of a PIN that is lost
     * or else how the PIN was set. While the
     * PIN stays lost every tick starts the response again, but a disarm with the PIN
     * set next is not followed by another one. While the PIN cannot be checked, a
     * waiting loss counts as answered too, as the response was decided, and
     * [endPinLoss] removes that mark once the PIN reads usable; a new PIN only
     * stops waiting. A loss the Keystore could not check whose key is gone is
     * answered as a lost one.
     */
    fun answerTamper() {
        val expectedTamperEpoch = synchronized(pinWriteLock) {
            decidedTamperEpoch.also { decidedTamperEpoch = null }
        }
        enforcementStateStore.answerKeyLoss()
        store.answerTamperPending(expectedTamperEpoch)
        synchronized(pinWriteLock) {
            val expected = decidedPinRaw
            decidedPinRaw = null
            // A PIN saved after the response was decided is a new state with its own
            // mark: the answer to the earlier state must not remove it.
            if (expected != null && pinStore.rawRecordNow() != expected) return
            when (ProtectedPrefsStore.withoutTamperLatch { readPin() }) {
                is StoredPin.Lost -> pinStore.answerLoss()
                is StoredPin.CouldNotCheck ->
                    if (isPinKeyMissing()) pinStore.answerLoss() else pinStore.answerUnchecked()
                else -> pinStore.answerUnanswered()
            }
        }
    }

    /**
     * Persists the complete PIN credential as one atomic, versioned record.
     *
     * Replacing a stored PIN that is not lost needs the old one: without
     * [currentPinVerified] such a save latches tamper. A lost PIN latched it
     * when it was read. The latch ends with the process, so a PIN saved before an
     * audit tick answered either one is also marked in the store until [answerTamper].
     *
     * @return true when the credential was durably persisted; false when the
     *   write was refused or failed, in which case the previous credential (if
     *   any) remains usable.
     */
    fun savePin(
        pinHash: ByteArray,
        salt: ByteArray,
        iterations: Int,
        algorithm: String,
        currentPinVerified: Boolean = false
    ): Boolean = synchronized(pinWriteLock) {
        val lost = ProtectedPrefsStore.withoutTamperLatch { readPin() } is StoredPin.Lost
        val answered = if (lost) isPinLossAnswered() else null
        // A mark that cannot be read now is no missing one: nothing is saved then.
        if (lost && answered == null) return false
        val unverifiedReplace = !currentPinVerified && pinStore.isPinStored() && !lost
        val unanswered = unverifiedReplace || lost && answered != true
        val saved = pinStore.savePin(pinHash, salt, iterations, algorithm, unanswered)
        if (saved && unverifiedReplace) store.markTampered()
        saved
    }

    /**
     * Saves the PIN record only while the stored hash is still [expectedHash]
     * (one step under the lock every PIN save takes), so an upgrade of an old
     * record never overwrites a PIN changed meanwhile.
     */
    fun replacePinIfUnchanged(
        expectedHash: ByteArray,
        pinHash: ByteArray,
        salt: ByteArray,
        iterations: Int,
        algorithm: String
    ): Boolean = synchronized(pinWriteLock) {
        getPinData()?.hash?.contentEquals(expectedHash) == true &&
            pinStore.savePin(pinHash, salt, iterations, algorithm)
    }

    fun getPinData(): PinData? = pinStore.getPinData()

    /** Runs one PIN try; every PIN is checked through this ([PinStore.tryPin]). */
    fun tryPin(check: () -> Boolean?): PinTry = pinStore.tryPin(check).also { if (it is PinTry.Correct) endPinLoss() }

    fun getPinFailedAttempts(): Int = pinStore.getPinFailedAttempts()

    fun incrementPinFailedAttempts(): Int? = pinStore.incrementPinFailedAttempts()

    fun resetPinFailedAttempts() = pinStore.resetPinFailedAttempts()

    /** Clears the failed-attempt count and any lockout: a new PIN was set. */
    fun clearPinFailures() {
        resetPinFailedAttempts()
        setPinLockoutUntil(0L)
    }

    /**
     * The current reading of the persistent monotonic clock (reboot-surviving,
     * immune to wall-clock changes). All lockout deadline comparisons must use
     * this clock, never `System.currentTimeMillis()`.
     */
    fun getMonotonicNow(): Long = clock.now()

    /**
     * Persists the monotonic clock anchor so a reboot loses little time. The
     * watchdog calls it on every audit tick, which bounds how much of a
     * countdown, a PIN lockout, or a scoring or alert window a power cycle can
     * hide.
     */
    fun checkpointClock() {
        // A deadline that cannot be read now may be a countdown's.
        if (readWipeDeadline() != 0L) {
            clock.persistNow()
            lockedBootCountdown?.checkpoint()
        } else {
            clock.checkpoint()
        }
    }

    /**
     * An absolute lockout deadline on the [getMonotonicNow] timeline, or 0 when
     * no lockout is recorded. Callers combine these: set a deadline with
     * `getMonotonicNow() + PinLockoutPolicy.lockoutMs(attempts)`.
     */
    fun getPinLockoutUntil(): Long = pinStore.getPinLockoutUntil()

    /**
     * Like [getPinLockoutUntil], but null while the deadline or the failed-attempt
     * count cannot be read: no PIN attempt is accepted then.
     */
    fun readPinLockoutUntil(): Long? = pinStore.readPinLockoutUntil()

    fun setPinLockoutUntil(deadline: Long) = pinStore.setPinLockoutUntil(deadline)

    /** Milliseconds remaining until the lockout expires, or 0 when not locked. */
    fun getPinLockoutRemainingMs(): Long = pinStore.getPinLockoutRemainingMs()

    // --- Enforcement state ---

    /**
     * Process-wide observable of the current [SecurityState]. The watchdog
     * service, audit loop, schedulers, and receivers each build their own
     * repository instance, so the flow is shared across instances: a breach
     * that flips the state to WIPING in the background is pushed to every
     * collector immediately, without waiting for a lifecycle event or a
     * re-read. It is updated on every write and re-synced on every read, so it
     * always reflects the persisted value.
     */
    val securityStateFlow: StateFlow<SecurityState> = EnforcementStateStore.securityStateFlow

    fun getSecurityState(): SecurityState = enforcementStateStore.getSecurityState()

    /**
     * Drops the device-protected countdown record; false when it is still in the
     * file. Only a disarm acts on the result: a wipe or an alarm goes on, and the
     * next change of the state or the deadline clears the record again.
     */
    fun clearLockedBootCountdown(): Boolean = lockedBootCountdown?.clear() ?: true

    /**
     * Drops the device-protected countdown record, unless it is or may be that of a
     * countdown not taken up yet ([readUnresumedDeadline]): only it holds that one's
     * mode and time left. A disarm takes such a countdown up first and then ends it.
     */
    private fun dropEndedLockedBootCountdown() {
        val countdown = lockedBootCountdown ?: return
        if (readUnresumedDeadline() == 0L) countdown.clear()
    }

    /** Stores [state]; true when it is stored. */
    fun setSecurityState(state: SecurityState): Boolean {
        // Leaving the countdown drops the device-protected record before the
        // state is stored: a restart between the two writes then leaves no
        // record that could run a wipe after a disarm. A disarm that was not
        // stored records it again (ThreatEngine.cancelPendingWipe).
        if (state != SecurityState.COUNTDOWN_WIPE) dropEndedLockedBootCountdown()
        val stored = enforcementStateStore.setSecurityState(state)
        syncLockedBootCountdown()
        return stored
    }

    /**
     * The absolute monotonic deadline of a scheduled grace wipe, or 0 when none
     * is pending. Persisted alongside the clock anchor so a countdown interrupted
     * by a reboot can be reconciled: the remaining time survives the reboot and
     * the wipe is either re-armed or executed once the deadline has passed.
     */
    fun getWipeDeadline(): Long = enforcementStateStore.getWipeDeadline()

    /** Like [getWipeDeadline], but null when it cannot be read now. */
    fun readWipeDeadline(): Long? = enforcementStateStore.readWipeDeadline()

    /**
     * The deadline of a countdown that only the record outside the file still holds
     * (its write was refused, or the file was changed), 0 when there is none, null
     * when that cannot be read now.
     */
    fun readUnresumedDeadline(): Long? = readNow {
        when (getSecurityState()) {
            SecurityState.COUNTDOWN_WIPE, SecurityState.WIPING -> 0L
            else -> enforcementStateStore.deadlineOnlyOutside()
        }
    }

    /**
     * True when the countdown of the current deadline is recorded only outside the file, null when that
     * cannot be read now. Unlike [readUnresumedDeadline] it does not need the state.
     */
    fun isCountdownOnlyOutside(): Boolean? = readNow { enforcementStateStore.isDeadlineOnlyOutside() }

    /**
     * The mode recorded in the Keystore with the deadline outside the file, or null when
     * none is recorded for it. Editing the settings file or the device-protected countdown
     * record cannot change it. Null when it cannot be read now.
     */
    fun countdownLiveOutside(): Boolean? {
        var live: Boolean? = null
        // Runs inside readNow, so a Keystore failure is not taken for a recorded mode's absence.
        readNow { live = enforcementStateStore.countdownLiveOutside(); true } ?: return null
        return live
    }

    /**
     * Removes the deadline's record outside the file, before the file is changed: for a
     * deadline that must not be resumed. False when that failed.
     */
    fun removeOutsideDeadline(): Boolean = enforcementStateStore.removeOutsideDeadline()

    /** The deadline last read or stored in this process (0: none known), for when [readWipeDeadline] cannot read it. */
    fun lastWipeDeadline(): Long = enforcementStateStore.lastWipeDeadline()

    /**
     * Starts or ends a countdown: stores [state], [deadline] (0: none) and the mode of a
     * started one ([live]) in one write; true when they are stored. A write that ends a
     * countdown removes the stored mode, and [clearLive] removes it for a countdown
     * taken up without one. A refused write leaves the file as it was, and holds in
     * this process until it is stored.
     */
    fun setStateAndDeadline(
        state: SecurityState,
        deadline: Long,
        live: Boolean? = null,
        clearLive: Boolean = false
    ): Boolean {
        // See [setSecurityState].
        if (state != SecurityState.COUNTDOWN_WIPE) lockedBootCountdown?.clear()
        if (deadline > 0L) clock.persistNow()
        val stored = enforcementStateStore.setStateAndDeadline(state, deadline, live, clearLive)
        syncLockedBootCountdown()
        return stored
    }

    /** Stores [deadline] (0: none) and leaves the state as it is; true when it is stored. */
    fun setWipeDeadline(deadline: Long): Boolean {
        if (deadline > 0L) clock.persistNow()
        val stored = enforcementStateStore.setWipeDeadline(deadline)
        syncLockedBootCountdown()
        return stored
    }

    /**
     * Writes the device-protected countdown record ([LockedBootCountdown]) from
     * the state here: a running countdown with a deadline is recorded with its
     * remaining time and mode, anything else clears the record, except that of a
     * countdown not taken up yet ([dropEndedLockedBootCountdown]). Called on every
     * change of the state or the deadline and at every watchdog start, so the
     * record never outlives a disarm, an executed wipe or a reset. While the
     * state, the deadline or the mode cannot be read the record stays as it is.
     * [atMostMs] is the time left known from a record of this countdown dropped
     * just before. Under the wipe lock, so what is read here still holds when the
     * record is written: no record follows a disarm.
     */
    fun syncLockedBootCountdown(atMostMs: Long = Long.MAX_VALUE) {
        val countdown = lockedBootCountdown ?: return
        synchronized(wipeTransitionLock) {
            val running = readNow { getSecurityState() == SecurityState.COUNTDOWN_WIPE } ?: return
            val deadline = if (running) readWipeDeadline() ?: return else 0L
            if (deadline <= 0L) return dropEndedLockedBootCountdown()
            var live: Boolean? = null
            readNow { live = getCountdownLive() } ?: return
            val config = readConfig() ?: return
            // A mode the file lost (deleted or replaced) is the one kept outside it, else the one recorded.
            val mode = live ?: countdownLiveOutside() ?: countdown.recordedLive(deadline)
            countdown.record(deadline, minOf(getWipeRemainingMs(deadline), atMostMs), mode, config.includeFRPData)
        }
    }

    /**
     * Writes the device-protected record of a running countdown that has none:
     * it could not be written, or what it holds could not be read, when the
     * countdown started. Called on every audit tick.
     */
    fun recordMissingLockedBootCountdown() {
        val countdown = lockedBootCountdown ?: return
        synchronized(wipeTransitionLock) {
            if (readNow { getSecurityState() } != SecurityState.COUNTDOWN_WIPE) return
            val deadline = readWipeDeadline() ?: return
            if (deadline <= 0L) return
            if (countdown.remainingOf(deadline) == null) {
                syncLockedBootCountdown()
                return
            }
            // A countdown started by an earlier version holds only its deadline outside the
            // file: record the stored mode with it, so a later loss of the file mode or of
            // the device-protected record still finds the mode it started in.
            if (countdownLiveOutside() != null) return
            var live: Boolean? = null
            readNow { live = getCountdownLive() } ?: return
            val mode = live ?: return
            enforcementStateStore.recordCountdownLiveOutside(deadline, mode)
        }
    }

    /** The device-protected record of the countdown [wipeDeadline], or null when it has none. */
    fun lockedBootCountdownOf(wipeDeadline: Long): LockedBootCountdown.Pending? =
        lockedBootCountdown?.takeIf { it.remainingOf(wipeDeadline) != null }?.pending()

    /**
     * After a disarm that was not stored: puts back the record [dropped] for it,
     * with [remainingMs] left. That needs no protected value, so the time of a
     * locked boot is kept when the Keystore fails from the disarm on.
     */
    fun restoreLockedBootCountdown(wipeDeadline: Long, remainingMs: Long, dropped: LockedBootCountdown.Pending?) {
        if (dropped != null) lockedBootCountdown?.record(wipeDeadline, remainingMs, dropped.live, dropped.includeFrp)
        syncLockedBootCountdown(atMostMs = remainingMs)
    }

    /**
     * Milliseconds remaining until a scheduled wipe fires, or 0 when none is
     * pending. The clock here never saw a boot that ended before the first
     * unlock, but the device-protected record did: for the same countdown the
     * smaller time left counts.
     */
    fun getWipeRemainingMs(deadline: Long = getWipeDeadline()): Long {
        if (deadline <= 0L) return 0L
        val remaining = (deadline - clock.now()).coerceAtLeast(0L)
        return minOf(remaining, lockedBootCountdown?.remainingOf(deadline) ?: remaining)
    }

    /**
     * The breach at the Threat Limit whose point could not be stored, or whose wipe
     * could not be decided, yet. A stored pause, a PIN disarm and a cleared threat
     * score drop it. Used under [wipeTransitionLock].
     */
    var waitingBreach: ViolationType? by enforcementStateStore::waitingBreach

    fun getStreak(): Int = enforcementStateStore.getStreak()

    fun setStreak(streak: Int) = enforcementStateStore.setStreak(streak)

    fun incrementStreak(byWeight: Int): Int = enforcementStateStore.incrementStreak(byWeight)

    /**
     * Clears the threat score. A wipe already decided (a running countdown or a
     * refused wipe waiting to run again) keeps its state and banner: only the
     * PIN-verified disarm drops it.
     */
    fun resetStreak() {
        // Under the wipe lock: a countdown cannot start between the check and
        // the write that would then overwrite it.
        synchronized(wipeTransitionLock) {
            enforcementStateStore.setStreak(0)
            waitingBreach = null
            clearWaitingPoints()
            // A retry marker or a state that cannot be read now may be a waiting wipe: the state is kept.
            val wipeDecided = readNow {
                isWipeRetryPending() || getSecurityState() == SecurityState.COUNTDOWN_WIPE
            } != false
            if (!wipeDecided) {
                setSecurityState(SecurityState.ARMED_COMPLIANT)
                clearPendingAlarm()
            }
            violationTracker.reset()
            selfDefenseStateStore.reset()
        }
    }

    /** This boot's count, or null when the device does not report one. The shell can write it. */
    fun currentBootCount(): Int? = bootCountProvider()

    /** This boot's id, which apps and the shell cannot write, or null when it cannot be read. */
    fun currentBootId(): String? = bootIdProvider()

    /** The clock baseline, including one queued on the write thread and not stored yet. */
    fun getClockBaseline(): String? =
        synchronized(queuedClockBaselines) { queuedClockBaselines[prefs] } ?: selfDefenseStateStore.getClockBaseline()

    /**
     * Stores [record] on the write thread. Until it is stored, [getClockBaseline]
     * on any repository over the same preferences returns it, so a detector built
     * meanwhile does not start from the older baseline.
     */
    fun queueClockBaseline(record: String): Deferred<Unit> {
        synchronized(queuedClockBaselines) { queuedClockBaselines[prefs] = record }
        return writeAsync {
            setClockBaseline(record)
            synchronized(queuedClockBaselines) {
                if (queuedClockBaselines[prefs] == record) queuedClockBaselines.remove(prefs)
            }
        }
    }

    fun setClockBaseline(record: String) = selfDefenseStateStore.setClockBaseline(record)

    // --- Acknowledged-pending-alarm marker ---

    /**
     * The last unacknowledged alarm, or null once the owner has acknowledged it
     * with the Armed PIN. This is the in-app guarantee that an alarm is never
     * entirely invisible: it is persisted independently of the notification /
     * activity surfaces and is surfaced by the dashboard until cleared.
     */
    fun getPendingAlarm(): PendingAlarm? = enforcementStateStore.getPendingAlarm()

    fun setPendingAlarm(alarm: PendingAlarm) = enforcementStateStore.setPendingAlarm(alarm)

    fun clearPendingAlarm() = enforcementStateStore.clearPendingAlarm()

    fun isWipeRetryPending(): Boolean = enforcementStateStore.isWipeRetryPending()

    fun setWipeRetryPending(pending: Boolean) = enforcementStateStore.setWipeRetryPending(pending)

    fun getWipeRanLive(): Boolean? = enforcementStateStore.getWipeRanLive()

    fun setWipeRanLive(live: Boolean) = enforcementStateStore.setWipeRanLive(live)

    fun getCountdownLive(): Boolean? = enforcementStateStore.getCountdownLive()

    /** True when a mode was written for the running countdown: one missing or damaged now was deleted or replaced. */
    fun isCountdownLiveRecorded(): Boolean = enforcementStateStore.countdownLiveRecorded()

    fun setCountdownLive(live: Boolean) = enforcementStateStore.setCountdownLive(live)

    // --- App config ---

    fun getConfig(): AppConfig = configStore.getConfig()

    /** The stored config, or null when the Keystore cannot read it now: what a decision or an edit starts from. */
    fun readConfig(): AppConfig? = readNow { configStore.getConfig() }

    /**
     * The config, or null when reading it would first store the live-armed
     * marker or the Keystore cannot read it now. Screens read with this on the
     * main thread and fall back to [getConfig] on the write thread.
     */
    fun getConfigWithoutRepair(): AppConfig? = configStore.getConfigWithoutRepair()

    /**
     * True when the app is currently allowed to post the alarm's full-screen
     * notifications (the owner granted POST_NOTIFICATIONS on Android 13+ and has
     * not blocked notifications or full-screen intents in system settings). The
     * full-screen notification is the primary way a wipe countdown reaches the
     * owner, so arming without it is refused.
     */
    fun areNotificationsAllowed(): Boolean = notificationsAllowedProvider()

    /**
     * True when the app can currently read the live Bluetooth state on the platform
     * versions that require the grant (BLUETOOTH_CONNECT, Android 12+). Arming
     * without it is refused: a device armed while Bluetooth detection cannot work
     * would be silently blind to a core air-gap signal.
     */
    fun isBluetoothConnectAllowed(): Boolean = bluetoothConnectAllowedProvider()

    /**
     * True when the app currently holds the SCHEDULE_EXACT_ALARM special access
     * (the "Alarms & reminders" toggle) on the platform versions that require it.
     * The precise grace-wipe countdown depends on an exact alarm, so arming
     * without it is refused, and a countdown that loses it mid-flight fails
     * closed to an immediate wipe rather than running unguaranteed.
     */
    fun canScheduleExactAlarms(): Boolean = exactAlarmAllowedProvider()

    /**
     * Persists config.
     *
     * The watchdog can never be enabled while the Armed PIN is missing or its
     * material cannot be read: any request with `isEnabled = true` under an
     * unusable PIN is coerced back to disabled. This is the always-on guard from
     * the PIN gate — it also disarms a device whose PIN material later becomes
     * unreadable, so an owner is never left armed-but-unable-to-disarm.
     *
     * The watchdog can only be *newly* enabled (transit from disabled to enabled)
     * while the app can post notifications; a request to enable while the alarm's
     * notification path is unavailable is coerced back to disabled, so no arming
     * path — dashboard, settings, preset, or future caller — can arm a device whose
     * alarm could be entirely silent. This check is transition-only: an already-armed
     * device stays armed if notifications are later revoked.
     *
     * The same transition-only rule applies to Bluetooth detection: arming requires
     * the Bluetooth state to be readable (BLUETOOTH_CONNECT on Android 12+), so no
     * arming path can arm a device that is blind to Bluetooth activity.
     *
     * The same transition-only rule applies to exact alarms: arming requires the
     * SCHEDULE_EXACT_ALARM special access ("Alarms & reminders" on Android 12+),
     * so no arming path can arm a precise wipe countdown that the platform could
     * not fire on time. An already-armed device stays armed if the access is
     * later revoked; the countdown reconciliation fails closed when that happens.
     *
     * While armed, a change that weakens enforcement ([AppConfig.isWeakenedBy]),
     * pausing included, is refused unless [armedPinVerified] says the Armed PIN
     * was verified for it: the stored config stays and is returned. Changes that
     * only strengthen enforcement need no PIN. With an unusable PIN there is no
     * PIN to verify, and every save disarms (above), so the refusal is skipped:
     * it would leave the owner armed-but-unable-to-disarm.
     *
     * While the Keystore fails, so the PIN could not be checked or the stored
     * config could not be read, nothing is saved: the stored config stays.
     *
     * The same holds when the store refuses the write: a pause that was not
     * stored is not returned as one.
     *
     * Returns the effective config (which may differ from the requested one).
     */
    fun saveConfig(config: AppConfig, armedPinVerified: Boolean = false): AppConfig {
        // A config read during a Keystore failure holds fallbacks: a change
        // cannot be judged against it, and it is not returned for a further edit.
        val stored = readConfig() ?: return configStore.lastRead ?: getConfig()
        val pin = readPin()
        if (pin is StoredPin.CouldNotCheck) return stored
        val pinUsable = pin is StoredPin.Usable
        if (!armedPinVerified && stored.isWeakenedBy(config) && pinUsable) return stored
        val enablingNow = config.isEnabled && !stored.isEnabled
        val effective = when {
            config.isEnabled && !pinUsable -> config.copy(isEnabled = false)
            enablingNow && !notificationsAllowedProvider() -> config.copy(isEnabled = false)
            enablingNow && !bluetoothConnectAllowedProvider() -> config.copy(isEnabled = false)
            enablingNow && !exactAlarmAllowedProvider() -> config.copy(isEnabled = false)
            else -> config
        }
        // Under the wipe lock, so no wipe is decided or left waiting while the pause
        // is stored, and no decision reads a refused one.
        synchronized(wipeTransitionLock) {
            when (configStore.saveConfig(effective)) {
                ConfigSave.STORED -> {
                    if (!effective.isEnabled) {
                        waitingBreach = null
                        clearWaitingPoints()
                    }
                    return effective
                }
                ConfigSave.STORED_UNVERIFIED -> {
                    // The write committed; only the read-back check failed, so the new
                    // setting is what is stored. No put-back, which would be a second
                    // write of the old settings and could fail too.
                    if (!effective.isEnabled) {
                        waitingBreach = null
                        clearWaitingPoints()
                    }
                    return effective
                }
                ConfigSave.REFUSED -> Unit
            }
            // A failed commit leaves the refused values in memory, where every reader
            // of this process finds them: the stored config is put back.
            configStore.saveConfig(stored)
        }
        return readConfig() ?: stored
    }

    // --- Violation-type breach scoring ---

    /**
     * Records a violation-type occurrence for the audit trail. Never claims the
     * scoring-group daily point; use [claimScoringGroupPoint] for that.
     */
    fun recordVtBreach(violationType: ViolationType, windowMs: Long = ONE_DAY_MS) =
        violationTracker.recordVtBreach(violationType, windowMs)

    /**
     * Claims the violation's scoring-group daily point, returning whether the
     * point was newly claimed. Only escalation-tier (ALARM_STREAK) events call
     * this, so benign record-only events never consume the group's point.
     */
    fun claimScoringGroupPoint(violationType: ViolationType, windowMs: Long = ONE_DAY_MS): Boolean =
        violationTracker.claimScoringGroupPoint(violationType, windowMs)

    /**
     * Counts one threat point for the violation: claims its group's daily point and
     * raises the streak in one write, so a refused write spends no claim. Returns
     * the streak, unchanged when the point was already claimed or not stored.
     */
    fun countScoringGroupPoint(violationType: ViolationType, windowMs: Long = ONE_DAY_MS): Int =
        enforcementStateStore.incrementStreak(1) { streak ->
            violationTracker.claimScoringGroupPointCommitted(violationType, windowMs, with = listOf(streak))
                ?.get(streak.first)
        }

    /**
     * Counts one threat point for [violationType] and says how it counts toward the
     * Threat Limit. A point that cannot be stored is kept in memory for its scoring
     * group (one point per group) and stored again at each audit check
     * ([storeWaitingPoints]); until then it counts toward the limit together with the
     * stored score. A refused write that kept the new score in this process's store
     * anyway is counted only once.
     */
    internal fun countThreatPoint(violationType: ViolationType, windowMs: Long = ONE_DAY_MS): ThreatPointCount {
        val before = readNow { getStreak() }
        val counted = readNow { countScoringGroupPoint(violationType, windowMs) }
        if (counted != null) {
            forgetWaitingPoint(violationType.scoringGroup)
            return ThreatPointCount(counted + waitingPointCount(), stored = true, waiting = false)
        }
        val after = readNow { getStreak() }
        if (before != null && after != null && after > before) {
            // The refused write kept the new score in this process's store: its point is counted.
            forgetWaitingPoint(violationType.scoringGroup)
            return ThreatPointCount(after + waitingPointCount(), stored = false, waiting = false)
        }
        keepWaitingPoint(violationType, windowMs)
        return ThreatPointCount(after?.plus(waitingPointCount()), stored = false, waiting = true)
    }

    /**
     * Tries again to store every waiting point, one per scoring group. A point that is
     * stored, or whose daily point was already claimed, leaves the waiting set; so does
     * one whose refused write landed in this process's store. Returns how many are still
     * waiting. Its repeats do not count toward the Keystore-outage response.
     */
    fun storeWaitingPoints(): Int = ProtectedPrefsStore.withoutOutageCount {
        val waiting = synchronized(waitingPointsLock) { waitingPoints[prefs]?.toMap() ?: emptyMap() }
        for ((group, point) in waiting) {
            val before = readNow { getStreak() }
            if (readNow { countScoringGroupPoint(point.type, point.windowMs) } != null) {
                forgetWaitingPoint(group)
                continue
            }
            val after = readNow { getStreak() }
            if (before != null && after != null && after > before) forgetWaitingPoint(group)
        }
        waitingPointCount()
    }

    /** Drops the waiting point of [scoringGroup], once its point was stored or the score cleared. */
    fun forgetWaitingPoint(scoringGroup: ScoringGroup) {
        synchronized(waitingPointsLock) {
            val waiting = waitingPoints[prefs] ?: return
            if (waiting.remove(scoringGroup) != null && waiting.isEmpty()) waitingPoints.remove(prefs)
        }
    }

    /** How many threat points are still waiting to be stored, one per scoring group. */
    fun waitingPointCount(): Int = synchronized(waitingPointsLock) { waitingPoints[prefs]?.size ?: 0 }

    /** Drops every waiting point, e.g. when the threat score is cleared. */
    fun clearWaitingPoints() {
        synchronized(waitingPointsLock) { waitingPoints.remove(prefs) }
    }

    /** Keeps the point of [violationType], which could not be stored, for a later try. */
    private fun keepWaitingPoint(violationType: ViolationType, windowMs: Long) {
        synchronized(waitingPointsLock) {
            waitingPoints.getOrPut(prefs) { mutableMapOf() }
                .putIfAbsent(violationType.scoringGroup, WaitingPoint(violationType, windowMs))
        }
    }

    /** True while [violationType] raises its alarm without a point after an update; null while that cannot be read now (see [UpdateExemptionStore]). */
    fun isExemptAfterUpdate(violationType: ViolationType): Boolean? = updateExemptionStore.isExempt(violationType)

    /** [violationType] was seen off: from now on it is scored normally. */
    fun endUpdateExemption(violationType: ViolationType) = updateExemptionStore.end(violationType)

    fun shouldTriggerAlarmAlert(violationType: ViolationType, maxAlerts: Int, tailMinutes: Int): Boolean =
        violationTracker.shouldTriggerAlarmAlert(violationType, maxAlerts, tailMinutes)

    fun isScoringGroupClaimedToday(scoringGroup: com.airgate.domain.model.ScoringGroup, windowMs: Long = ONE_DAY_MS): Boolean =
        violationTracker.isScoringGroupClaimedToday(scoringGroup, windowMs)

    fun getVtCount(violationType: ViolationType): Int = violationTracker.getVtCount(violationType)

    fun setVtCount(violationType: ViolationType, count: Int) = violationTracker.setVtCount(violationType, count)

    fun getAllVtCounts(): Map<ViolationType, Int> = violationTracker.getAllVtCounts()

    fun recordVtReason(violationType: ViolationType, reason: String) = violationTracker.recordVtReason(violationType, reason)

    fun getVtReason(violationType: ViolationType): String? = violationTracker.getVtReason(violationType)

    // --- Self-defense transient state ---

    /** The current awake-time reading, in milliseconds; it does not advance while the phone sleeps. */
    fun getUptimeMillis(): Long = uptimeMillisProvider()

    /** Reads and verifies the persisted watchdog heartbeat. */
    fun readHeartbeat(): HeartbeatRead = heartbeatStore.read()

    /**
     * Stores a new heartbeat on the awake-time clock; null when it could not be
     * stored now. [verdict] is set when this write confirms a gap or
     * missing-marker verdict; a refused write keeps the verdict for a retry.
     */
    fun recordHeartbeat(
        previousGeneration: Long?,
        fromAlarm: Boolean,
        verdict: HeartbeatVerdict? = null
    ): Heartbeat? = heartbeatStore.record(getUptimeMillis(), previousGeneration, fromAlarm, verdict)

    /** The gap or missing-marker verdict waiting for its refused heartbeat write to be stored, if any. */
    fun refusedHeartbeatVerdict(): HeartbeatVerdict? = heartbeatStore.refusedVerdict()

    /** True when this repository was given the boot marker store; the app context constructor always is. */
    fun hasBootMarker(): Boolean = bootMarker != null

    /** True when the boot receiver recorded the current boot, without clearing the marker. */
    fun bootMarkerMatchesCurrentBoot(): Boolean = bootMarker?.matchesCurrentBoot() ?: false

    /** True when the boot receiver recorded this boot; drops the marker so only the first check uses it. */
    fun consumeBootMarker(): Boolean = bootMarker?.consumeCurrentBoot() ?: false

    fun getDhizukuConsecutiveFailures(): Int = selfDefenseStateStore.getDhizukuConsecutiveFailures()

    fun incrementDhizukuFailures(): Int = selfDefenseStateStore.incrementDhizukuFailures()

    fun getDhizukuOutageLength(): Int = selfDefenseStateStore.getDhizukuOutageLength()

    fun recordDhizukuSuccess() = selfDefenseStateStore.recordDhizukuSuccess()
}
