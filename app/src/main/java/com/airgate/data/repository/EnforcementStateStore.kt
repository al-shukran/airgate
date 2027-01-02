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
import androidx.core.content.edit
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Persistence of the enforcement state (armed/alarm/wipe SecurityState), the
 * threat-score streak, and the acknowledged-pending-alarm marker, each with a
 * fingerprint cache where the value is hot.
 *
 * Streak and security state are read on the main thread during every composition /
 * resume; each read would otherwise trigger a keystore decrypt (binder round-trip).
 * Caching the decoded value against the raw stored string keeps those reads a plain
 * prefs lookup. The pending alarm is only read when the dashboard (re)composes, so
 * it is read straight through the protected store without a cache.
 *
 * The streak is a read-modify-write counter and every read, write, and increment
 * of it is serialized on [streakLock]. The repository is constructed independently
 * by several components that run concurrently (the watchdog service, the audit
 * loop, schedulers, broadcast receivers, and the UI), so the lock must be shared
 * by every store instance in the process rather than scoped to a single instance:
 * a per-instance lock would still let writers in different components interleave
 * between a read and its write and lose increments.
 */
internal class EnforcementStateStore(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore
) {
    companion object {
        private const val KEY_SECURITY_STATE = "security_state"
        private const val KEY_STREAK = "streak"
        private const val KEY_WIPE_DEADLINE = "wipe_deadline_protected"

        /** The plain preference earlier versions kept the deadline in. */
        private const val KEY_PLAIN_WIPE_DEADLINE = "wipe_deadline"
        private const val KEY_PENDING_ALARM_CATEGORY = "pending_alarm_category"
        private const val KEY_PENDING_ALARM_DESCRIPTION = "pending_alarm_description"
        private const val KEY_PENDING_ALARM_TIMESTAMP = "pending_alarm_timestamp"
        private const val KEY_PENDING_ALARM_IS_COUNTDOWN = "pending_alarm_is_countdown"
        private const val KEY_WIPE_RETRY_PENDING = "wipe_retry_pending"
        private const val KEY_COUNTDOWN_LIVE = "countdown_live"
        private const val KEY_ENDED_WIPE_DEADLINE = "wipe_ended_deadline_protected"
        private const val KEY_WIPE_RAN_LIVE = "wipe_ran_live"
        private const val KEY_WAITING_BREACH = "waiting_breach"

        /** Marks a value to remove in a refused write kept for [storeUnstored]. */
        private const val REMOVED = "\u0000"

        /** "true" from the replacement of a Keystore key until the tamper response to it was decided. */
        const val KEY_LOSS_UNANSWERED = "key_loss_unanswered"

        /**
         * Process-wide monitor serializing the streak's read-modify-write across
         * all store instances. Held for the entire read -> compute -> write so
         * no second thread can observe an intermediate state or clobber a write.
         * The other fields (security state, pending alarm) are single writes, not
         * counters, so they are not covered by this lock.
         */
        private val streakLock = Any()

        /**
         * Serializes every security-state write with the rebuild of its cache, so a
         * rebuild snapshots the raw value under the lock the writes hold. Also held
         * for the other writes through [put], so [storeUnstored] never replaces a
         * newer value. A deadline write takes [deadlineLock] first.
         */
        private val securityStateLock = Any()

        /** Keeps the two copies of the wipe deadline from being read between a writer's two writes. */
        private val deadlineLock = Any()

        /**
         * The values whose write was refused, by preferences file. Every instance
         * reads them before the file and [storeUnstored] writes them again, so a
         * decided wipe or countdown holds in the whole process although it is not
         * stored yet. Guarded by itself, never held across keystore work.
         */
        private val unstored = java.util.WeakHashMap<SharedPreferences, MutableMap<String, String>>()

        /**
         * The wipe deadline last read or stored, by preferences file: tells a running
         * countdown from none while the stored one cannot be read. Guarded by [deadlineLock].
         */
        private val lastDeadline = java.util.WeakHashMap<SharedPreferences, Long>()

        /** A threat score with the raw stored value it was read from or stored as, published as one value. */
        private class KnownStreak(val streak: Int, val raw: String?)

        /**
         * The threat score last read or stored, by preferences file: the instance that
         * meets the loss of a key is often not the one that read it. Guarded by itself:
         * [knownValues] is asked under the store's write lock, so never under [streakLock].
         */
        private val lastStreak = java.util.WeakHashMap<SharedPreferences, KnownStreak>()

        /** The raw stored state last read or stored as a running countdown, by preferences file. Guarded by itself. */
        private val lastCountdown = java.util.WeakHashMap<SharedPreferences, String>()

        /**
         * Process-wide observable mirror of the persisted security state. The
         * repository is constructed independently by several components that run
         * concurrently (the watchdog service, the audit loop, schedulers, broadcast
         * receivers, and the UI), so the flow must be shared by every store
         * instance in the process: a per-instance flow would let a write from the
         * watchdog's instance be invisible to the UI's instance. It is updated on
         * every write and re-synced on every read, so it always converges to the
         * persisted value — including a fail-closed read of a corrupt blob.
         */
        private val _securityStateFlow = MutableStateFlow(SecurityState.ARMED_COMPLIANT)
        val securityStateFlow: StateFlow<SecurityState> = _securityStateFlow.asStateFlow()
    }

    init {
        // Seed the process-wide flow from the persisted state so a fresh
        // collector never observes a stale value left by an earlier writer in
        // the process (a fresh install reads compliant without touching the
        // keystore; a persisted state pays one decrypt, then stays cached).
        // A state that cannot be read now is not published.
        getSecurityState()
    }

    @Volatile
    private var streakCache: Int? = null

    @Volatile
    private var streakRawCache: String? = null

    /** A decoded security state with the raw stored value it was decoded from, published as one value. */
    private class CachedSecurityState(val state: SecurityState, val raw: String?)

    @Volatile
    private var securityStateCache: CachedSecurityState? = null

    private fun unstored(key: String): String? =
        synchronized(unstored) { unstored[prefs]?.get(key) }?.takeIf { it != REMOVED }

    private fun keepUnstored(entries: List<Pair<String, String>>) =
        synchronized(unstored) { unstored.getOrPut(prefs) { mutableMapOf() }.putAll(entries) }

    private fun forgetUnstored(keys: Collection<String>) {
        synchronized(unstored) { unstored[prefs]?.keys?.removeAll(keys.toSet()) }
    }

    /**
     * Stores [entries] in one write; true when stored. An entry with [REMOVED] removes its
     * key in that write. Until it is stored, every read in this process sees the entries.
     */
    private fun put(entries: List<Pair<String, String>>): Boolean {
        keepUnstored(entries)
        val remove = entries.filter { it.second == REMOVED }.map { it.first }
        val values = entries.filter { it.second != REMOVED }
        val stored = if (remove.isEmpty()) store.protectedPutAll(values) else store.protectedPutAll(values, remove = remove)
        if (stored) forgetUnstored(entries.map { it.first })
        return stored
    }

    private fun get(key: String, default: String): String {
        val pending = synchronized(unstored) { unstored[prefs]?.get(key) }
        if (pending != null) return if (pending == REMOVED) default else pending
        return store.protectedGetString(key, default)
    }

    /** Writes the refused values again, in one write: a countdown is stored with its deadline or not at all. */
    fun storeUnstored(): Unit = synchronized(deadlineLock) {
        synchronized(securityStateLock) {
            val entries = synchronized(unstored) { unstored[prefs].orEmpty().toList() }
            if (entries.isNotEmpty()) putWithDeadline(entries)
        }
    }

    /**
     * Like [put], and keeps the record outside the file in step with a deadline in
     * [entries]. A new deadline is recorded there before the file write and stays when
     * that is refused: it is all that is left of the countdown when the process ends
     * before [storeUnstored] stores it. An ended deadline is stored in the same write,
     * when the record outside holds it, so a process that ends before that record is
     * removed does not run the countdown again ([deadlineOnlyOutside]); the record is
     * removed there only once the file no longer holds the countdown. So the record
     * exists at every moment of a countdown. False when either copy was refused: both
     * are then tried again. The caller holds [deadlineLock] and [securityStateLock].
     */
    private fun putWithDeadline(entries: List<Pair<String, String>>): Boolean {
        val changes = entries.toMap()
        val deadline = changes[KEY_WIPE_DEADLINE]?.takeIf { it != REMOVED }?.toLong() ?: return put(entries)
        val live = deadlineMode(changes, deadline)
        val base = entries.filter { it.first != KEY_ENDED_WIPE_DEADLINE }
        val ending = if (deadline <= 0L) store.wipeDeadline() else null
        val ended = when {
            ending == null -> null
            ending.isSuccess -> ending.getOrNull()
            else -> lastDeadline[prefs]
        }
        val all = if (deadline > 0L) {
            base + (KEY_ENDED_WIPE_DEADLINE to REMOVED)
        } else if (ended != null && ended > 0L) {
            base + (KEY_ENDED_WIPE_DEADLINE to ended.toString())
        } else {
            base
        }
        val recorded = deadline <= 0L || store.recordWipeDeadline(deadline, live)
        if (!put(all)) {
            // The new deadline is recorded outside: a marker of a countdown that ended
            // must not hide it ([deadlineOnlyOutside]) when the file write was refused.
            if (deadline > 0L && recorded) store.removeProtected(KEY_ENDED_WIPE_DEADLINE)
            return false
        }
        lastDeadline[prefs] = deadline
        prefs.edit { remove(KEY_PLAIN_WIPE_DEADLINE) }
        if (recorded && (deadline > 0L || store.recordWipeDeadline(0L))) return true
        keepUnstored(all)
        return false
    }

    /**
     * The mode to record outside the file with [deadline]: the one [changes] sets or
     * clears, else the one already recorded for that same deadline.
     */
    private fun deadlineMode(changes: Map<String, String>, deadline: Long): Boolean? = when {
        deadline <= 0L -> null
        changes.containsKey(KEY_COUNTDOWN_LIVE) ->
            changes[KEY_COUNTDOWN_LIVE]?.takeIf { it != REMOVED }?.toBooleanStrictOrNull()
        else -> store.wipeDeadlineLive().getOrNull()?.takeIf { store.wipeDeadline().getOrNull() == deadline }
    }

    private fun cacheState(state: SecurityState, raw: String?) {
        securityStateCache = CachedSecurityState(state, raw)
        if (state == SecurityState.COUNTDOWN_WIPE && raw != null) synchronized(lastCountdown) { lastCountdown[prefs] = raw }
    }

    /**
     * Re-syncs the process-wide flow with [state], read from the refused or stored value
     * [from]. Done on every read, so the flow converges to the persisted value even when
     * the state changed without a setSecurityState (e.g. a fail-closed read of a corrupt
     * blob), but not when a write replaced that value meanwhile: it published its own state.
     */
    private fun publish(state: SecurityState, from: String?) {
        if (_securityStateFlow.value == state) return
        synchronized(securityStateLock) {
            if ((unstored(KEY_SECURITY_STATE) ?: store.readRawPref(KEY_SECURITY_STATE)) == from) _securityStateFlow.value = state
        }
    }

    fun getSecurityState(): SecurityState {
        unstored(KEY_SECURITY_STATE)?.let { name ->
            return SecurityState.valueOf(name).also { publish(it, name) }
        }
        val raw = store.readRawPref(KEY_SECURITY_STATE)
        val cached = securityStateCache
        return if (cached != null && cached.raw == raw) {
            cached.state.also { publish(it, raw) }
        } else {
            // Snapshot the raw value under the write lock, so the decode and the
            // cached raw value describe the same stored value.
            synchronized(securityStateLock) {
                val locked = store.readRawPref(KEY_SECURITY_STATE)
                var fallback = SecurityState.ALARM_ACTIVE
                val s = ProtectedPrefsStore.readNow {
                    try {
                        readSecurityStateOrFailClosed(locked).also { fallback = it }
                    } catch (e: CryptoUnavailableException) {
                        fallback
                    }
                }
                // The Keystore failed: alarmed for now, not cached or published, so
                // the stored state is read again once the Keystore answers.
                if (s == null) return fallback
                cacheState(s, locked)
                publish(s, locked)
                s
            }
        }
    }

    /**
     * Reads the persisted security state, failing closed. An absent key that was
     * never written is a fresh install that has never been armed (compliant); an
     * absent key that was written before was deleted and reads as alarmed (the
     * store latches the tamper flag). A present value
     * that cannot be verified, decrypted, or parsed is treated as tampering and
     * surfaced as an alarmed state: a monitor that cannot read its own state
     * must never report "all clear". The failed read also latches the store's
     * tamper flag so the periodic audit escalates it independently of the
     * displayed value. Throws [CryptoUnavailableException] when the Keystore
     * failed: that is no verdict on the stored value.
     */
    private fun readSecurityStateOrFailClosed(raw: String?): SecurityState {
        if (raw == null) {
            if (!store.wasWritten(KEY_SECURITY_STATE)) return SecurityState.ARMED_COMPLIANT
            // Recorded and gone is deletion; an unreadable manifest latched already.
            if (store.isRecorded(KEY_SECURITY_STATE)) store.markTampered()
            return SecurityState.ALARM_ACTIVE
        }
        val stateName = store.readProtectedValue(KEY_SECURITY_STATE) ?: return SecurityState.ALARM_ACTIVE
        return try {
            SecurityState.valueOf(stateName)
        } catch (e: Exception) {
            SecurityState.ALARM_ACTIVE
        }
    }

    /**
     * Stores [state]; false when the write was refused. The process acts on
     * [state] either way; a caller that must not (a disarm) checks the result.
     */
    fun setSecurityState(state: SecurityState): Boolean {
        synchronized(securityStateLock) {
            // Leaving the countdown drops its mode in the same write.
            val entries = if (state != SecurityState.COUNTDOWN_WIPE) {
                listOf(KEY_SECURITY_STATE to state.name, KEY_COUNTDOWN_LIVE to REMOVED)
            } else {
                listOf(KEY_SECURITY_STATE to state.name)
            }
            val stored = put(entries)
            if (stored) cacheState(state, store.readRawPref(KEY_SECURITY_STATE))
            _securityStateFlow.value = state
            return stored
        }
    }

    /**
     * Starts or ends a countdown: stores [state], its [deadline] (0: none) and, when
     * given, whether the countdown is [live], in one write, so the file never holds
     * one without the other. A write that ends the countdown removes the stored mode;
     * [clearLive] removes it for a countdown taken up without one. True when they are
     * stored in the file and outside it; until then they hold in this process, and
     * [storeUnstored] tries again.
     */
    fun setStateAndDeadline(
        state: SecurityState,
        deadline: Long,
        live: Boolean?,
        clearLive: Boolean = false
    ): Boolean = synchronized(deadlineLock) {
        synchronized(securityStateLock) {
            val entries = buildList {
                add(KEY_SECURITY_STATE to state.name)
                add(KEY_WIPE_DEADLINE to deadline.toString())
                when {
                    state != SecurityState.COUNTDOWN_WIPE || clearLive ->
                        add(KEY_COUNTDOWN_LIVE to (live?.toString() ?: REMOVED))
                    live != null -> add(KEY_COUNTDOWN_LIVE to live.toString())
                }
            }
            val stored = putWithDeadline(entries)
            if (stored) cacheState(state, store.readRawPref(KEY_SECURITY_STATE))
            _securityStateFlow.value = state
            stored
        }
    }

    /**
     * The breach that reached the Threat Limit while its point could not be stored or
     * its wipe could not be decided; the next audit check decides it. Protected state,
     * so a process restart keeps a waiting wipe and deleting it starts the tamper
     * response. A value that cannot be read now reads as none: no decision is made
     * and the breach waits for a later check. Read and set under
     * [SecurityStateRepository.wipeTransitionLock].
     */
    var waitingBreach: ViolationType?
        get() = get(KEY_WAITING_BREACH, "")
            .takeIf { it.isNotEmpty() }
            ?.let { name -> runCatching { ViolationType.valueOf(name) }.getOrNull() }
        set(type) = synchronized(securityStateLock) {
            if (type != null) {
                put(listOf(KEY_WAITING_BREACH to type.name))
            } else if (prefs.contains(KEY_WAITING_BREACH) || store.wasWritten(KEY_WAITING_BREACH) ||
                unstored(KEY_WAITING_BREACH) != null) {
                put(listOf(KEY_WAITING_BREACH to REMOVED))
            }
        }

    /** [stored]: false for a score whose write was refused, which only this instance goes on with. */
    private fun cacheStreak(streak: Int, raw: String?, stored: Boolean = true) {
        streakCache = streak
        streakRawCache = raw
        if (stored) synchronized(lastStreak) { lastStreak[prefs] = KnownStreak(streak, raw) }
    }

    /**
     * False only when nothing says that a countdown runs. The flow alone does not tell: a
     * repository that reads the state after its key was replaced sets it to alarm active.
     * Asked under the store's write lock, so without [deadlineLock] and [securityStateLock].
     */
    private fun mayCountDown(): Boolean {
        val running = SecurityState.COUNTDOWN_WIPE
        if (_securityStateFlow.value == running || unstored(KEY_SECURITY_STATE) == running.name) return true
        val countdown = synchronized(lastCountdown) { lastCountdown[prefs] }
        if (countdown != null && countdown == store.readRawPref(KEY_SECURITY_STATE)) return true
        // The record outside the file; one that cannot be read now may be a countdown's.
        val outside = store.wipeDeadline()
        return outside.isFailure || outside.getOrNull() != null
    }

    /**
     * The stored threat score this process already read, by key; empty when it did not, or
     * the file changed since. Empty too while a countdown runs ([mayCountDown]): the response
     * to the loss of its state takes it up again only at the Threat Limit, which the strict
     * reading reaches.
     */
    fun knownValues(): Map<String, String> {
        if (mayCountDown()) return emptyMap()
        val known = synchronized(lastStreak) { lastStreak[prefs] }
        return if (known == null || known.raw != store.readRawPref(KEY_STREAK)) emptyMap()
        else mapOf(KEY_STREAK to known.streak.toString())
    }

    fun getStreak(): Int = synchronized(streakLock) {
        val raw = store.readRawPref(KEY_STREAK)
        val cached = streakCache
        if (cached != null && streakRawCache == raw) {
            return@synchronized cached
        }
        // Written but now deleted or unreadable (tamper is latched) reads as
        // the highest Threat Limit: damaging the stored score never lowers it.
        var stored: Int? = null
        var streak = 0
        val read = ProtectedPrefsStore.readNow {
            stored = store.readProtectedValueOrNull(KEY_STREAK)?.toIntOrNull()?.coerceAtLeast(0)
            streak = stored
                ?: if (prefs.contains(KEY_STREAK) || store.wasWritten(KEY_STREAK)) AppConfig.MAX_WIPE_THRESHOLD else 0
        }
        // That limit is not cached: after a transient keystore error the stored
        // score is read again instead of staying at the limit.
        if (read != null && (stored != null || streak == 0)) {
            cacheStreak(streak, raw, stored = store.isCommitted(KEY_STREAK))
        }
        streak
    }

    fun setStreak(streak: Int) {
        synchronized(streakLock) {
            val clamped = streak.coerceAtLeast(0)
            val write = store.protectedPutStringCommitted(KEY_STREAK, clamped.toString())
            cacheStreak(clamped, write.raw, stored = write.committed)
        }
    }

    /** [write] stores the new streak, with what belongs to it, and returns its committed raw bytes; null when it did not: nothing is counted then. */
    fun incrementStreak(
        byWeight: Int,
        write: (Pair<String, String>) -> String? = { (key, value) ->
            store.protectedPutStringCommitted(key, value).takeIf { it.committed }?.raw
        }
    ): Int = synchronized(streakLock) {
        // The whole read-modify-write stays inside the lock (reentrant, so the
        // synchronized getter/setter below do not release it): the computed value
        // is always derived from the just-read value and the write always lands
        // before another writer can run. The returned value is the value that was
        // actually persisted (negative results are clamped to zero),
        // so callers can rely on it matching a subsequent read.
        // A point is not counted when the score cannot be read or stored now.
        val current = ProtectedPrefsStore.readNow { getStreak() } ?: return@synchronized getStreak()
        val clamped = (current + byWeight).coerceAtLeast(0)
        val raw = write(KEY_STREAK to clamped.toString()) ?: return@synchronized current
        cacheStreak(clamped, raw)
        clamped
    }

    // --- Pending-wipe deadline ---

    /**
     * The absolute monotonic deadline of a scheduled grace wipe, or 0 when no
     * wipe is pending. Recorded on the [MonotonicClock] timeline so a reboot
     * mid-countdown can be reconciled (re-armed or executed) instead of silently
     * losing the wipe. It is a protected value, and a running countdown's
     * deadline is also held outside the preferences file: that record is the
     * countdown's deadline, so the wipe fires on time whatever the file holds. A
     * file with no deadline or another one is what a refused write leaves, so the
     * difference latches nothing: a changed or deleted value fails its own check
     * here, an older or mixed copy the check at open ([ProtectedPrefsStore]). A plain
     * deadline from an earlier version is moved over at open ([migrateLegacyWipeDeadline]).
     */
    fun getWipeDeadline(): Long = readWipeDeadline() ?: 0L

    /**
     * Like [getWipeDeadline], but null when it could not be read now. While the
     * copy outside the file cannot be read, a deadline stored in the file still
     * counts; a missing or damaged one, or 0, does not: the outside copy may hold
     * a deadline.
     */
    fun readWipeDeadline(): Long? = synchronized(deadlineLock) {
        readStoredWipeDeadline()?.also { lastDeadline[prefs] = it }
    }

    /** The deadline this process last read or stored, or 0 when it knows none. */
    fun lastWipeDeadline(): Long = synchronized(deadlineLock) { lastDeadline[prefs] ?: 0L }

    /** See [readWipeDeadline]; the caller holds [deadlineLock]. */
    private fun readStoredWipeDeadline(): Long? = synchronized(deadlineLock) {
        unstored(KEY_WIPE_DEADLINE)?.let { return@synchronized it.toLong() }
        val read = store.wipeDeadline()
        val outside = read.getOrNull()
        if (read.isSuccess && outside == null && store.readRawPref(KEY_WIPE_DEADLINE) == null && !store.wasWritten(KEY_WIPE_DEADLINE)) {
            val plain = runCatching { prefs.getLong(KEY_PLAIN_WIPE_DEADLINE, 0L) }.getOrDefault(0L)
            if (plain > 0L) movePlainWipeDeadline(plain)
            return@synchronized plain
        }
        val stored = try {
            store.readProtectedValue(KEY_WIPE_DEADLINE)?.toLongOrNull()
        } catch (e: CryptoUnavailableException) {
            // The Keystore failed: no verdict on the stored copy.
            return@synchronized outside
        }
        if (read.isFailure) return@synchronized stored?.takeIf { it > 0L }
        outside ?: stored ?: 0L
    }

    /**
     * Moves a plain deadline of an earlier version into the protected key, value
     * unchanged; with none stored, 0 is written, so a plain deadline written
     * later is never read. A move that fails, or that cannot read now whether a
     * deadline is stored, keeps the plain value and is retried at the next open,
     * without latching tamper.
     */
    fun migrateLegacyWipeDeadline(): Unit = synchronized(deadlineLock) {
        val outside = store.wipeDeadline()
        if (outside.isFailure || outside.getOrNull() != null || store.wasWritten(KEY_WIPE_DEADLINE)) return@synchronized
        val plain = runCatching { prefs.getLong(KEY_PLAIN_WIPE_DEADLINE, 0L) }.getOrDefault(0L)
        ProtectedPrefsStore.withoutTamperLatch { movePlainWipeDeadline(plain) }
    }

    /** The file first: a refused move leaves no outside record, which would read as a countdown to resume. */
    private fun movePlainWipeDeadline(plain: Long) {
        if (!store.protectedPutString(KEY_WIPE_DEADLINE, plain.toString())) return
        if (plain > 0L) store.recordWipeDeadline(plain)
        prefs.edit { remove(KEY_PLAIN_WIPE_DEADLINE) }
    }

    /**
     * The deadline recorded outside the file, whatever deadline the file holds, else
     * 0: while the state is not COUNTDOWN_WIPE or WIPING it is the deadline of a
     * countdown to take up, also when only the stored state was deleted or replaced
     * ([SecurityStateRepository.readUnresumedDeadline]). 0 too for the record of an
     * ended countdown whose removal was cut short ([putWithDeadline]), and while this
     * process still has a deadline to store: it knows the countdown.
     */
    fun deadlineOnlyOutside(): Long = synchronized(deadlineLock) {
        if (unstored(KEY_WIPE_DEADLINE) != null) return@synchronized 0L
        // Read too, so a Keystore failure meets [ProtectedPrefsStore.readNow].
        store.readProtectedValueOrNull(KEY_WIPE_DEADLINE)
        val outside = store.wipeDeadline().getOrNull() ?: return@synchronized 0L
        if (store.readProtectedValueOrNull(KEY_ENDED_WIPE_DEADLINE)?.toLongOrNull() == outside) 0L else outside
    }

    /**
     * True when the deadline recorded outside the file is not the one the file
     * holds, and is no record of an ended countdown: only then it is the countdown's
     * ([SecurityStateRepository.isCountdownOnlyOutside]).
     */
    fun isDeadlineOnlyOutside(): Boolean = synchronized(deadlineLock) {
        if (unstored(KEY_WIPE_DEADLINE) != null) return@synchronized false
        val outside = store.wipeDeadline().getOrNull() ?: return@synchronized false
        if (store.readProtectedValueOrNull(KEY_ENDED_WIPE_DEADLINE)?.toLongOrNull() == outside) return@synchronized false
        store.readProtectedValueOrNull(KEY_WIPE_DEADLINE)?.toLongOrNull() != outside
    }

    /** Removes the record outside the file only; false when that failed. */
    fun removeOutsideDeadline(): Boolean = synchronized(deadlineLock) { store.recordWipeDeadline(0L) }

    /**
     * The mode recorded in the Keystore with the deadline outside the file, or null when
     * none is recorded for it or that deadline is the record of an ended countdown. It is
     * the mode the countdown started in, whatever the settings file or the device-protected
     * record holds. Null when it cannot be read now ([readNow]).
     */
    fun countdownLiveOutside(): Boolean? = synchronized(deadlineLock) {
        if (unstored(KEY_WIPE_DEADLINE) != null) return@synchronized null
        val outside = store.wipeDeadline().getOrNull() ?: return@synchronized null
        if (store.readProtectedValueOrNull(KEY_ENDED_WIPE_DEADLINE)?.toLongOrNull() == outside) return@synchronized null
        store.wipeDeadlineLive().getOrNull()
    }

    /**
     * Records the mode of the running countdown outside the file when only its deadline is
     * there (a countdown started by an earlier version); true when the record now holds it.
     */
    fun recordCountdownLiveOutside(deadline: Long, live: Boolean): Boolean = synchronized(deadlineLock) {
        if (store.wipeDeadline().getOrNull() != deadline) return@synchronized false
        store.recordWipeDeadline(deadline, live)
    }

    /** Stores [deadline] (0: none) under the state as it is; see [setStateAndDeadline]. */
    fun setWipeDeadline(deadline: Long): Boolean = synchronized(deadlineLock) {
        synchronized(securityStateLock) { putWithDeadline(listOf(KEY_WIPE_DEADLINE to deadline.toString())) }
    }

    /**
     * True while a wipe the platform refused is waiting to run again. Protected,
     * so deleting the marker from the preferences file reads as tampering. A
     * marker the manifest does not list was removed by this store: it is not pending.
     */
    fun isWipeRetryPending(): Boolean {
        unstored(KEY_WIPE_RETRY_PENDING)?.let { return it.toBoolean() }
        if (!store.wasWritten(KEY_WIPE_RETRY_PENDING)) return false
        // Written but deleted or unreadable (tamper is latched) reads as pending:
        // a refused wipe is never dropped by damaging its marker.
        return store.readProtectedValueOrNull(KEY_WIPE_RETRY_PENDING)?.toBooleanStrictOrNull()
            // Only on a manifest that lists it: an unreadable manifest must not
            // start a wipe that was never decided.
            ?: store.isRecorded(KEY_WIPE_RETRY_PENDING)
    }

    fun setWipeRetryPending(pending: Boolean) = synchronized(securityStateLock) {
        if (pending) {
            put(listOf(KEY_WIPE_RETRY_PENDING to "true"))
            return@synchronized
        }
        forgetUnstored(listOf(KEY_WIPE_RETRY_PENDING))
        store.removeProtected(KEY_WIPE_RETRY_PENDING)
    }

    // --- Mode decided for a running countdown ---

    /**
     * Whether the running countdown was decided as a real wipe, or null when the
     * countdown carries no record (none yet, or one from an earlier version).
     */
    fun getCountdownLive(): Boolean? = get(KEY_COUNTDOWN_LIVE, "").toBooleanStrictOrNull()

    /**
     * True when the mode of the countdown was written through this store: one that is
     * missing or damaged now was deleted or replaced. Also true while the manifest
     * cannot be read, so no mode the file holds is then taken from the record. False
     * only when the file is readable and holds no mode for the countdown.
     */
    fun countdownLiveRecorded(): Boolean = store.wasWritten(KEY_COUNTDOWN_LIVE)

    fun setCountdownLive(live: Boolean) {
        synchronized(securityStateLock) { put(listOf(KEY_COUNTDOWN_LIVE to live.toString())) }
    }

    // --- Mode of the wipe that ran ---

    /** Whether the executed wipe was a real one, or null when none is recorded. */
    fun getWipeRanLive(): Boolean? = get(KEY_WIPE_RAN_LIVE, "").toBooleanStrictOrNull()

    fun setWipeRanLive(live: Boolean) {
        synchronized(securityStateLock) { put(listOf(KEY_WIPE_RAN_LIVE to live.toString())) }
    }

    // --- Loss of a replaced Keystore key ---

    /** A new loss was just stored: an answer to an earlier one that is still to be stored does not hide it. */
    fun forgetEarlierKeyLossAnswer() = forgetUnstored(listOf(KEY_LOSS_UNANSWERED))

    /** A new loss could not be stored: this process keeps that it is unanswered, until [answerKeyLoss] or a later write. */
    fun keepKeyLossUnanswered() = keepUnstored(listOf(KEY_LOSS_UNANSWERED to "true"))

    /** True while no audit check has answered the loss; false too while that cannot be read. */
    fun isKeyLossUnanswered(): Boolean = get(KEY_LOSS_UNANSWERED, "false").toBoolean()

    /**
     * The tamper response was decided. Also written when the mark cannot be read now
     * or is damaged, and tried again until it is stored ([put]).
     */
    fun answerKeyLoss() {
        val mark = ProtectedPrefsStore.withoutTamperLatch {
            ProtectedPrefsStore.readNow { get(KEY_LOSS_UNANSWERED, if (store.wasWritten(KEY_LOSS_UNANSWERED)) "" else "false") }
        }
        if (mark != "false") synchronized(securityStateLock) { put(listOf(KEY_LOSS_UNANSWERED to "false")) }
    }

    // --- Acknowledged-pending-alarm marker ---

    /**
     * The last unacknowledged alarm raised against this device, or null when the
     * owner has acknowledged it (or no alarm has fired since). The marker is
     * independent of the live [getSecurityState]: it records that an alarm
     * transitioned the device to an alarm state and that no owner has yet
     * acknowledged it with the Armed PIN.
     */
    fun getPendingAlarm(): PendingAlarm? {
        val category = get(KEY_PENDING_ALARM_CATEGORY, "")
        if (category.isBlank()) return null
        return PendingAlarm(
            category = category,
            description = get(KEY_PENDING_ALARM_DESCRIPTION, ""),
            timestamp = get(KEY_PENDING_ALARM_TIMESTAMP, "0").toLongOrNull() ?: 0L,
            isCountdown = get(KEY_PENDING_ALARM_IS_COUNTDOWN, "false").toBoolean()
        )
    }

    fun setPendingAlarm(alarm: PendingAlarm) {
        val entries = listOf(
            KEY_PENDING_ALARM_CATEGORY to alarm.category,
            KEY_PENDING_ALARM_DESCRIPTION to alarm.description,
            KEY_PENDING_ALARM_TIMESTAMP to alarm.timestamp.toString(),
            KEY_PENDING_ALARM_IS_COUNTDOWN to alarm.isCountdown.toString()
        )
        synchronized(securityStateLock) { put(entries) }
    }

    fun clearPendingAlarm() {
        val keys = arrayOf(
            KEY_PENDING_ALARM_CATEGORY,
            KEY_PENDING_ALARM_DESCRIPTION,
            KEY_PENDING_ALARM_TIMESTAMP,
            KEY_PENDING_ALARM_IS_COUNTDOWN
        )
        synchronized(securityStateLock) {
            forgetUnstored(keys.asList())
            store.removeProtected(*keys)
        }
    }
}
