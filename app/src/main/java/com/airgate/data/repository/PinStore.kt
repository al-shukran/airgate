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
import com.airgate.data.crypto.PinManager
import java.util.Base64

/**
 * PIN credential material returned by [PinStore.getPinData].
 *
 * @property hash the derived key bytes
 * @property salt the per-install salt
 * @property iterations the PBKDF2 iteration count used to produce [hash]
 * @property algorithm the PBKDF2 algorithm name used to produce [hash]
 */
data class PinData(
    val hash: ByteArray,
    val salt: ByteArray,
    val iterations: Int,
    val algorithm: String
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PinData) return false
        return hash.contentEquals(other.hash) &&
            salt.contentEquals(other.salt) &&
            iterations == other.iterations &&
            algorithm == other.algorithm
    }

    override fun hashCode(): Int {
        var result = hash.contentHashCode()
        result = 31 * result + salt.contentHashCode()
        result = 31 * result + iterations
        result = 31 * result + algorithm.hashCode()
        return result
    }
}

/**
 * What a read of the stored Armed PIN found. Only [Usable] can verify a PIN;
 * [Lost] and [CouldNotCheck] are kept apart because only a lost PIN may be set
 * again without the old one.
 */
sealed class StoredPin {
    /** No PIN was ever set. */
    data object NotSet : StoredPin()

    /** The record is readable and, when it is keyed, its keystore key exists. */
    data class Usable(val data: PinData) : StoredPin()

    /** The record is damaged or deleted, or its keystore key is gone. Tamper is latched. */
    data object Lost : StoredPin()

    /** The Keystore failed now: no verdict on the PIN. Recorded as an operational failure. */
    data object CouldNotCheck : StoredPin()
}

/** How one PIN try ended ([PinStore.tryPin]). */
sealed class PinTry {
    data object Correct : PinTry()

    /** A wrong PIN: [attempts] in a row now, and the lockout it started, if any. */
    data class Wrong(val attempts: Int, val lockedUntil: Long?) : PinTry()

    /** Not checked: a lockout runs until this [MonotonicClock.now] reading. */
    data class Locked(val until: Long) : PinTry()

    /** Not checked: the count of wrong PINs cannot be saved now. */
    data object NotCounted : PinTry()

    /** No verdict: the count, the lockout or the PIN could not be read or checked now. */
    data object NotChecked : PinTry()
}

/**
 * Persistence of PIN credential material and its lockout state (failed-attempt
 * counter and exponential-backoff lockout deadline).
 *
 * The failed-attempt counter is a read-modify-write; its increments, resets, and
 * the lockout-deadline writes that accompany them are serialized on
 * [lockoutLock], shared by every store instance in the process. Wrong-PIN
 * attempts are entered from the lock screen and the verify dialog, which can
 * race a concurrent reset, so a lost update here would silently undercount
 * attempts and widen the brute-force window.
 *
 * A PIN is checked only through [tryPin], which saves the attempt as a failed
 * one first: while the count cannot be saved, no PIN is checked at all.
 *
 * The counter and the deadline are protected values (encrypted, MACed, and
 * recorded in the store's manifest), like the credential itself: an edited,
 * deleted, or unreadable counter or deadline never reads as "no failed
 * attempts" or "not locked". The counter saturates instead of overflowing.
 * Installs that predate the protected keys have their legacy plain values moved
 * over unchanged when a repository opens ([migrateLegacyLockout]).
 *
 * The lockout deadline is recorded on the [MonotonicClock] timeline, not the
 * wall clock: an attacker who rolls the device clock backward must not be able
 * to clear the lockout, and a reboot must not reset it either (a power cycle is
 * exactly how an attacker would otherwise start a fresh set of attempts).
 */
internal class PinStore(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore,
    private val clock: MonotonicClock
) {
    companion object {
        /**
         * Single key holding the complete PIN credential as one encrypted,
         * versioned blob. Keeping the whole credential under one key is what
         * makes a save atomic: a crash or refused write can leave either the
         * previous complete record or the new one, never a torn hash-salt pair.
         */
        private const val KEY_PIN_RECORD = "pin_record"

        /** Format version prefix of the decrypted record blob. */
        private const val RECORD_VERSION = "v1"

        /**
         * Stored in place of a record that is given up ([giveUpPin]) or cannot be
         * read. It is no record, so the PIN reads as lost whatever key exists later.
         */
        private const val LOST = "lost"

        /**
         * Stored before the value of a lost PIN whose loss an audit check answered
         * ([answerLoss]). The record behind it stays, for a PIN key that comes back.
         */
        private const val ANSWERED = "answered:"

        /**
         * Stored before the value of a lost PIN ([markLoss]) until an audit check has
         * decided the tamper response for it. Earlier versions also stored it where
         * [NEW_UNANSWERED] is stored now.
         */
        private const val UNANSWERED = "unanswered:"

        /**
         * Stored before the record of a PIN set without the old one, or before an
         * audit check saw the loss of the old one, until an audit check has decided the
         * tamper response for it. It says nothing about a loss of this PIN, so a failed
         * read of its key never makes it a lost one.
         */
        private const val NEW_UNANSWERED = "new-unanswered:"

        private val LOSS_MARKS = listOf(ANSWERED, UNANSWERED)
        private val MARKS = LOSS_MARKS + NEW_UNANSWERED

        /** Record layout: v1:<salt>:<iterations>:<algorithm>:<hash>. */
        private const val RECORD_FIELDS = 5

        // Legacy keys from installs predating the single-record format. They are
        // still read so an upgrade never bricks an existing credential; once a
        // save writes the record, the record is the only source of truth.
        private const val KEY_PIN_HASH = "pin_hash"
        private const val KEY_PIN_SALT = "pin_salt"
        private const val KEY_PIN_ITERATIONS = "pin_iterations"
        private const val KEY_PIN_ALGORITHM = "pin_algorithm"
        private const val LEGACY_KEY_PIN_FAILED_ATTEMPTS = "pin_failed_attempts"
        private const val LEGACY_KEY_PIN_LOCKOUT_UNTIL = "pin_lockout_until"

        // Protected replacements of the legacy plain lockout keys. New names, so
        // a plain value written under a legacy key is never read once these exist.
        private const val KEY_PIN_FAILED_ATTEMPTS = "pin_failed_attempts_protected"
        private const val KEY_PIN_LOCKOUT_UNTIL = "pin_lockout_until_protected"

        private const val DAMAGED = Long.MIN_VALUE

        /**
         * Process-wide monitor serializing the failed-attempt counter's
         * read-modify-write and the lockout-state transitions (reset, deadline
         * write) across all store instances. The PIN record is a single atomic
         * write, not a counter, so it is not covered by this lock.
         */
        private val lockoutLock = Any()

        /**
         * Held for a whole [tryPin], so tries started together run one after the
         * other. Not [lockoutLock]: a PIN check takes about a second, and opening a
         * repository takes that lock on the main thread.
         */
        private val tryLock = Any()

        /**
         * Repaired lockout deadlines not stored yet, by preferences file. A read
         * that finds the deadline deleted or unreadable computes the repair once
         * and hands its write to the write thread; until that write lands, every
         * read returns this value, so the lockout is neither shortened nor pushed
         * out by later reads. Guarded by itself, never held across keystore work.
         */
        private val pendingDeadlines = java.util.WeakHashMap<SharedPreferences, Long>()

        /**
         * The failed attempts as they should be stored, by preferences file, while
         * the write that takes back a try or resets the count has failed. Every read
         * returns them until a write succeeds. Guarded by [pendingDeadlines].
         */
        private val pendingAttempts = java.util.WeakHashMap<SharedPreferences, Int>()

        /** What an answer decided in this process does to the stored PIN record when its write failed. */
        private enum class Answer {
            /** A loss was answered: the record is marked [ANSWERED]. */
            LOSS,

            /** How the PIN was set was answered: a waiting mark is removed. */
            WAITING_ANSWERED,

            /** An answered loss is over: its mark is removed. */
            LOSS_ENDED,

            /** A response was decided while the PIN could not be checked. */
            UNCHECKED
        }

        /**
         * An answer decided in this process whose write of the PIN record failed or
         * was refused, by preferences file. It is tied to the raw stored record it
         * answered and applies only while that exact record is stored: [target] is
         * the record decided when it could be read, else [answer] is applied once
         * the record can be read. Guarded by itself, never held across keystore work.
         */
        private class PendingAnswer(val raw: String?, val target: String?, val answer: Answer?)

        private val pendingAnswers = java.util.WeakHashMap<SharedPreferences, PendingAnswer>()
    }

    /**
     * True when a credential exists or existed: a record that was written and
     * has since been deleted still counts as set (its read fails closed and
     * latches tamper), so deleting it never reopens first-run setup.
     */
    fun isPinSet(): Boolean = isPinStored() || store.wasWritten(KEY_PIN_RECORD)

    /** True when a credential is in the file now, readable or not. */
    fun isPinStored(): Boolean =
        prefs.contains(KEY_PIN_RECORD) || (prefs.contains(KEY_PIN_HASH) && prefs.contains(KEY_PIN_SALT))

    /**
     * The stored credential; the keystore key of a keyed record is not checked
     * here. A record that cannot be read latches tamper, unless its value carries
     * a mark ([isMarked]). A Keystore failure does not.
     *
     * A lost outcome is read again under the store write lock, so a refused save
     * put back, the save of a new PIN or a mark written meanwhile is verified
     * instead of the bytes read before it: tamper latches only while the same
     * failed bytes are still stored and carry no mark.
     */
    fun readPin(): StoredPin = try {
        readPinConfirmed()
    } catch (e: CryptoUnavailableException) {
        StoredPin.CouldNotCheck
    }

    /** The raw stored PIN values at one moment: the record or legacy key pair, and whether they are present. */
    private data class PinRaw(
        val record: String?,
        val hash: String?,
        val salt: String?,
        val recordPresent: Boolean,
        val legacyPresent: Boolean
    )

    private sealed class PinRead {
        class Usable(val data: PinData) : PinRead()
        object NotSet : PinRead()
        class Lost(val marked: Boolean) : PinRead()

        fun toStored(): StoredPin = when (this) {
            is Usable -> StoredPin.Usable(data)
            NotSet -> StoredPin.NotSet
            is Lost -> StoredPin.Lost
        }
    }

    private fun readPinConfirmed(): StoredPin {
        var raw = readPinRaw()
        var read = readPinOnce(raw)
        if (read is PinRead.Usable) {
            // A refused save puts the stored values back after its failed commit; a
            // record read in between is not the stored one. Confirm it under the write lock.
            val current = store.underWriteLock { readPinRaw() }
            if (current != raw) {
                raw = current
                read = readPinOnce(raw)
            }
        }
        if (read !is PinRead.Lost) return read.toStored()
        val outcome = store.underWriteLock {
            val current = readPinRaw()
            val again = readPinOnce(current)
            // Latched under the write lock, so a mark written meanwhile (the audit's
            // answer to the loss) is never overtaken by a stale latch.
            if (again is PinRead.Lost && current == raw && !again.marked) ProtectedPrefsStore.markTampered()
            again
        }
        return outcome.toStored()
    }

    private fun readPinRaw(): PinRaw = PinRaw(
        record = store.rawStored(KEY_PIN_RECORD),
        hash = store.rawStored(KEY_PIN_HASH),
        salt = store.rawStored(KEY_PIN_SALT),
        recordPresent = prefs.contains(KEY_PIN_RECORD),
        legacyPresent = prefs.contains(KEY_PIN_HASH) && prefs.contains(KEY_PIN_SALT)
    )

    /** One read of the PIN from [raw]; throws [CryptoUnavailableException] when the Keystore failed. */
    private fun readPinOnce(raw: PinRaw): PinRead {
        if (raw.recordPresent) return readRecord(raw)
        val recorded = store.wasWrittenOrThrow(KEY_PIN_RECORD)
        if (raw.legacyPresent) return if (recorded) readRecord(raw) else readLegacy(raw)
        return if (recorded) readRecord(raw) else PinRead.NotSet
    }

    /** The single record: its data when it parses, else lost; marked when its value or an answer carries a mark. */
    private fun readRecord(raw: PinRaw): PinRead {
        val decoded = raw.record?.let { store.unprotectOrThrow(KEY_PIN_RECORD, it) }
        val value = withPending(decoded, pendingConsistent(), raw.record)
        val marked = value?.let { v -> MARKS.any { v.startsWith(it) } } == true
        val data = value?.let { parseRecord(MARKS.fold(it) { v, mark -> v.removePrefix(mark) }) }
        return if (data != null) PinRead.Usable(data) else PinRead.Lost(marked)
    }

    /** The legacy separate hash and salt keys. */
    private fun readLegacy(raw: PinRaw): PinRead {
        val hashRaw = raw.hash ?: return PinRead.Lost(marked = false)
        val saltRaw = raw.salt ?: return PinRead.Lost(marked = false)
        val hashB64 = store.unprotectOrThrow(KEY_PIN_HASH, hashRaw) ?: return PinRead.Lost(marked = false)
        val saltB64 = store.unprotectOrThrow(KEY_PIN_SALT, saltRaw) ?: return PinRead.Lost(marked = false)
        if (hashB64.isEmpty() || saltB64.isEmpty()) return PinRead.Lost(marked = false)
        return try {
            PinRead.Usable(
                PinData(
                    hash = Base64.getDecoder().decode(hashB64),
                    salt = Base64.getDecoder().decode(saltB64),
                    iterations = prefs.getInt(KEY_PIN_ITERATIONS, PinManager.DEFAULT_ITERATIONS),
                    algorithm = prefs.getString(KEY_PIN_ALGORITHM, PinManager.DEFAULT_ALGORITHM)
                        ?: PinManager.DEFAULT_ALGORITHM
                )
            )
        } catch (e: Exception) {
            PinRead.Lost(marked = false)
        }
    }

    /**
     * Stores that the PIN is lost in place of its record, so a PIN key created
     * later never makes it read as a usable PIN that no try matches. The mark
     * stays, including one an answer decided in this process still owes. A record
     * that cannot be read now is left as it is: no mark is overwritten unread.
     * Returns false when it could not be stored.
     */
    fun giveUpPin(): Boolean {
        val raw = rawRecord()
        val pending = pendingConsistent()
        val value = try {
            storedValue()
        } catch (e: CryptoUnavailableException) {
            return false
        }
        val current = withPending(value, pending, raw)
        val mark = MARKS.firstOrNull { current?.startsWith(it) == true }.orEmpty()
        val target = mark + LOST
        val stored = putRecord(target)
        if (stored) forgetPending()
        return stored
    }

    /**
     * Marks the loss of the stored PIN as not answered yet, unless a loss of it is
     * marked or an answer for it is awaiting its write: an audit check is about to
     * start the tamper response for it. A loss an answer already answered keeps it.
     */
    fun markLoss() {
        val raw = rawRecord()
        val pending = pendingConsistent()
        val value = try {
            storedValue()
        } catch (e: CryptoUnavailableException) {
            return
        }
        val current = withPending(value, pending, raw)
        if (LOSS_MARKS.any { current?.startsWith(it) == true }) return
        // An answer for another state of the PIN does not answer this new loss.
        if (pending != null) forgetPending()
        putRecord(UNANSWERED + (current?.removePrefix(NEW_UNANSWERED) ?: LOST))
    }

    /** Marks the loss of the stored PIN as answered: the tamper response for it was decided. */
    fun answerLoss() = decide(Answer.LOSS)

    /** Removes the mark of [answerLoss]: the PIN is usable again, so its next loss is a new one. */
    fun endLoss() = decide(Answer.LOSS_ENDED)

    /**
     * True when the loss of the stored PIN was answered, also while its mark write
     * is still owed; null when the Keystore cannot read the mark: an answer is
     * never guessed on a failed read.
     */
    fun isLossAnswered(): Boolean? {
        val raw = rawRecord()
        val pending = pendingConsistent()
        val value = try {
            storedValue()
        } catch (e: CryptoUnavailableException) {
            return null
        }
        return withPending(value, pending, raw)?.startsWith(ANSWERED) == true
    }

    /**
     * True when a loss of the stored PIN was answered, or its mark makes the next
     * audit check answer it: a read of the lost PIN then latches no tamper of its own.
     * Throws [CryptoUnavailableException] when the Keystore failed.
     */
    fun isMarked(): Boolean = currentValue()?.let { value -> MARKS.any { value.startsWith(it) } } == true

    /**
     * True when an audit check saw a loss of the stored PIN ([markLoss], [answerLoss]).
     * Throws [CryptoUnavailableException] when the Keystore failed.
     */
    fun isLossMarked(): Boolean = currentValue()?.let { value -> LOSS_MARKS.any { value.startsWith(it) } } == true

    /** True while no audit check has answered how the stored PIN was set; false too while that cannot be read. */
    fun isUnanswered(): Boolean {
        val raw = rawRecord()
        val pending = pendingConsistent()
        val value = runCatching { storedValue() }.getOrNull()
        return withPending(value, pending, raw)?.let { it.startsWith(UNANSWERED) || it.startsWith(NEW_UNANSWERED) } == true
    }

    /** The tamper response for a PIN that [isUnanswered] was decided. */
    fun answerUnanswered() = decide(Answer.WAITING_ANSWERED)

    /**
     * The tamper response was decided while the PIN could not be checked: a waiting
     * loss counts as answered, and a waiting new PIN stops waiting without becoming
     * a lost one.
     */
    fun answerUnchecked() = decide(Answer.UNCHECKED)

    /** The stored record as it should read now: with the answer decided for it applied. */
    private fun currentValue(): String? {
        val raw = rawRecord()
        val pending = pendingConsistent()
        return withPending(storedValue(), pending, raw)
    }

    /** The record as stored with the answer decided for it in this process applied. */
    private fun withPending(value: String?, pending: PendingAnswer?, raw: String?): String? =
        if (pending == null) value else resolve(pending, value, raw)

    /** The record the answer leaves, from the record it applies to: null when no record is stored. */
    private fun applyAnswer(answer: Answer, value: String?, raw: String?): String? = when (answer) {
        Answer.LOSS ->
            if (value?.startsWith(ANSWERED) == true) value
            else ANSWERED + (value?.stripPrefixes(UNANSWERED, NEW_UNANSWERED) ?: LOST)
        Answer.WAITING_ANSWERED -> value?.stripPrefixes(UNANSWERED, NEW_UNANSWERED)
        Answer.LOSS_ENDED ->
            if (value?.startsWith(ANSWERED) == true) value.removePrefix(ANSWERED) else value
        Answer.UNCHECKED -> when {
            value == null -> if (raw != null) ANSWERED + LOST else null
            value.startsWith(UNANSWERED) -> ANSWERED + value.removePrefix(UNANSWERED)
            value.startsWith(NEW_UNANSWERED) -> value.removePrefix(NEW_UNANSWERED)
            else -> value
        }
    }

    private fun String.stripPrefixes(vararg marks: String): String =
        marks.firstOrNull { startsWith(it) }?.let { removePrefix(it) } ?: this

    /** The record [pending] decided for [value], once the record can be read. */
    private fun resolve(pending: PendingAnswer, value: String?, raw: String?): String? =
        pending.target ?: applyAnswer(checkNotNull(pending.answer), value, raw)

    /**
     * Stores what [answer] decides for the stored record. A write that fails or is
     * refused leaves the answer in force for the same record until the next check
     * can store it; a record that already is the decided one drops the answer.
     */
    private fun decide(answer: Answer) {
        val raw = rawRecord()
        val pending = pendingConsistent()
        val value = try {
            storedValue()
        } catch (e: CryptoUnavailableException) {
            val current = pending?.target
            when {
                current != null -> applyAnswer(answer, current, raw)?.let { target ->
                    if (target != current) rememberPending(raw, target, null)
                }
                pending?.answer != answer -> rememberPending(raw, null, answer)
            }
            return
        }
        val current = withPending(value, pending, raw)
        val target = applyAnswer(answer, current, raw)
        when {
            target == value -> forgetPending()
            target == current -> Unit
            target != null && putRecord(target) -> forgetPending()
            target != null -> rememberPending(raw, target, null)
        }
    }

    /** The raw stored record as the preferences hold it now, without decrypting it. */
    private fun rawRecord(): String? = runCatching { store.readRawPref(KEY_PIN_RECORD) }.getOrNull()

    /** The raw stored record, for a caller that answers a response decided for this exact record. */
    fun rawRecordNow(): String? = rawRecord()

    /** The answer waiting to be stored, unless the stored record is no longer the one it answered. */
    private fun pendingConsistent(): PendingAnswer? {
        val pending = synchronized(pendingAnswers) { pendingAnswers[prefs] } ?: return null
        if (pending.raw != rawRecord()) {
            synchronized(pendingAnswers) { if (pendingAnswers[prefs] === pending) pendingAnswers.remove(prefs) }
            return null
        }
        return pending
    }

    private fun rememberPending(raw: String?, target: String?, answer: Answer?) {
        synchronized(pendingAnswers) { pendingAnswers[prefs] = PendingAnswer(raw, target, answer) }
    }

    private fun forgetPending() {
        synchronized(pendingAnswers) { pendingAnswers.remove(prefs) }
    }

    /** Stores an answer decided in this process whose mark write failed or was refused. */
    private fun storeAnswer() {
        val raw = rawRecord()
        val pending = pendingConsistent() ?: return
        val value = try {
            storedValue()
        } catch (e: CryptoUnavailableException) {
            return
        }
        val target = resolve(pending, value, raw) ?: run {
            forgetPending()
            return
        }
        if (target == value) {
            forgetPending()
            return
        }
        if (putRecord(target)) forgetPending()
    }

    /**
     * The record with its mark, or null when it is missing or damaged; latches
     * nothing. Throws [CryptoUnavailableException] when the Keystore failed.
     */
    private fun storedValue(): String? = ProtectedPrefsStore.withoutTamperLatch {
        if (prefs.contains(KEY_PIN_RECORD)) store.readProtectedValue(KEY_PIN_RECORD) else null
    }

    private fun putRecord(value: String): Boolean =
        store.protectedPutAll(listOf(KEY_PIN_RECORD to value), undoRefused = true)

    /**
     * Persists the complete PIN credential as one atomic, versioned record.
     *
     * The record is built and validated in memory first, then committed in a
     * single synchronous [ProtectedPrefsStore.protectedPutAll] write whose
     * Boolean is the real durable signal. When the write is refused or fails,
     * nothing is persisted, what was stored before (a credential, a lost one with
     * its mark, or none) is what every read in this process finds again, and a
     * crash or keystore failure can never leave a half-written credential.
     * [unanswered] marks a PIN the next audit check has to answer; a PIN saved
     * over a marked one stays marked.
     *
     * @return true when the record was durably persisted; false when the record
     *   was refused (invalid fields, no usable crypto, an old mark that cannot be
     *   read now, or a failed commit).
     */
    fun savePin(
        pinHash: ByteArray,
        salt: ByteArray,
        iterations: Int,
        algorithm: String,
        unanswered: Boolean = false
    ): Boolean {
        val record = buildRecord(pinHash, salt, iterations, algorithm) ?: return false
        // A mark that cannot be read now is no missing mark: nothing is saved then.
        val waiting = unanswered || (ProtectedPrefsStore.readNow { isUnanswered() } ?: return false)
        val value = if (waiting) NEW_UNANSWERED + record else record
        val saved = store.protectedPutAll(listOf(KEY_PIN_RECORD to value), undoRefused = true)
        if (saved) forgetPending()
        return saved
    }

    fun getPinData(): PinData? = try {
        readPinData()
    } catch (e: CryptoUnavailableException) {
        null
    }

    /** Throws [CryptoUnavailableException] when the Keystore failed. */
    private fun readPinData(): PinData? {
        if (prefs.contains(KEY_PIN_RECORD) || store.wasWrittenOrThrow(KEY_PIN_RECORD)) {
            // The record is the source of truth once written. A present-but-
            // unreadable or deleted record is tamper/corruption and fails closed:
            // it never falls through to a legacy credential, so a downgrade
            // cannot mask a corrupted or deleted record.
            val record = store.readProtectedValue(KEY_PIN_RECORD) ?: return null
            return parseRecord(MARKS.fold(record) { value, mark -> value.removePrefix(mark) })
        }
        val hashB64 = store.unprotectOrThrow(KEY_PIN_HASH, prefs.getString(KEY_PIN_HASH, null) ?: return null)
        val saltB64 = store.unprotectOrThrow(KEY_PIN_SALT, prefs.getString(KEY_PIN_SALT, null) ?: return null)
        if (hashB64.isNullOrEmpty() || saltB64.isNullOrEmpty()) return null
        return try {
            val hash = Base64.getDecoder().decode(hashB64)
            val salt = Base64.getDecoder().decode(saltB64)
            val iterations = prefs.getInt(KEY_PIN_ITERATIONS, PinManager.DEFAULT_ITERATIONS)
            val algorithm = prefs.getString(KEY_PIN_ALGORITHM, PinManager.DEFAULT_ALGORITHM)
                ?: PinManager.DEFAULT_ALGORITHM
            PinData(hash, salt, iterations, algorithm)
        } catch (e: Exception) {
            null
        }
    }

    /**
     * The consecutive failed attempts, never negative. An unreadable or deleted
     * counter latches tamper and reads as [PinLockoutPolicy.MAX_ATTEMPTS], so
     * the next wrong PIN locks instead of reopening the full attempt budget.
     */
    fun getPinFailedAttempts(): Int {
        pendingAttempts()?.let { return it }
        // Read the plain value before asking whether it was moved: a move between
        // the two would remove it and read as 0.
        val legacy = runCatching { prefs.getInt(LEGACY_KEY_PIN_FAILED_ATTEMPTS, 0) }.getOrDefault(0).coerceAtLeast(0)
        if (!isMigrated(KEY_PIN_FAILED_ATTEMPTS)) return legacy
        return store.readProtectedValueOrNull(KEY_PIN_FAILED_ATTEMPTS)?.toIntOrNull()?.coerceAtLeast(0)
            ?: PinLockoutPolicy.MAX_ATTEMPTS
    }

    private fun pendingAttempts(): Int? = synchronized(pendingDeadlines) { pendingAttempts[prefs] }

    /**
     * Runs one PIN try; [check] says whether the typed PIN is right, null when it
     * could not be checked. The try is saved as a failed attempt, with the lockout
     * that earns, before [check] runs, and taken back when the PIN is right or
     * could not be checked. So a try that cannot be counted is never checked, right
     * PIN or not, and one cut off by the end of the process stays counted. What a
     * try cannot read or write never counts toward the Keystore-outage response.
     * Slow: call it off the main thread.
     */
    fun tryPin(check: () -> Boolean?): PinTry = ProtectedPrefsStore.withoutOutageCount {
        synchronized(tryLock) {
            val until = readPinLockoutUntil() ?: return@withoutOutageCount PinTry.NotChecked
            if (until > clock.now()) return@withoutOutageCount PinTry.Locked(until)
            val before = ProtectedPrefsStore.readNow { getPinFailedAttempts() } ?: return@withoutOutageCount PinTry.NotChecked
            val attempts = incrementPinFailedAttempts() ?: return@withoutOutageCount PinTry.NotCounted
            when (check()) {
                true -> {
                    resetPinFailedAttempts()
                    PinTry.Correct
                }
                false -> PinTry.Wrong(attempts, readPinLockoutUntil()?.takeIf { it > clock.now() })
                null -> {
                    saveFailures(before, until)
                    PinTry.NotChecked
                }
            }
        }
    }

    /**
     * Counts one failed attempt and, from [PinLockoutPolicy.MAX_ATTEMPTS] on, starts
     * the lockout it earns, in one write. Returns the count, or null when it cannot
     * be read or saved now: nothing is counted then.
     */
    fun incrementPinFailedAttempts(): Int? {
        synchronized(lockoutLock) {
            val until = readPinLockoutUntil() ?: return null
            val before = ProtectedPrefsStore.readNow { getPinFailedAttempts() } ?: return null
            val count = if (before == Int.MAX_VALUE) Int.MAX_VALUE else before + 1
            val lockout = if (count < PinLockoutPolicy.MAX_ATTEMPTS) until else clock.now() + PinLockoutPolicy.lockoutMs(count)
            if (saveFailures(count, lockout)) return count
            // A failed disk write still changes the values in memory: put them back.
            saveFailures(before, until)
            return null
        }
    }

    /**
     * Stores the count and the lockout deadline in one write; true when they are
     * stored. Until they are, every read in this process returns them.
     */
    private fun saveFailures(attempts: Int, lockoutUntil: Long): Boolean {
        synchronized(lockoutLock) {
            synchronized(pendingDeadlines) {
                pendingAttempts[prefs] = attempts
                pendingDeadlines[prefs] = lockoutUntil
            }
            if (lockoutUntil > 0L) clock.persistNow()
            val stored = store.protectedPutAll(
                listOf(KEY_PIN_FAILED_ATTEMPTS to attempts.toString(), KEY_PIN_LOCKOUT_UNTIL to lockoutUntil.toString())
            )
            if (stored) {
                synchronized(pendingDeadlines) {
                    pendingAttempts.remove(prefs)
                    pendingDeadlines.remove(prefs)
                }
            }
            return stored
        }
    }

    /**
     * Writes again a count that could not be stored, such as the reset after the right
     * PIN, and an answer decided in this process whose mark write failed or was refused.
     */
    fun storeUnstored() {
        synchronized(lockoutLock) {
            pendingAttempts()?.let { attempts ->
                readPinLockoutUntil()?.let { saveFailures(attempts, it) }
            }
        }
        storeAnswer()
    }

    fun resetPinFailedAttempts() {
        synchronized(lockoutLock) {
            // Written as zero rather than removed, so a later deletion of either
            // key is detected instead of reading as a reset.
            saveFailures(0, 0L)
            prefs.edit {
                remove(LEGACY_KEY_PIN_FAILED_ATTEMPTS)
                remove(LEGACY_KEY_PIN_LOCKOUT_UNTIL)
            }
        }
    }

    /**
     * The absolute lockout deadline, 0 when none is recorded, or null when the
     * Keystore could not read it or the failed-attempt count now: no PIN attempt
     * is accepted then, and nothing is stored or replaced. A damaged
     * or deleted deadline latches tamper and is replaced by the lockout the
     * current counter earns (at least the first lockout step), starting now.
     *
     * The replacement is stored on the write thread, never on the calling
     * thread (the lock screen reads this while it composes). It is computed
     * once and held in memory until that write lands.
     */
    fun readPinLockoutUntil(): Long? {
        val failedAttempts = ProtectedPrefsStore.readNow { getPinFailedAttempts() } ?: return null
        // Read the plain value before asking whether it was moved: a move between
        // the two would remove it and read as 0.
        val legacy = runCatching { prefs.getLong(LEGACY_KEY_PIN_LOCKOUT_UNTIL, 0L) }.getOrDefault(0L)
        val migrated = ProtectedPrefsStore.readNow { isMigrated(KEY_PIN_LOCKOUT_UNTIL) } ?: return null
        if (!migrated) return legacy
        synchronized(pendingDeadlines) { pendingDeadlines[prefs] }?.let { return it }
        val stored = readStoredLockout() ?: return null
        if (stored != DAMAGED) return stored
        val attempts = maxOf(failedAttempts, PinLockoutPolicy.MAX_ATTEMPTS)
        val repair = clock.now() + PinLockoutPolicy.lockoutMs(attempts)
        val deadline = synchronized(pendingDeadlines) {
            pendingDeadlines[prefs]?.let { return it }
            // A deadline stored since the read above (a write lands before it
            // drops the pending value) is the one to keep.
            val latest = readStoredLockout() ?: return null
            if (latest != DAMAGED) return latest
            pendingDeadlines[prefs] = repair
            repair
        }
        SecurityStateRepository.writeAsync {
            synchronized(lockoutLock) {
                // Skipped when a later lockout write or reset replaced it.
                val current = synchronized(pendingDeadlines) { pendingDeadlines[prefs] }
                val stored = current == deadline && ProtectedPrefsStore.withoutOutageCount { writeLockoutUntil(deadline) }
                if (stored) dropPendingDeadline(deadline)
            }
        }
        return deadline
    }

    /** The stored deadline, [DAMAGED] when it is deleted or fails verification, null when it cannot be read now. */
    private fun readStoredLockout(): Long? = ProtectedPrefsStore.readNow {
        store.readProtectedValueOrNull(KEY_PIN_LOCKOUT_UNTIL)?.toLongOrNull() ?: DAMAGED
    }

    /** Like [readPinLockoutUntil]; a deadline that cannot be read now reads as a first lockout, stored nowhere. */
    fun getPinLockoutUntil(): Long =
        readPinLockoutUntil() ?: (clock.now() + PinLockoutPolicy.lockoutMs(PinLockoutPolicy.MAX_ATTEMPTS))

    /** Forgets the pending repaired deadline once a stored value replaced it ([expected] null: any). */
    private fun dropPendingDeadline(expected: Long?) {
        synchronized(pendingDeadlines) {
            if (expected == null || pendingDeadlines[prefs] == expected) pendingDeadlines.remove(prefs)
        }
    }

    private fun isMigrated(key: String): Boolean = prefs.contains(key) || store.wasWritten(key)

    /**
     * Moves the legacy plain counter and deadline into the protected keys not
     * written yet, values unchanged, and then drops the plain keys: once moved,
     * editing or deleting them is detected instead of clearing a lockout. With
     * no plain value stored the protected keys are written with no failures, so
     * a plain value written later is never read. A move that fails keeps the
     * plain values (still read as before) and is retried at the next open,
     * without latching tamper.
     */
    fun migrateLegacyLockout() {
        synchronized(lockoutLock) {
            val all = runCatching { prefs.all }.getOrDefault(emptyMap())
            val attempts = all[LEGACY_KEY_PIN_FAILED_ATTEMPTS]
            val deadline = all[LEGACY_KEY_PIN_LOCKOUT_UNTIL]
            // Only a protected value in the manifest counts as moved: a plain value
            // under a protected name is overwritten, never trusted. A manifest that
            // cannot be read now says nothing: the plain values stay as they are.
            val attemptsMoved = ProtectedPrefsStore.readNow { store.wasWritten(KEY_PIN_FAILED_ATTEMPTS) } ?: return
            val deadlineMoved = ProtectedPrefsStore.readNow { store.wasWritten(KEY_PIN_LOCKOUT_UNTIL) } ?: return
            val moved = buildList {
                if (!attemptsMoved) {
                    add(KEY_PIN_FAILED_ATTEMPTS to ((attempts as? Number)?.toInt() ?: 0).coerceAtLeast(0).toString())
                }
                if (!deadlineMoved) {
                    add(KEY_PIN_LOCKOUT_UNTIL to ((deadline as? Number)?.toLong() ?: 0L).toString())
                }
            }
            // A failed move keeps the plain values and is retried at the next open; it is not tamper.
            if (moved.isNotEmpty() && !ProtectedPrefsStore.withoutTamperLatch { store.protectedPutAll(moved) }) return
            if (attempts == null && deadline == null) return
            prefs.edit {
                remove(LEGACY_KEY_PIN_FAILED_ATTEMPTS)
                remove(LEGACY_KEY_PIN_LOCKOUT_UNTIL)
            }
        }
    }

    /**
     * Records the lockout deadline on the monotonic timeline. [deadline] must be
     * an absolute [MonotonicClock.now] value (callers compute it as
     * `clock.now() + lockoutMs`), never a wall-clock timestamp — a mixed clock
     * would let a rolled-back wall clock defeat the lockout.
     *
     * Persisting the clock anchor alongside the deadline is what makes the
     * deadline survive a reboot: after the elapsed clock resets, the anchor
     * carries the timeline forward instead of restarting it at zero.
     */
    fun setPinLockoutUntil(deadline: Long) {
        synchronized(lockoutLock) {
            if (writeLockoutUntil(deadline)) dropPendingDeadline(null)
        }
    }

    private fun writeLockoutUntil(deadline: Long): Boolean {
        if (deadline > 0L) clock.persistNow()
        return store.protectedPutString(KEY_PIN_LOCKOUT_UNTIL, deadline.toString())
    }

    /**
     * Milliseconds remaining until the lockout expires, on the monotonic
     * timeline. Returns 0 when there is no active lockout (no deadline recorded,
     * or the deadline has already passed). Never negative.
     */
    fun getPinLockoutRemainingMs(): Long {
        val deadline = getPinLockoutUntil()
        if (deadline <= 0L) return 0L
        return (deadline - clock.now()).coerceAtLeast(0L)
    }

    /**
     * Serializes a credential into the versioned record form, refusing a record
     * that could never verify a PIN (empty salt/hash, no algorithm, non-positive
     * iteration count). Returns null for such a credential so nothing invalid is
     * ever committed.
     */
    private fun buildRecord(pinHash: ByteArray, salt: ByteArray, iterations: Int, algorithm: String): String? {
        if (pinHash.isEmpty() || salt.isEmpty() || iterations <= 0 || algorithm.isEmpty()) return null
        return listOf(
            RECORD_VERSION,
            Base64.getEncoder().encodeToString(salt),
            iterations.toString(),
            Base64.getEncoder().encodeToString(algorithm.toByteArray(Charsets.UTF_8)),
            Base64.getEncoder().encodeToString(pinHash)
        ).joinToString(":")
    }

    /**
     * Parses a versioned record into its credential, returning null for a
     * malformed, empty, or unsupported record. Every field is base64 (or a
     * plain integer), so ':' is never a field delimiter.
     */
    private fun parseRecord(record: String): PinData? {
        val parts = record.split(':')
        if (parts.size != RECORD_FIELDS || parts[0] != RECORD_VERSION) return null
        val salt = runCatching { Base64.getDecoder().decode(parts[1]) }.getOrNull() ?: return null
        val iterations = parts[2].toIntOrNull() ?: return null
        val algorithm = runCatching {
            String(Base64.getDecoder().decode(parts[3]), Charsets.UTF_8)
        }.getOrNull() ?: return null
        val hash = runCatching { Base64.getDecoder().decode(parts[4]) }.getOrNull() ?: return null
        if (salt.isEmpty() || hash.isEmpty() || algorithm.isEmpty() || iterations <= 0) return null
        return PinData(hash, salt, iterations, algorithm)
    }
}
