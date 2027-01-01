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
import com.airgate.data.crypto.ClockAnchor
import com.airgate.data.crypto.KeyCreation
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.crypto.PrefsCrypto
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.AEADBadTagException

/**
 * The crypto provider (the Android Keystore) failed or could not be reached.
 * It says nothing about the stored value, so it is never read as tampering.
 */
internal class CryptoUnavailableException(message: String, cause: Throwable?) : IllegalStateException(message, cause)

/**
 * [PrefsCrypto]-backed typed access to SharedPreferences that never degrades to
 * plaintext. The AndroidKeyStore-backed implementation is the default; pure-JVM
 * tests inject a [PrefsCrypto] so the encrypted path runs without the keystore.
 * If no crypto is available at all (keystore init failure) or an encryption
 * operation throws, protected writes are refused — a security-sensitive value
 * is never persisted in the clear. Such a crypto-provider failure says nothing
 * about the stored bytes, so it is recorded as operational
 * ([markOperationalFailure]) and starts the tamper response only when it lasts
 * ([consumeOperationalFailureStreak]); a value whose bytes fail verification
 * latches the tamper flag at once. [protectedPutAll] additionally batches a set
 * of values into one atomic synchronous SharedPreferences commit, so a refusal or disk failure
 * on any member refuses the whole batch: callers can rely on its Boolean being
 * the real persistence signal rather than an optimistic in-memory apply.
 *
 * Every protected value is stored as `enc:<iv>:<ciphertext>:<mac>` where the
 * MAC is an HMAC-SHA256 over `key || iv || ciphertext` (encrypt-then-MAC) and
 * the AES-GCM operation itself is bound to the pref key via associated data,
 * so a ciphertext moved between keys fails at the crypto layer as well as the
 * MAC check. Binding the pref key into both the MAC and the GCM tag means a
 * value moved between keys (a ciphertext swap) verifies under only its own key
 * and is otherwise detected as tampering. A value that no longer verifies or
 * decrypts — i.e. an attacker rewrote the enforcement state — is surfaced as a
 * consumable tamper flag so callers can fail closed instead of trusting a
 * corrupt default. A plaintext value found under a protected key is
 * indistinguishable from an attacker-written value and is treated as tampering
 * too: it is never read through as if it were trusted.
 *
 * Deletion is detected as well. Every key written through the store is recorded
 * in a protected manifest, committed in the same write as the value, and the
 * first manifest write sets a marker held outside the preferences file
 * ([PrefsCrypto.anchorState]). A protected key that the manifest records but
 * that is no longer present, or a missing or unreadable manifest once the
 * marker exists, latches the same tamper flag: deleting a value (or the whole
 * file) is never read back as a fresh install.
 *
 * Putting back an older copy of the whole file is detected too. Every protected
 * write also stores a write generation in the file, sealed together with a
 * digest of all protected values, and then raises a generation held outside it
 * ([PrefsCrypto.recordStateGeneration]). When a store is opened, a file whose
 * generation is lower than the outside one, or whose values do not match the
 * digest, latches the tamper flag.
 */
internal class ProtectedPrefsStore(
    private val prefs: SharedPreferences,
    crypto: PrefsCrypto? = null,
    private val cryptoFactory: (KeyCreation) -> PrefsCrypto? = { creation ->
        runCatching { KeystoreManager(creation = creation) }.getOrNull()
    }
) {
    companion object {
        private const val ENC_PREFIX = "enc:"
        private const val ENCRYPTED_PARTS = 3
        private const val KEY_MANIFEST = "protected_key_manifest"
        private const val KEY_GENERATION = "protected_state_generation"
        private const val MANIFEST_SEPARATOR = ","
        private const val GENERATION_SEPARATOR = "|"

        /** Stored in place of a value lost with its key: reads as a damaged one, without latching tamper. */
        private const val LOST = "lost with its key"
        private val processTamperLatch = java.util.concurrent.atomic.AtomicBoolean(false)

        /**
         * Serializes every manifest read-modify-write together with the value
         * write it records, across all store instances in the process: a lost
         * manifest update could otherwise record a removed key as still written
         * and raise a false tamper on its next read.
         */
        private val manifestLock = Any()

        /** A decoded manifest with the raw stored value it was decoded from, published as one value. */
        private class CachedManifest(val raw: String, val keys: Set<String>)

        /**
         * The manifest last read, by preferences file: the instance that stores the loss
         * of a key is often not the one that read it. Guarded by itself.
         */
        private val lastManifest = java.util.WeakHashMap<SharedPreferences, CachedManifest>()

        /**
         * The raw protected values a refused write of lost values left, by preferences
         * file: a change made to one before the write is tried again gets its own
         * response. Guarded by [manifestLock].
         */
        private val refusedLoss = java.util.WeakHashMap<SharedPreferences, Map<String, String>>()

        /**
         * Protected writes made while a key replacement switches keys, by preferences
         * file: the plaintext they stored (null for a removal) and the raw old-key value
         * they committed. [storeLostValues] stores them again under the new key instead
         * of losing them. Guarded by [manifestLock].
         */
        private val pendingWrites = java.util.WeakHashMap<SharedPreferences, MutableMap<String, PendingWrite>>()

        /** Key replacements between their start and their key switch. Guarded by [manifestLock]. */
        private var activeKeyReplacements = 0

        /** A protected write made during a key switch: [plain] null is a removal. */
        private class PendingWrite(val plain: String?, val raw: String?)

        /**
         * True when any previously integrity-protected value failed to verify/decrypt
         * across any store instance in the process. Consumed by the periodic audit;
         * consuming clears the flag atomically.
         */
        fun consumeProcessTamperFlag(): Boolean = processTamperLatch.getAndSet(false)

        /**
         * Latches the process-wide tamper flag, except inside [withoutTamperLatch]
         * on the same thread.
         */
        fun markTampered() {
            if (quietFailures.get() == true) return
            processTamperLatch.set(true)
        }

        private val quietFailures = ThreadLocal<Boolean>()

        /** Audit ticks in a row with a crypto-provider failure before the tamper response. */
        const val OPERATIONAL_FAILURE_TICKS = 3

        /** Failures met on this thread, also inside [withoutTamperLatch]; see [readNow]. */
        private val failuresOnThread = ThreadLocal.withInitial { 0L }

        /**
         * The result of [read], or null when the crypto provider failed on this
         * thread while it ran. A failed read is no value: what [read] returned
         * holds fallbacks then, so it is not stored, cached or decided on.
         */
        fun <T : Any> readNow(read: () -> T): T? {
            val before = failuresOnThread.get()
            val value = read()
            return value.takeIf { failuresOnThread.get() == before }
        }

        /** How often [replaceLostKeys] ran: a store drops the keys it cached before. */
        private val keyReplacements = java.util.concurrent.atomic.AtomicInteger(0)

        /** Set by a counted failure on this thread; per thread, so an audit tick counts only its own work. */
        private val operationalFailureSeen = ThreadLocal.withInitial { false }
        private val operationalFailureTicks = java.util.concurrent.atomic.AtomicInteger(0)
        private val operationalFailureCount = java.util.concurrent.atomic.AtomicLong(0)

        /**
         * Records that the crypto provider (the Android Keystore) failed. Such a
         * failure says nothing about the stored bytes, so it does not latch tamper
         * at once; [consumeOperationalFailureStreak] escalates one that persists.
         * Quiet inside [withoutTamperLatch], like [markTampered]; inside
         * [withoutOutageCount] it is recorded but does not count for the audit.
         */
        fun markOperationalFailure() {
            failuresOnThread.set(failuresOnThread.get()!! + 1)
            if (quietFailures.get() == true) return
            operationalFailureCount.incrementAndGet()
            if (uncountedFailures.get() != true) operationalFailureSeen.set(true)
        }

        /**
         * How many crypto-provider failures this process has recorded. A reader
         * compares it before and after a read to tell whether the read met one:
         * a value read then holds fallbacks and is not kept.
         */
        fun operationalFailures(): Long = operationalFailureCount.get()

        /** True while a crypto-provider failure on this thread is recorded and not yet counted by an audit tick. */
        fun isOperationalFailurePending(): Boolean = operationalFailureSeen.get()!!

        /** Called when an audit tick starts: a failure from before it does not count for it. */
        fun startAuditTick() = operationalFailureSeen.set(false)

        /**
         * Called once per audit tick, after its other work and on its thread: true
         * when that work met a crypto-provider failure in each of the last
         * [OPERATIONAL_FAILURE_TICKS] ticks, so a Keystore outage that lasts still
         * ends in the tamper response: every tick reads the wipe deadline, and the PIN
         * record when a PIN is set, through the Keystore and never from a cache. A tick
         * with no such failure resets the count; a failure outside a tick changes nothing.
         */
        fun consumeOperationalFailureStreak(): Boolean {
            val failed = isOperationalFailurePending()
            operationalFailureSeen.set(false)
            if (!failed) {
                operationalFailureTicks.set(0)
                return false
            }
            if (operationalFailureTicks.incrementAndGet() < OPERATIONAL_FAILURE_TICKS) return false
            operationalFailureTicks.set(0)
            return true
        }

        /**
         * Runs [block] without latching tamper for failures it raises on this
         * thread. Only for a one-time move of records from an earlier version:
         * a failed move is retried later, and a keystore or disk failure during
         * an upgrade must not start the tamper response.
         */
        fun <T> withoutTamperLatch(block: () -> T): T = raising(quietFailures, block)

        private val uncountedFailures = ThreadLocal<Boolean>()

        /**
         * Runs [block] without counting the failures it meets on this thread
         * toward [consumeOperationalFailureStreak]; tamper still latches and
         * [readNow] still sees them. For work whose repeats say nothing about how
         * long the Keystore fails: the PIN tries of the owner, and writes tried
         * again at every audit tick. The audit's own reads count a real outage.
         */
        fun <T> withoutOutageCount(block: () -> T): T = raising(uncountedFailures, block)

        private fun <T> raising(flag: ThreadLocal<Boolean>, block: () -> T): T {
            val previous = flag.get()
            flag.set(true)
            try {
                return block()
            } finally {
                flag.set(previous)
            }
        }
    }

    private val injectedCrypto: PrefsCrypto? = crypto

    // Cached lazily so that merely constructing a store never performs keystore
    // binder work; the first protected read/write pays that cost instead. A
    // successful construction is cached for the process, but a FAILED attempt is
    // not: the next access re-tries, so a transient keystore outage cannot
    // permanently freeze protected writes for the rest of the process.
    @Volatile
    private var fallbackCrypto: CachedCrypto? = null

    private class CachedCrypto(val crypto: PrefsCrypto, val replacements: Int)

    private val keystore: PrefsCrypto?
        get() = injectedCrypto ?: fallbackCryptoOrCreate()

    private fun fallbackCryptoOrCreate(): PrefsCrypto? {
        cachedFallback()?.let { return it }
        synchronized(this) {
            cachedFallback()?.let { return it }
            val replacements = keyReplacements.get()
            // With protected values stored the keys exist: one that is not found
            // was not read, or is lost, and is not created over.
            val created = cryptoFactory(if (holdsProtectedValues()) KeyCreation.NEVER else KeyCreation.MISSING)
            if (created != null) fallbackCrypto = CachedCrypto(created, replacements)
            return created
        }
    }

    private fun cachedFallback(): PrefsCrypto? =
        fallbackCrypto?.takeIf { it.replacements == keyReplacements.get() }?.crypto

    /** True when the file holds a protected value, or cannot be read. */
    private fun holdsProtectedValues(): Boolean = runCatching {
        prefs.all.values.any { it is String && it.startsWith(ENC_PREFIX) }
    }.getOrDefault(true)

    /**
     * The outcome of storing the values lost with a replaced key: [stored] when all of
     * it is stored; [changed] when a tampered value changed since a refused write of the
     * lost values, or while the rewrite ran, and gets a response of its own.
     */
    class LossWrite(val stored: Boolean, val changed: Boolean = false)

    /**
     * Creates the keys again that are gone or damaged, so protected values can be
     * stored again; the values kept under them then fail verification. Only for a
     * Keystore failure that lasted ([consumeOperationalFailureStreak]). A Keystore
     * that cannot create, read and use a spare key keeps its keys.
     *
     * When a key was replaced, every value lost with it is stored again under the
     * new one: as [known] holds it, else as [LOST]. So its reads start no further
     * response, and a later change of it does. The same write sets [unanswered], which
     * the caller keeps until the response to the loss was decided.
     *
     * The replacement and its proof run outside [manifestLock], so protected writes
     * and opening a repository do not wait for them. Only switching the stores to the
     * new keys holds the lock: a write that began with the old keys is stored before
     * that switch, or recorded in [pendingWrites] while the switch runs and stored
     * under the new key by [storeLostValues].
     */
    fun replaceLostKeys(known: () -> Map<String, String>, unanswered: String): Boolean =
        replaceLostKeysAndStore(known, unanswered).stored

    /** Like [replaceLostKeys], also reporting [LossWrite.changed]. */
    fun replaceLostKeysAndStore(known: () -> Map<String, String>, unanswered: String): LossWrite {
        if (injectedCrypto != null) return LossWrite(false)
        synchronized(manifestLock) { activeKeyReplacements++ }
        try {
            cryptoFactory(KeyCreation.REPLACE)
        } finally {
            synchronized(manifestLock) {
                keyReplacements.incrementAndGet()
                activeKeyReplacements--
                if (activeKeyReplacements == 0 && !KeystoreManager.keyReplaced.get()) {
                    pendingWrites.clear()
                }
            }
        }
        if (!isLossUnstored()) return LossWrite(false)
        return storeLostValues(known, unanswered to "true")
    }

    /** True from the replacement of a key until the values lost with it were stored again. */
    fun isLossUnstored(): Boolean = injectedCrypto == null && KeystoreManager.keyReplaced.get()

    /**
     * While the loss of a replaced key is not stored, a value that fails its check may be
     * lost with that key. That is no verdict on it, as when the Keystore failed: nothing is
     * stored from it or decided on it, and no tamper latches. A changed value is stored as
     * lost with the others, so the response to the loss answers it too.
     */
    private fun throwWhileLossUnstored(key: String) {
        if (!isLossUnstored()) return
        markOperationalFailure()
        throw CryptoUnavailableException("'$key' may be lost with a replaced key", null)
    }

    /**
     * Records a protected write made while a key replacement switches keys. Caller holds [manifestLock].
     * Its outcome is preserved under the new key by [storeLostValues].
     */
    private fun notePendingWritesLocked(entries: List<Pair<String, String>>, removals: Collection<String>) {
        if (activeKeyReplacements == 0) return
        val pending = pendingWrites.getOrPut(prefs) { HashMap() }
        for ((key, plain) in entries) {
            val raw = readStoredString(key) ?: continue
            pending[key] = PendingWrite(plain, raw)
        }
        for (key in removals) pending[key] = PendingWrite(null, null)
    }

    /** Forgets pending writes that a newer successful write replaced. Caller holds [manifestLock]. */
    private fun forgetPendingWritesLocked(keys: Collection<String>) {
        if (activeKeyReplacements != 0) return
        val pending = pendingWrites[prefs] ?: return
        keys.forEach { pending.remove(it) }
        if (pending.isEmpty()) pendingWrites.remove(prefs)
    }

    /**
     * Stores every value lost with a replaced key again, and [mark], in one write; see [replaceLostKeys].
     * The values are checked and encrypted outside [manifestLock]; only committing the values,
     * the manifest and the generation holds it. A tampered value changed since a refused write
     * of the lost values, or while this runs, is stored as [LOST] and gets a response of its
     * own; a valid write made while this runs is kept. A write made while the keys were
     * being switched ([pendingWrites]) is stored under the new key as written.
     */
    fun storeLostValues(known: () -> Map<String, String>, mark: Pair<String, String>): LossWrite =
        // Quiet: the manifest and the generation are lost too, and the mark stands for all of it.
        withoutTamperLatch { storeLostValuesQuiet(known, mark) }
            .also { if (it.changed) markTampered() }

    private fun storeLostValuesQuiet(known: () -> Map<String, String>, mark: Pair<String, String>): LossWrite {
        val epoch = keyReplacements.get()
        val snapshot: Map<String, String>
        val prior: Map<String, String>?
        val pending: Map<String, PendingWrite>
        synchronized(manifestLock) {
            snapshot = protectedValues().filterKeys { it != KEY_MANIFEST && it != KEY_GENERATION && it != mark.first }
            prior = refusedLoss[prefs]?.filterKeys { it != mark.first }
            pending = pendingWrites[prefs]
                ?.filterKeys { it != KEY_MANIFEST && it != KEY_GENERATION && it != mark.first }
                ?.toMap()
                .orEmpty()
        }
        val pendingRemovals = pending.filterValues { it.plain == null }.keys
        fun pendingPut(key: String, raw: String?): String? =
            pending[key]?.takeIf { it.plain != null && it.raw == raw }?.plain
        val verified = HashMap<String, String?>()
        for ((key, raw) in snapshot) {
            verified[key] = try {
                tryUnprotect(key, raw)
            } catch (e: CryptoUnavailableException) {
                return failedEarly(snapshot, prior, changed = false)
            }
        }
        var changed = false
        val deleted = mutableSetOf<String>()
        if (prior != null) {
            for (key in prior.keys + snapshot.keys) {
                if (key in pendingRemovals) continue
                val before = prior[key]
                val now = snapshot[key]
                if (before == now) continue
                if (now == null) deleted += key
                else if (pendingPut(key, now) == null && verified[key] == null) changed = true
            }
        }
        val values = known()
        val prepared = HashMap<String, String>()
        val toEncrypt = LinkedHashMap<String, String>()
        for ((key, raw) in snapshot) {
            if (key in pendingRemovals) continue
            val pendingPlain = pendingPut(key, raw)
            if (pendingPlain != null) {
                toEncrypt[key] = pendingPlain
            } else if (verified[key] == null) {
                toEncrypt[key] = values[key] ?: LOST
            }
        }
        for (key in deleted) {
            if (key !in pendingRemovals) toEncrypt[key] = LOST
        }
        for ((key, plain) in toEncrypt) {
            try {
                prepared[key] = protectString(key, plain)
            } catch (e: IllegalStateException) {
                return failedEarly(snapshot, prior, changed)
            }
        }
        return synchronized(manifestLock) {
            commitLostValues(epoch, snapshot, mark, prepared, changed, deleted)
        }
    }

    /** A failure before the commit was tried; the first or a reported one keeps the state it left. */
    private fun failedEarly(snapshot: Map<String, String>, prior: Map<String, String>?, changed: Boolean): LossWrite {
        if (changed || prior == null) synchronized(manifestLock) { refusedLoss[prefs] = snapshot }
        return LossWrite(false, changed)
    }

    /** What a value that differs from the snapshot or the refused state is: valid, or tampered and rewritten as [LOST]. */
    private class Triage(val tamper: Boolean, val blob: String?)

    /** Classifies a value changed while the loss write ran, or since its refused write. Caller holds [manifestLock]. */
    private fun triageChanged(key: String, now: String?, manifestKeys: Set<String>?): Triage {
        if (now == null) {
            // A key the manifest no longer lists was removed through the store; one still
            // listed was deleted outside it.
            return if (manifestKeys?.contains(key) == true) Triage(true, protectString(key, LOST)) else Triage(false, null)
        }
        if (tryUnprotect(key, now) != null) return Triage(false, null)
        return Triage(true, protectString(key, LOST))
    }

    /** Commits the lost values and [mark] under [manifestLock]; a tampered change gets a response. */
    private fun commitLostValues(
        epoch: Int,
        snapshot: Map<String, String>,
        mark: Pair<String, String>,
        prepared: Map<String, String>,
        initialChanged: Boolean,
        deleted: Set<String>
    ): LossWrite {
        if (keyReplacements.get() != epoch) {
            // Another replacement started: its own rewrite stores what is lost under the newer keys.
            refusedLoss.remove(prefs)
            return LossWrite(false, initialChanged)
        }
        val current = protectedValues().filterKeys { it != KEY_MANIFEST && it != KEY_GENERATION && it != mark.first }
        val manifestKeys = try {
            readManifestOrThrow(toWrite = true)
        } catch (e: CryptoUnavailableException) {
            return failedCommit(snapshot, initialChanged, keepPrior = true)
        }
        val pendingRemovals = pendingWrites[prefs]
            ?.filterKeys { it != KEY_MANIFEST && it != KEY_GENERATION && it != mark.first }
            ?.filterValues { it.plain == null }
            ?.keys
            .orEmpty()
        // The generation in the file is lost: the next one follows the one outside it, read again now.
        generationUnchecked = true
        var tampered = initialChanged
        val toPut = LinkedHashMap<String, String>()
        try {
            for (key in deleted) {
                if (key == mark.first || key in snapshot || key in current || key in pendingRemovals) continue
                if (manifestKeys?.contains(key) == true) {
                    tampered = true
                    toPut[key] = prepared[key] ?: protectString(key, LOST)
                }
            }
            for ((key, raw) in snapshot) {
                if (key == mark.first || key in pendingRemovals) continue
                val now = current[key]
                if (now == raw) {
                    prepared[key]?.let { toPut[key] = it }
                } else {
                    val triage = triageChanged(key, now, manifestKeys)
                    if (triage.tamper) tampered = true
                    triage.blob?.let { toPut[key] = it }
                }
            }
            for ((key, now) in current) {
                if (key == mark.first || key in snapshot || key in pendingRemovals) continue
                val triage = triageChanged(key, now, manifestKeys)
                if (triage.tamper) tampered = true
                triage.blob?.let { toPut[key] = it }
            }
            toPut[mark.first] = protectString(mark.first, mark.second)
        } catch (e: IllegalStateException) {
            return failedCommit(current, tampered, keepPrior = false)
        }
        val stored = writeProtectedLocked(
            toPut.map { (key, blob) -> key to blob },
            keyLost = true,
            remove = pendingRemovals
        )
        if (stored) {
            refusedLoss.remove(prefs)
            pendingWrites.remove(prefs)
            KeystoreManager.keyReplaced.set(false)
            return LossWrite(true, tampered)
        }
        refusedLoss[prefs] = protectedValues()
            .filterKeys { it != KEY_MANIFEST && it != KEY_GENERATION && it != mark.first }
        return LossWrite(false, tampered)
    }

    /** A failed commit attempt: records the values the attempt left, so a later change is told apart. */
    private fun failedCommit(current: Map<String, String>, changed: Boolean, keepPrior: Boolean): LossWrite {
        if (!keepPrior || refusedLoss[prefs] == null) refusedLoss[prefs] = current
        return LossWrite(false, changed)
    }

    /** Set once the outside-the-file marker is known to exist; it is never removed. */
    @Volatile
    private var anchorSeen = false

    @Volatile
    private var manifestCache: CachedManifest? = null

    /**
     * Notes the manifest [blob] that encodes [keys] as stored now, for the whole
     * process: the instance that stores the loss of a key is often not the one
     * that wrote the manifest last, and a manifest lost with a replaced key is
     * kept by [readManifestOrThrow] from what this process last knew. The
     * instance's own [manifestCache] is not noted here: it keeps serving reads
     * only what this instance verified by decoding, so a Keystore failure is
     * still met by the next read. Called only after the write that stores [blob]
     * was committed, under [manifestLock] like every write, so the last writer's
     * note is the newest.
     */
    private fun noteStoredManifest(blob: String, keys: Set<String>) {
        val cached = CachedManifest(blob, keys)
        synchronized(lastManifest) { lastManifest[prefs] = cached }
    }

    /**
     * True when a previously integrity-protected value failed to verify/decrypt.
     * Consumed by the periodic audit; consuming clears the flag across all repository instances.
     */
    fun consumeTamperFlag(): Boolean {
        // A generation check a Keystore failure interrupted runs again at each audit tick.
        if (generationUnchecked) synchronized(manifestLock) { if (generationUnchecked) checkGeneration() }
        return consumeProcessTamperFlag()
    }

    /** Coerces a raw prefs value (string or legacy primitive) to its string form. */
    fun rawToString(value: Any?): String? = when (value) {
        is String -> value
        is Int -> value.toString()
        is Long -> value.toString()
        is Float -> value.toString()
        is Double -> value.toString()
        is Boolean -> value.toString()
        else -> null
    }

    /**
     * Reads the raw stored value for a key without decrypting it. Coerces legacy
     * primitive-typed values (putInt/putBoolean from pre-encryption builds) to their
     * string form so the fingerprint comparison never throws and always stays stable.
     */
    fun readRawPref(key: String): String? {
        val value = try {
            prefs.all[key]
        } catch (e: Exception) {
            return null
        }
        return rawToString(value)
    }

    /**
     * Encrypts [value] and stamps it with a keyed-MAC bound to [key].
     * A blob protected for one key never verifies under another.
     *
     * Fails closed: when no crypto is available or the operation throws, the
     * value is NOT returned in plaintext — a [CryptoUnavailableException] is
     * thrown and the failure is recorded as operational
     * ([markOperationalFailure]): the audit escalates it once it persists.
     */
    fun protectString(key: String, value: String): String {
        val ks = keystore ?: run {
            markOperationalFailure()
            throw CryptoUnavailableException("no crypto available; refusing to persist '$key' in plaintext", null)
        }
        return try {
            val aad = key.toByteArray(Charsets.UTF_8)
            val (ciphertext, iv) = ks.encrypt(value.toByteArray(Charsets.UTF_8), aad)
            val mac = ks.hmac(aad + iv + ciphertext)
            ENC_PREFIX +
                Base64.getEncoder().encodeToString(iv) + ":" +
                Base64.getEncoder().encodeToString(ciphertext) + ":" +
                Base64.getEncoder().encodeToString(mac)
        } catch (e: Exception) {
            markOperationalFailure()
            throw CryptoUnavailableException("failed to protect value for key '$key'", e)
        }
    }

    fun unprotectString(key: String, stored: String, default: String): String = verified(key, stored) ?: default

    /**
     * [stored] verified and decrypted, or null: a value that fails verification
     * latches tamper, a crypto-provider failure is recorded as operational.
     */
    private fun verified(key: String, stored: String): String? = try {
        unprotectOrThrow(key, stored)
    } catch (e: CryptoUnavailableException) {
        null
    }

    /**
     * Runs [block] under the write lock every store write holds, so the stored
     * values, the manifest and the generation do not change while it runs.
     */
    fun <T> underWriteLock(block: () -> T): T = synchronized(manifestLock) { block() }

    /** The raw stored value for [key], without verifying it; null when absent. */
    fun rawStored(key: String): String? = readStoredString(key)

    /**
     * [stored] verified and decrypted, or null (tamper is latched) when it fails
     * verification, or was marked lost. A value that fails verification is read
     * again under the write lock: when a write replaced it, the bytes stored now
     * are verified instead, and tamper latches only when those fail or the same
     * failed bytes are still stored. A key a store write removed (no longer in
     * the manifest) is absent, not tampered; a value deleted outside the store
     * latches tamper. Null too, latching nothing, for a value lost with its key
     * ([replaceLostKeys]). Throws [CryptoUnavailableException] when the Keystore failed,
     * and while the loss of a replaced key is not stored ([throwWhileLossUnstored]).
     */
    fun unprotectOrThrow(key: String, stored: String): String? {
        val value = tryUnprotect(key, stored)
        if (value != null) return value.takeIf { it != LOST }
        return synchronized(manifestLock) {
            val current = readStoredString(key)
            when {
                current == null -> {
                    // While the loss of a replaced key is not stored, this is no
                    // verdict on the value, as before.
                    throwWhileLossUnstored(key)
                    // Removed through the store: its key left the manifest in the
                    // same write. A key the manifest still lists was deleted
                    // outside the store, and a blob passed with no manifest ever
                    // written was no stored value.
                    val manifest = readManifestOrThrow()
                    if (manifest != null && (key in manifest || readStoredString(KEY_MANIFEST) == null)) {
                        markTampered()
                    }
                    null
                }
                current == stored -> {
                    // The same bytes that failed are still stored.
                    throwWhileLossUnstored(key)
                    markTampered()
                    null
                }
                else -> {
                    // A write replaced the value since it was read: verify what
                    // is stored now.
                    val currentValue = tryUnprotect(key, current)
                    if (currentValue == null) {
                        throwWhileLossUnstored(key)
                        markTampered()
                    }
                    currentValue?.takeIf { it != LOST }
                }
            }
        }
    }

    /**
     * Reads a protected value that cannot be safely defaulted, returning null
     * when it is missing or cannot be verified/decrypted (tamper/corruption).
     * Callers use this to fail closed: an unreadable value is never silently
     * coerced into a "compliant" default. A crypto-provider failure also reads
     * as null but latches no tamper (see [readProtectedValue]).
     */
    fun readProtectedValueOrNull(key: String): String? = try {
        readProtectedValue(key)
    } catch (e: CryptoUnavailableException) {
        null
    }

    /**
     * Like [readProtectedValueOrNull], but a crypto-provider failure throws
     * [CryptoUnavailableException] (after it is recorded as operational), so a
     * caller can tell "the Keystore failed" from "the value is missing or
     * damaged" and does not keep a fail-closed value it read during an outage.
     */
    fun readProtectedValue(key: String): String? {
        val stored = readStoredString(key) ?: storedIfRecorded(key) ?: return null
        return unprotectOrThrow(key, stored)
    }

    /**
     * For a [key] just read as absent: null when the manifest does not list it,
     * and when it was deleted (tamper is latched). A write can store the value
     * between the two reads, so a listed key is looked up again under
     * [manifestLock], which every write holds: only one still listed and still
     * absent was deleted. An unreadable manifest already latched tamper, or
     * throws when the Keystore failed.
     */
    private fun storedIfRecorded(key: String): String? {
        if (readManifestOrThrow()?.contains(key) != true) return null
        return synchronized(manifestLock) {
            readStoredString(key) ?: run {
                if (readManifestOrThrow()?.contains(key) == true) markTampered()
                null
            }
        }
    }

    /**
     * The value of [stored], or null when the stored bytes fail verification
     * (malformed, not encrypted, MAC mismatch, or a GCM tag that fails under a
     * verified MAC: the key was replaced). Throws [CryptoUnavailableException],
     * after [markOperationalFailure], when the crypto provider itself failed:
     * that says nothing about the stored value.
     */
    private fun tryUnprotect(key: String, stored: String): String? {
        // A non-"enc:" value under a protected key is either a legacy plaintext
        // write or an attacker's plaintext; it carries no integrity or key
        // binding and cannot be distinguished from tampering, so it fails closed
        // exactly like a corrupt blob.
        if (!stored.startsWith(ENC_PREFIX)) return null
        val parts = stored.removePrefix(ENC_PREFIX).split(":")
        // The only supported format is the current enc:<iv>:<cipher>:<mac>.
        // Older two-part blobs (AES-GCM without the keyed-MAC or AAD
        // binding) are deliberately not readable: without the key binding
        // they cannot prove which pref key they belong to, so a ciphertext
        // swap could not be ruled out. They fail closed like any tamper.
        if (parts.size != ENCRYPTED_PARTS) return null
        val decoder = Base64.getDecoder()
        val iv = runCatching { decoder.decode(parts[0]) }.getOrNull() ?: return null
        val ciphertext = runCatching { decoder.decode(parts[1]) }.getOrNull() ?: return null
        val mac = runCatching { decoder.decode(parts[2]) }.getOrNull() ?: return null
        val aad = key.toByteArray(Charsets.UTF_8)
        val ks = keystore ?: run {
            markOperationalFailure()
            throw CryptoUnavailableException("no crypto available to read '$key'", null)
        }
        val computed = try {
            ks.hmac(aad + iv + ciphertext)
        } catch (e: Exception) {
            markOperationalFailure()
            throw CryptoUnavailableException("keystore failed to verify '$key'", e)
        }
        if (!MessageDigest.isEqual(computed, mac)) return null
        return try {
            String(ks.decrypt(ciphertext, iv, aad), Charsets.UTF_8)
        } catch (e: AEADBadTagException) {
            // The MAC verified, so the bytes are the ones written: only a
            // replaced encryption key fails the GCM tag.
            null
        } catch (e: Exception) {
            markOperationalFailure()
            throw CryptoUnavailableException("keystore failed to decrypt '$key'", e)
        }
    }

    fun protectedPutString(key: String, value: String): Boolean {
        return try {
            synchronized(manifestLock) {
                // Under the lock, so nothing encrypted with a key is stored after [replaceLostKeys] replaced it.
                val blob = protectString(key, value)
                val editor = prefs.edit().putString(key, blob)
                val changes = mutableMapOf<String, String?>(key to blob)
                val manifest = recordWritten(editor, listOf(key), changes)
                val generation = stampGeneration(editor, changes)
                // The write must be on disk before the markers held outside the
                // file move: a crash in between would otherwise read as deletion
                // (first manifest) or as an older copy of the file (generation).
                if (!editor.commit()) {
                    markOperationalFailure()
                    return false
                }
                if (activeKeyReplacements > 0) {
                    notePendingWritesLocked(listOf(key to value), emptyList())
                } else {
                    forgetPendingWritesLocked(listOf(key))
                }
                if (manifest?.first == true) anchor()
                manifest?.let { noteStoredManifest(it.blob, it.keys) }
                recordGeneration(generation)
            }
            true
        } catch (e: IllegalStateException) {
            // The value cannot be protected, so it is not persisted at all —
            // never in plaintext. The failure is recorded as operational
            // (protectString), and the caller sees false.
            markOperationalFailure()
            false
        }
    }

    /**
     * Encrypts and persists a batch of key/value pairs as a single atomic
     * SharedPreferences commit.
     *
     * Every value is protected (encrypt + keyed-MAC) before anything is
     * written; if any value cannot be protected the whole batch is refused and
     * nothing is persisted — never a torn, partially-encrypted state. The
     * commit is synchronous, so the returned Boolean is the real disk-write
     * success signal, unlike [protectedPutString] whose asynchronous apply()
     * cannot report disk failures. A refused or failed commit is recorded as an
     * operational failure ([markOperationalFailure]). [keyLost]: see [recordWritten].
     * A failed commit still changes the values in memory, where every reader of this
     * process finds them and the next write stores them; [undoRefused] puts the
     * earlier ones back, exactly as they were.
     */
    fun protectedPutAll(
        entries: List<Pair<String, String>>,
        keyLost: Boolean = false,
        undoRefused: Boolean = false,
        remove: Collection<String> = emptyList()
    ): Boolean {
        // Encrypted under the lock too, as in [protectedPutString].
        synchronized(manifestLock) {
            val protected = try {
                entries.map { (key, value) -> key to protectString(key, value) }
            } catch (e: IllegalStateException) {
                // protectString already recorded the failure; nothing was written.
                return false
            }
            val committed = writeProtectedLocked(protected, keyLost, undoRefused, remove)
            if (committed) {
                if (activeKeyReplacements > 0) {
                    notePendingWritesLocked(entries, remove)
                } else {
                    forgetPendingWritesLocked(entries.map { it.first } + remove)
                }
            }
            return committed
        }
    }

    /**
     * Commits already protected values with the manifest and generation that cover them.
     * The caller holds [manifestLock].
     */
    private fun writeProtectedLocked(
        protected: List<Pair<String, String>>,
        keyLost: Boolean = false,
        undoRefused: Boolean = false,
        remove: Collection<String> = emptyList()
    ): Boolean {
        val editor = prefs.edit()
        protected.forEach { (key, blob) -> editor.putString(key, blob) }
        remove.forEach { editor.remove(it) }
        var manifest: WrittenManifest? = null
        val generation = try {
            val changes = protected.toMap<String, String?>().toMutableMap()
            remove.forEach { changes[it] = null }
            manifest = recordWritten(editor, protected.map { it.first }, changes, keyLost, remove)
            stampGeneration(editor, changes)
        } catch (e: IllegalStateException) {
            return false
        }
        val before = (protected.map { it.first } + remove + KEY_MANIFEST + KEY_GENERATION).associateWith { readStoredString(it) }
        val committed = editor.commit()
        if (!committed) markOperationalFailure()
        if (!committed && undoRefused) {
            prefs.edit().also { undo -> before.forEach { (key, stored) -> undo.putString(key, stored) } }.commit()
        }
        if (committed && manifest?.first == true) anchor()
        if (committed) {
            recordGeneration(generation)
            manifest?.let { noteStoredManifest(it.blob, it.keys) }
        }
        return committed
    }

    fun protectedGetString(key: String, default: String): String = readProtectedValueOrNull(key) ?: default

    fun protectedPutInt(key: String, value: Int): Boolean = protectedPutString(key, value.toString())

    fun protectedGetInt(key: String, default: Int): Int =
        protectedGetString(key, default.toString()).toIntOrNull() ?: default

    fun protectedPutBoolean(key: String, value: Boolean): Boolean = protectedPutString(key, value.toString())

    fun protectedGetBoolean(key: String, default: Boolean): Boolean =
        protectedGetString(key, default.toString()).toBooleanStrictOrNull() ?: default

    /**
     * Removes persisted keys entirely, in one write. Used to clear optional
     * protected state (e.g. the acknowledged-pending-alarm marker) rather than
     * leaving a value behind. The keys leave the manifest in the same write, so
     * their absence is not read as deletion. When the manifest cannot be
     * rewritten the values are kept (the failure is already recorded by
     * [protectString]). Keys that are neither stored nor recorded cost no write.
     */
    fun removeProtected(vararg keys: String) {
        synchronized(manifestLock) {
            val replacing = activeKeyReplacements > 0
            if (replacing) notePendingWritesLocked(emptyList(), keys.toList())
            // A manifest the Keystore cannot read now is not rewritten: the values stay.
            val manifest = try {
                readManifestOrThrow(toWrite = true)
            } catch (e: CryptoUnavailableException) {
                return
            }
            val present = keys.filter { prefs.contains(it) || manifest?.contains(it) == true }
            if (present.isEmpty()) {
                if (!replacing) forgetPendingWritesLocked(keys.toList())
                return
            }
            val editor = prefs.edit()
            val changes = mutableMapOf<String, String?>()
            present.forEach {
                editor.remove(it)
                changes[it] = null
            }
            var manifestWrite: Pair<String, Set<String>>? = null
            val generation = try {
                if (manifest != null && present.any { it in manifest }) {
                    val updated = manifest - present.toSet()
                    val blob = protectString(KEY_MANIFEST, encodeManifest(updated))
                    editor.putString(KEY_MANIFEST, blob)
                    changes[KEY_MANIFEST] = blob
                    manifestWrite = blob to updated
                }
                stampGeneration(editor, changes)
            } catch (e: IllegalStateException) {
                return
            }
            if (editor.commit()) {
                if (!replacing) forgetPendingWritesLocked(keys.toList())
                recordGeneration(generation)
                manifestWrite?.let { (blob, keys) -> noteStoredManifest(blob, keys) }
            }
        }
    }

    /**
     * True when the readable manifest lists [key]. Unlike [wasWritten], false
     * when the manifest cannot be read: for state whose presence alone starts an
     * irreversible action.
     */
    fun isRecorded(key: String): Boolean = readManifest()?.contains(key) == true

    /**
     * True when [key] was written through this store and not removed through it
     * since, so its absence means it was deleted outside the app. Also true for
     * every key when the manifest itself is missing (after the marker was set)
     * or unreadable: the store can no longer tell which keys existed, so it
     * fails closed. Reading a missing or unreadable manifest latches the tamper
     * flag.
     */
    fun wasWritten(key: String): Boolean {
        val manifest = readManifest() ?: return true
        return key in manifest
    }

    /**
     * Like [wasWritten], but throws [CryptoUnavailableException] when the Keystore
     * failed, also when only the marker that tells a deleted file from a fresh
     * install could not be read.
     */
    fun wasWrittenOrThrow(key: String): Boolean {
        val manifest = readManifestOrThrow() ?: return true
        return key in manifest
    }

    /**
     * The decoded manifest: empty before the first protected write, null when it
     * should exist but is missing or unreadable (tamper is latched, unless the
     * crypto provider failed: then the failure is recorded as operational).
     */
    private fun readManifest(): Set<String>? = try {
        readManifestOrThrow()
    } catch (e: CryptoUnavailableException) {
        null
    }

    /**
     * Like [readManifest], but throws [CryptoUnavailableException] when the
     * Keystore failed, so a write never rebuilds or rewrites a manifest it could
     * not read. Also when only the marker could not be read: a missing manifest
     * can then be a deleted one. A manifest lost with a replaced key throws too
     * ([throwWhileLossUnstored]), except [toWrite]: a write goes on with the one this
     * process last read, so a value deleted before the loss stays deleted, or makes it again.
     * A manifest that fails verification is read again under the write lock:
     * tamper latches only while the same failed bytes are still stored or none
     * is, and a manifest a write replaced is verified as stored now. While a
     * replaced key's loss is not stored, the base behavior stays: the manifest
     * reads as lost, not as tampered.
     */
    private fun readManifestOrThrow(toWrite: Boolean = false): Set<String>? {
        var raw = readStoredString(KEY_MANIFEST)
        if (raw == null) {
            val anchored = readNow { isAnchored() }
                ?: throw CryptoUnavailableException("the state marker could not be read", null)
            if (!anchored) return emptySet()
            // The first write stores the manifest before it sets the marker, so a
            // manifest written since the read above is found now.
            raw = readStoredString(KEY_MANIFEST) ?: synchronized(manifestLock) {
                // A write can store the manifest between the reads above and the
                // latch: only a manifest still absent under the write lock is deleted.
                readStoredString(KEY_MANIFEST) ?: run {
                    markTampered()
                    return null
                }
            }
        }
        manifestCache?.let { if (it.raw == raw) return it.keys }
        val decoded = tryUnprotect(KEY_MANIFEST, raw)
        if (decoded != null) {
            val keys = decoded.split(MANIFEST_SEPARATOR).filter { it.isNotEmpty() }.toSet()
            val cached = CachedManifest(raw, keys)
            manifestCache = cached
            synchronized(lastManifest) { lastManifest[prefs] = cached }
            return keys
        }
        // A write may have replaced the manifest since it was read: verify what
        // is stored now under the write lock.
        return synchronized(manifestLock) {
            val current = readStoredString(KEY_MANIFEST)
            if (current == null) {
                // A loss not stored yet stays no verdict, as before; otherwise the
                // manifest is gone now: it was deleted.
                if (isLossUnstored()) return manifestLost(raw, toWrite)
                markTampered()
                return null
            }
            if (current == raw || isLossUnstored()) {
                manifestLost(raw, toWrite)
            } else {
                val currentDecoded = tryUnprotect(KEY_MANIFEST, current)
                if (currentDecoded == null) {
                    manifestLost(current, toWrite)
                } else {
                    val keys = currentDecoded.split(MANIFEST_SEPARATOR).filter { it.isNotEmpty() }.toSet()
                    val cached = CachedManifest(current, keys)
                    manifestCache = cached
                    synchronized(lastManifest) { lastManifest[prefs] = cached }
                    keys
                }
            }
        }
    }

    /**
     * A manifest whose bytes fail verification: throws while a replaced key's
     * loss is not stored (unless [toWrite], which goes on with the manifest this
     * process last read, if it is [raw]), and latches tamper otherwise.
     */
    private fun manifestLost(raw: String, toWrite: Boolean): Set<String>? {
        if (!toWrite) throwWhileLossUnstored(KEY_MANIFEST)
        val known = synchronized(lastManifest) { lastManifest[prefs] }
        if (isLossUnstored() && known?.raw == raw) return known.keys
        markTampered()
        return null
    }

    /**
     * Adds [keys] to the manifest in [editor]. When no readable manifest exists
     * it is rebuilt from the protected values present now, so an install that
     * predates the manifest records its existing state on its first write.
     * Returns what this write records of the manifest, null when the stored one
     * already lists [keys] and no manifest is written. Throws
     * [IllegalStateException] when the manifest cannot be protected.
     *
     * [keyLost]: the stored manifest is lost with its key, so it is written again also
     * when it lists [keys].
     */
    private fun recordWritten(
        editor: SharedPreferences.Editor,
        keys: Collection<String>,
        changes: MutableMap<String, String?>,
        keyLost: Boolean = false,
        removed: Collection<String> = emptyList()
    ): WrittenManifest? {
        val absent = readStoredString(KEY_MANIFEST) == null
        val current = readManifestOrThrow(toWrite = true)
        val firstManifest = absent && current != null
        val removedSet = removed.toSet()
        if (!keyLost && !absent && current != null && current.containsAll(keys) && removedSet.none { it in current }) return null
        val base = if (absent || current == null) presentProtectedKeys() - removedSet else current
        val updated = (base + keys) - removedSet
        val blob = protectString(KEY_MANIFEST, encodeManifest(updated))
        editor.putString(KEY_MANIFEST, blob)
        changes[KEY_MANIFEST] = blob
        return WrittenManifest(firstManifest, blob, updated)
    }

    /** A manifest this store put in an [editor], with the keys it lists and whether it is the first. */
    private class WrittenManifest(val first: Boolean, val blob: String, val keys: Set<String>)

    private fun presentProtectedKeys(): Set<String> {
        val all = try {
            prefs.all
        } catch (e: Exception) {
            emptyMap<String, Any?>()
        }
        return all.filter { (key, value) ->
            key != KEY_MANIFEST && key != KEY_GENERATION && value is String && value.startsWith(ENC_PREFIX)
        }.keys
    }

    /**
     * True when no protected value was ever stored: none in the file, no manifest
     * and no marker outside it. False while that marker cannot be read.
     */
    fun isUnused(): Boolean =
        readStoredString(KEY_MANIFEST) == null && presentProtectedKeys().isEmpty() && readNow { isAnchored() } == false

    private fun encodeManifest(keys: Set<String>): String = keys.sorted().joinToString(MANIFEST_SEPARATOR)

    /**
     * Run when a repository opens the store. An install from before the
     * manifest gets one now, recording the protected values present, so a key
     * deleted before the next write is still detected. A marker that could not
     * be set when the manifest was first written is retried here (after a
     * commit puts the manifest on disk), so one keystore failure does not leave
     * a deleted file undetected for good. A missing manifest once the marker
     * exists is deletion and is left for the reads to report.
     */
    fun ensureManifest() {
        synchronized(manifestLock) {
            checkGeneration()
            if (readStoredString(KEY_MANIFEST) != null) {
                if (readNow { isAnchored() } == false && prefs.edit().commit()) anchor()
                return
            }
            val present = presentProtectedKeys()
            // A marker that cannot be read now may exist: the manifest is not rebuilt.
            if (present.isEmpty() || readNow { isAnchored() } != false) return
            val blob = try {
                protectString(KEY_MANIFEST, encodeManifest(present))
            } catch (e: IllegalStateException) {
                return
            }
            if (prefs.edit().putString(KEY_MANIFEST, blob).commit()) {
                noteStoredManifest(blob, present)
                anchor()
            }
        }
    }

    // --- Write generation (older-copy detection) ---

    /** The generation held outside the file when this store was opened. */
    @Volatile
    private var outsideGenerationAtOpen = 0L

    /**
     * True while the generation check could not run because the Keystore
     * failed. It runs again before the next write and at each audit tick: a
     * write before it would seal an older copy of the file as the current one.
     */
    @Volatile
    private var generationUnchecked = false

    /**
     * Compares the file's write generation and content digest with the
     * generation held outside the file. Each protected write raises both, the
     * outside one only after the file is on disk, so the file can be ahead (a
     * crash or keystore failure in between) but never behind. A file behind the
     * outside record, one missing its generation once a generation was
     * recorded, or one whose protected values differ from those sealed with the
     * generation, is an older or mixed copy of the file: the tamper flag is
     * latched. A good file that is ahead has its generation recorded now, so the
     * previous copy cannot be put back, but only once it is on disk: after a
     * refused write only this process sees it ahead, and a restart finds the file
     * from before. Installs from before the generation have neither record and are
     * not judged.
     */
    private fun checkGeneration() {
        generationUnchecked = true
        val ks = keystore ?: return
        val outside = runCatching { ks.stateGeneration() }.getOrElse { return }
        if (outside != null) outsideGenerationAtOpen = outside
        if (readStoredString(KEY_GENERATION) == null) {
            generationUnchecked = false
            if (outside != null) markTampered()
            return
        }
        // A Keystore failure is recorded as operational; the check runs again
        // before the next write and at the next audit tick.
        val record = try {
            readGenerationRecord()
        } catch (e: CryptoUnavailableException) {
            return
        }
        generationUnchecked = false
        val inFile = record?.first
        if (inFile == null || inFile < (outside ?: 0L) || record.second != digestOf(protectedValues())) {
            markTampered()
        } else if (inFile > (outside ?: 0L) && prefs.edit().commit()) {
            recordGeneration(inFile)
        }
    }

    /**
     * The sealed generation and content digest, or null when absent or
     * unreadable. A record that fails verification is read again under the write
     * lock and the bytes now stored are verified when a write replaced it; null
     * when those fail too, or while a replaced key's loss is not stored. Throws
     * [CryptoUnavailableException] when the Keystore failed.
     */
    private fun readGenerationRecord(): Pair<Long, String>? {
        val raw = readStoredString(KEY_GENERATION) ?: return null
        val decoded = tryUnprotect(KEY_GENERATION, raw)
        if (decoded != null) return parseGeneration(decoded)
        return synchronized(manifestLock) {
            val current = readStoredString(KEY_GENERATION)
            if (current == null || current == raw || isLossUnstored()) null
            else parseGeneration(tryUnprotect(KEY_GENERATION, current))
        }
    }

    /** The generation and content digest sealed in [decoded], or null when it is malformed. */
    private fun parseGeneration(decoded: String?): Pair<Long, String>? {
        val parts = decoded?.split(GENERATION_SEPARATOR) ?: return null
        val generation = parts.first().toLongOrNull() ?: return null
        return generation to parts.getOrElse(1) { "" }
    }

    /** Every protected value in the file, the generation record itself excluded. */
    private fun protectedValues(): Map<String, String> {
        val all = try {
            prefs.all
        } catch (e: Exception) {
            emptyMap<String, Any?>()
        }
        return all.mapNotNull { (key, value) ->
            (value as? String)?.takeIf { key != KEY_GENERATION && it.startsWith(ENC_PREFIX) }?.let { key to it }
        }.toMap()
    }

    private fun digestOf(values: Map<String, String>): String {
        val digest = MessageDigest.getInstance("SHA-256")
        values.toSortedMap().forEach { (key, value) ->
            digest.update("$key=$value\n".toByteArray(Charsets.UTF_8))
        }
        return Base64.getEncoder().encodeToString(digest.digest())
    }

    /**
     * Puts the next generation, sealed with the digest of the protected values
     * as they will be after [changes] (a null value is a removal), in [editor]
     * and returns it. Throws [IllegalStateException] when it cannot be
     * protected.
     */
    private fun stampGeneration(editor: SharedPreferences.Editor, changes: Map<String, String?>): Long {
        if (generationUnchecked) {
            checkGeneration()
            if (generationUnchecked) {
                markOperationalFailure()
                throw CryptoUnavailableException("the file generation could not be checked", null)
            }
        }
        val next = maxOf(readGenerationRecord()?.first ?: 0L, outsideGenerationAtOpen) + 1
        val after = protectedValues().toMutableMap()
        changes.forEach { (key, value) -> if (value == null) after.remove(key) else after[key] = value }
        val record = next.toString() + GENERATION_SEPARATOR + digestOf(after)
        editor.putString(KEY_GENERATION, protectString(KEY_GENERATION, record))
        return next
    }

    private fun recordGeneration(generation: Long) {
        runCatching { keystore?.recordStateGeneration(generation) }
            .onSuccess { outsideGenerationAtOpen = maxOf(outsideGenerationAtOpen, generation) }
    }

    /**
     * The live-armed marker held outside the preferences file
     * ([PrefsCrypto.isLiveArmed]). A failed read, or no keystore, reads as false
     * and is recorded as operational, so [readNow] tells it from a missing marker
     * and no config is kept from it.
     */
    fun isLiveArmed(): Boolean = markerOrFalse { it.isLiveArmed() }

    private fun markerOrFalse(read: (PrefsCrypto) -> Boolean): Boolean = try {
        read(checkNotNull(keystore) { "no crypto available" })
    } catch (e: Exception) {
        markOperationalFailure()
        false
    }

    /** Sets or clears the live-armed marker; returns false when that failed. */
    fun recordLiveArmed(live: Boolean): Boolean = runCatching { keystore?.recordLiveArmed(live) != null }.getOrDefault(false)

    /**
     * The countdown deadline held outside the file ([PrefsCrypto.wipeDeadline]),
     * null when none; a failure, recorded as operational, when it could not be read.
     */
    fun wipeDeadline(): Result<Long?> =
        runCatching { checkNotNull(keystore) { "no crypto available" }.wipeDeadline() }.onFailure { markOperationalFailure() }

    /** Records or (0) removes that deadline; returns false when that failed. */
    fun recordWipeDeadline(deadline: Long): Boolean =
        runCatching { keystore?.recordWipeDeadline(deadline) != null }.getOrDefault(false)

    /** The clock floor held outside the file ([PrefsCrypto.clockFloor]), null when none; a failure when it could not be read. */
    fun clockFloor(): Result<Long?> = runCatching { checkNotNull(keystore) { "no crypto available" }.clockFloor() }

    /** Raises that floor; returns false when that failed. */
    fun recordClockFloor(floor: Long): Boolean =
        runCatching { keystore?.recordClockFloor(floor) != null }.getOrDefault(false)

    /** The clock anchor the file refused ([PrefsCrypto.refusedClockAnchor]), null when none; a failure when it could not be read. */
    fun refusedClockAnchor(): Result<ClockAnchor?> =
        runCatching { checkNotNull(keystore) { "no crypto available" }.refusedClockAnchor() }

    /** Records that anchor; returns false when that failed. */
    fun recordRefusedClockAnchor(anchor: ClockAnchor): Boolean =
        runCatching { keystore?.recordRefusedClockAnchor(anchor) != null }.getOrDefault(false)

    /**
     * Keyed MAC of [data] under the store's keystore MAC key, or null when no
     * keystore can be reached or it failed.
     */
    fun macOrNull(data: ByteArray): ByteArray? = runCatching { keystore?.hmac(data) }.getOrNull()

    private fun isAnchored(): Boolean {
        if (anchorSeen) return true
        val anchored = markerOrFalse { it.isStateAnchored() }
        if (anchored) anchorSeen = true
        return anchored
    }

    private fun anchor() {
        if (runCatching { keystore?.anchorState() }.isSuccess && isAnchored()) anchorSeen = true
    }

    private fun readStoredString(key: String): String? {
        return try {
            prefs.getString(key, null)
        } catch (e: ClassCastException) {
            // Legacy installs stored this key with putInt/putBoolean before the
            // encryption migration; getString would throw, so coerce the old
            // typed value to its string form instead of crashing.
            when (val legacy = prefs.all[key]) {
                is Int -> legacy.toString()
                is Long -> legacy.toString()
                is Float -> legacy.toString()
                is Double -> legacy.toString()
                is Boolean -> legacy.toString()
                else -> null
            }
        }
    }
}
