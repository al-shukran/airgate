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
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.crypto.PrefsCrypto
import java.security.MessageDigest
import java.util.Base64

/**
 * [PrefsCrypto]-backed typed access to SharedPreferences that never degrades to
 * plaintext. The AndroidKeyStore-backed implementation is the default; pure-JVM
 * tests inject a [PrefsCrypto] so the encrypted path runs without the keystore.
 * If no crypto is available at all (keystore init failure) or an encryption
 * operation throws, protected writes are refused and the failure is latched as
 * a consumable tamper flag — a security-sensitive value is never persisted in
 * the clear. [protectedPutAll] additionally batches a set of values into one
 * atomic synchronous SharedPreferences commit, so a refusal or disk failure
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
 * write also stores a write generation in the file and then raises a generation
 * held outside it ([PrefsCrypto.recordStateGeneration]); a file whose
 * generation is lower than the outside one latches the tamper flag when a store
 * is opened.
 */
internal class ProtectedPrefsStore(
    private val prefs: SharedPreferences,
    crypto: PrefsCrypto? = null,
    private val cryptoFactory: () -> PrefsCrypto? = { runCatching { KeystoreManager() }.getOrNull() }
) {
    companion object {
        private const val ENC_PREFIX = "enc:"
        private const val ENCRYPTED_PARTS = 3
        private const val KEY_MANIFEST = "protected_key_manifest"
        private const val KEY_GENERATION = "protected_state_generation"
        private const val MANIFEST_SEPARATOR = ","
        private val processTamperLatch = java.util.concurrent.atomic.AtomicBoolean(false)

        /**
         * Serializes every manifest read-modify-write together with the value
         * write it records, across all store instances in the process: a lost
         * manifest update could otherwise record a removed key as still written
         * and raise a false tamper on its next read.
         */
        private val manifestLock = Any()


        /**
         * True when any previously integrity-protected value failed to verify/decrypt
         * across any store instance in the process. Consumed by the periodic audit;
         * consuming clears the flag atomically.
         */
        fun consumeProcessTamperFlag(): Boolean = processTamperLatch.getAndSet(false)

        /**
         * Latches the process-wide tamper flag.
         */
        fun markTampered() {
            processTamperLatch.set(true)
        }
    }

    private val injectedCrypto: PrefsCrypto? = crypto

    // Cached lazily so that merely constructing a store never performs keystore
    // binder work; the first protected read/write pays that cost instead. A
    // successful construction is cached for the process, but a FAILED attempt is
    // not: the next access re-tries, so a transient keystore outage cannot
    // permanently freeze protected writes for the rest of the process.
    @Volatile
    private var fallbackCrypto: PrefsCrypto? = null

    private val keystore: PrefsCrypto?
        get() = injectedCrypto ?: fallbackCryptoOrCreate()

    private fun fallbackCryptoOrCreate(): PrefsCrypto? {
        fallbackCrypto?.let { return it }
        synchronized(this) {
            fallbackCrypto?.let { return it }
            val created = cryptoFactory()
            if (created != null) fallbackCrypto = created
            return created
        }
    }

    @Volatile
    private var manifestRawCache: String? = null

    /** Set once the outside-the-file marker is known to exist; it is never removed. */
    @Volatile
    private var anchorSeen = false

    @Volatile
    private var manifestCache: Set<String>? = null

    /**
     * True when a previously integrity-protected value failed to verify/decrypt.
     * Consumed by the periodic audit; consuming clears the flag across all repository instances.
     */
    fun consumeTamperFlag(): Boolean = consumeProcessTamperFlag()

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
     * value is NOT returned in plaintext — an [IllegalStateException] is thrown
     * and the tamper flag is latched so the failure surfaces to the audit.
     */
    fun protectString(key: String, value: String): String {
        val ks = keystore
        if (ks == null) {
            markTampered()
            throw IllegalStateException("no crypto available; refusing to persist '$key' in plaintext")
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
            markTampered()
            throw IllegalStateException("failed to protect value for key '$key'", e)
        }
    }

    fun unprotectString(key: String, stored: String, default: String): String {
        return tryUnprotect(key, stored) ?: run {
            markTampered()
            default
        }
    }

    /**
     * Reads a protected value that cannot be safely defaulted, returning null
     * when it is missing or cannot be verified/decrypted (tamper/corruption).
     * Callers use this to fail closed: an unreadable value is never silently
     * coerced into a "compliant" default.
     */
    fun readProtectedValueOrNull(key: String): String? {
        val stored = readStoredString(key) ?: run {
            if (wasWritten(key)) markTampered()
            return null
        }
        return tryUnprotect(key, stored) ?: run {
            markTampered()
            null
        }
    }

    private fun tryUnprotect(key: String, stored: String): String? {
        // A non-"enc:" value under a protected key is either a legacy plaintext
        // write or an attacker's plaintext; it carries no integrity or key
        // binding and cannot be distinguished from tampering, so it fails closed
        // exactly like a corrupt blob.
        if (!stored.startsWith(ENC_PREFIX)) return null
        val ks = keystore
        if (ks == null) return null
        return runCatching {
            val parts = stored.removePrefix(ENC_PREFIX).split(":")
            if (parts.size != ENCRYPTED_PARTS) {
                // The only supported format is the current enc:<iv>:<cipher>:<mac>.
                // Older two-part blobs (AES-GCM without the keyed-MAC or AAD
                // binding) are deliberately not readable: without the key binding
                // they cannot prove which pref key they belong to, so a ciphertext
                // swap could not be ruled out. They fail closed like any tamper.
                throw IllegalStateException("malformed protected value")
            }
            val iv = Base64.getDecoder().decode(parts[0])
            val ciphertext = Base64.getDecoder().decode(parts[1])
            val mac = Base64.getDecoder().decode(parts[2])
            val aad = key.toByteArray(Charsets.UTF_8)
            val computed = ks.hmac(aad + iv + ciphertext)
            if (!MessageDigest.isEqual(computed, mac)) {
                throw IllegalStateException("integrity check failed")
            }
            String(ks.decrypt(ciphertext, iv, aad), Charsets.UTF_8)
        }.getOrNull()
    }

    fun protectedPutString(key: String, value: String): Boolean {
        return try {
            val blob = protectString(key, value)
            synchronized(manifestLock) {
                val editor = prefs.edit().putString(key, blob)
                val firstManifest = recordWritten(editor, listOf(key))
                val generation = stampGeneration(editor)
                // The write must be on disk before the markers held outside the
                // file move: a crash in between would otherwise read as deletion
                // (first manifest) or as an older copy of the file (generation).
                if (!editor.commit()) {
                    if (firstManifest) markTampered()
                    return false
                }
                if (firstManifest) anchor()
                recordGeneration(generation)
            }
            true
        } catch (e: IllegalStateException) {
            // The value cannot be protected, so it is not persisted at all —
            // never in plaintext. The latched tamper flag surfaces the failure
            // to the periodic audit instead of leaving a silent downgrade.
            markTampered()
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
     * cannot report disk failures. A refused or failed commit latches the
     * tamper flag so the failure reaches the periodic audit.
     */
    fun protectedPutAll(entries: List<Pair<String, String>>): Boolean {
        val protected = try {
            entries.map { (key, value) -> key to protectString(key, value) }
        } catch (e: IllegalStateException) {
            // protectString already latched the tamper flag; nothing was written.
            return false
        }
        synchronized(manifestLock) {
            val editor = prefs.edit()
            protected.forEach { (key, blob) -> editor.putString(key, blob) }
            val (created, generation) = try {
                recordWritten(editor, protected.map { it.first }) to stampGeneration(editor)
            } catch (e: IllegalStateException) {
                return false
            }
            val committed = editor.commit()
            if (!committed) markTampered()
            if (committed && created) anchor()
            if (committed) recordGeneration(generation)
            return committed
        }
    }

    fun protectedGetString(key: String, default: String): String {
        val stored = readStoredString(key) ?: run {
            if (wasWritten(key)) markTampered()
            return default
        }
        return unprotectString(key, stored, default)
    }

    fun protectedPutInt(key: String, value: Int): Boolean = protectedPutString(key, value.toString())

    fun protectedGetInt(key: String, default: Int): Int =
        protectedGetString(key, default.toString()).toIntOrNull() ?: default

    fun protectedPutBoolean(key: String, value: Boolean): Boolean = protectedPutString(key, value.toString())

    fun protectedGetBoolean(key: String, default: Boolean): Boolean =
        protectedGetString(key, default.toString()).toBooleanStrictOrNull() ?: default

    /**
     * Removes a persisted key entirely. Used to clear optional protected state
     * (e.g. the acknowledged-pending-alarm marker) rather than leaving a value
     * behind. The key leaves the manifest in the same write, so its absence is
     * not read as deletion. When the manifest cannot be rewritten the value is
     * kept (the failure is already latched as tamper by [protectString]).
     */
    fun removeProtected(key: String) {
        synchronized(manifestLock) {
            val manifest = readManifest()
            val editor = prefs.edit().remove(key)
            val generation = try {
                if (manifest != null && key in manifest) {
                    editor.putString(KEY_MANIFEST, protectString(KEY_MANIFEST, encodeManifest(manifest - key)))
                }
                stampGeneration(editor)
            } catch (e: IllegalStateException) {
                return
            }
            if (editor.commit()) recordGeneration(generation)
        }
    }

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
     * The decoded manifest: empty before the first protected write, null when it
     * should exist but is missing or unreadable (tamper is latched).
     */
    private fun readManifest(): Set<String>? {
        val raw = readStoredString(KEY_MANIFEST)
        if (raw == null) {
            if (isAnchored()) {
                markTampered()
                return null
            }
            return emptySet()
        }
        if (raw == manifestRawCache) manifestCache?.let { return it }
        val decoded = tryUnprotect(KEY_MANIFEST, raw) ?: run {
            markTampered()
            return null
        }
        val keys = decoded.split(MANIFEST_SEPARATOR).filter { it.isNotEmpty() }.toSet()
        manifestCache = keys
        manifestRawCache = raw
        return keys
    }

    /**
     * Adds [keys] to the manifest in [editor]. When no readable manifest exists
     * it is rebuilt from the protected values present now, so an install that
     * predates the manifest records its existing state on its first write.
     * Returns true when this write creates the first manifest (the marker is
     * not set yet). Throws [IllegalStateException] when the manifest cannot be
     * protected.
     */
    private fun recordWritten(editor: SharedPreferences.Editor, keys: Collection<String>): Boolean {
        val absent = readStoredString(KEY_MANIFEST) == null
        val firstManifest = absent && !isAnchored()
        val current = readManifest()
        if (!absent && current != null && current.containsAll(keys)) return false
        val updated = (if (absent || current == null) presentProtectedKeys() else current) + keys
        editor.putString(KEY_MANIFEST, protectString(KEY_MANIFEST, encodeManifest(updated)))
        return firstManifest
    }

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
                if (!isAnchored() && prefs.edit().commit()) anchor()
                return
            }
            val present = presentProtectedKeys()
            if (present.isEmpty() || isAnchored()) return
            val blob = try {
                protectString(KEY_MANIFEST, encodeManifest(present))
            } catch (e: IllegalStateException) {
                return
            }
            if (prefs.edit().putString(KEY_MANIFEST, blob).commit()) anchor()
        }
    }

    // --- Write generation (older-copy detection) ---

    /** The generation held outside the file when this store was opened. */
    @Volatile
    private var outsideGenerationAtOpen = 0L

    /**
     * Compares the file's write generation with the one held outside the file.
     * Each protected write raises both, the outside one only after the file is
     * on disk, so the file can be ahead (a crash in between) but never behind.
     * A file behind the outside record, or one missing its generation once a
     * generation was recorded, is an older copy of the file put back: the tamper
     * flag is latched. Installs from before the generation have no outside
     * record and are not judged.
     */
    private fun checkGeneration() {
        val outside = runCatching { keystore?.stateGeneration() }.getOrNull() ?: return
        outsideGenerationAtOpen = outside
        val inFile = readFileGeneration()
        if (inFile == null || inFile < outside) markTampered()
    }

    private fun readFileGeneration(): Long? =
        readStoredString(KEY_GENERATION)?.let { tryUnprotect(KEY_GENERATION, it) }?.toLongOrNull()

    /**
     * Puts the next generation in [editor] and returns it. Throws
     * [IllegalStateException] when the value cannot be protected.
     */
    private fun stampGeneration(editor: SharedPreferences.Editor): Long {
        val next = maxOf(readFileGeneration() ?: 0L, outsideGenerationAtOpen) + 1
        editor.putString(KEY_GENERATION, protectString(KEY_GENERATION, next.toString()))
        return next
    }

    private fun recordGeneration(generation: Long) {
        runCatching { keystore?.recordStateGeneration(generation) }
            .onSuccess { outsideGenerationAtOpen = maxOf(outsideGenerationAtOpen, generation) }
    }

    private fun isAnchored(): Boolean {
        if (anchorSeen) return true
        val anchored = runCatching { keystore?.isStateAnchored() == true }.getOrDefault(false)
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
