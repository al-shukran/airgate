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

package com.airgate.data.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.KeyStoreException
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The aliases in this keystore, for a caller that knows the app has a key. The
 * platform answers a lookup that failed like one that found nothing (`aliases`
 * lists none, `containsAlias` is false), so an empty list means that the keystore
 * could not be read, and throws: a marker is never read as missing then.
 */
internal fun KeyStore.listedAliases(): List<String> =
    aliases().toList().filter { it != PROBE_ALIAS }.ifEmpty { throw KeyStoreException("the keystore could not be read") }

/** The spare key of [aliasesOnceProven]. It is no key of the app: [listedAliases] leaves it out. */
private const val PROBE_ALIAS = "AirgateKeystoreProbe"

/**
 * The aliases in this keystore, once it proved that it works: a spare key was
 * created, listed, read, used and deleted. Throws when any of these fails. Asked
 * before a key of the app is deleted or created over: a keystore that lists its
 * keys may still fail every read (Android 8 and 9 list them from files), which
 * makes healthy keys look damaged, and one that lists none may have failed the
 * lookup. A spare key left by a killed process is created over.
 */
internal fun KeyStore.aliasesOnceProven(generate: (String) -> Unit, use: (SecretKey) -> Unit): List<String> {
    val aliases = try {
        generate(PROBE_ALIAS)
        use(getKey(PROBE_ALIAS, null) as SecretKey)
        aliases().toList()
    } finally {
        deleteEntry(PROBE_ALIAS)
    }
    if (PROBE_ALIAS !in aliases) throw KeyStoreException("the keystore could not be read")
    return aliases - PROBE_ALIAS
}

/**
 * AndroidKeyStore-backed [PrefsCrypto]: AES-GCM for confidentiality and an
 * HMAC-SHA256 key for the tamper-detection MAC. Both keys are generated and
 * held inside the Android Keystore so the material never appears in the app
 * package or a backup.
 *
 * Key aliases are injectable so on-device tests can exercise key loss and
 * regeneration without touching the production keys. [creation] says what happens
 * to a key that is missing or cannot be read; when it may not be created now, the
 * constructor throws and changes nothing.
 */
class KeystoreManager(
    private val masterKeyAlias: String = KEY_ALIAS,
    private val hmacKeyAlias: String = HMAC_KEY_ALIAS,
    private val creation: KeyCreation = KeyCreation.MISSING
) : PrefsCrypto {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "AirgateMasterKey"
        private const val HMAC_KEY_ALIAS = "AirgateHmacKey"
        private const val STATE_ANCHOR_ALIAS = "AirgateStateAnchor"
        private const val LIVE_ARMED_ALIAS = "AirgateLiveArmed"
        private const val TAMPER_INIT_ALIAS = "AirgateTamperInit"
        private const val TAMPER_CLEAR_ALIAS = "AirgateTamperClear"
        private const val STATE_GENERATION_PREFIX = "AirgateStateGen."
        private const val WIPE_DEADLINE_PREFIX = "AirgateWipeDeadline."
        private const val CLOCK_FLOOR_PREFIX = "AirgateClockFloor."
        private const val CLOCK_ANCHOR_PREFIX = "AirgateClockAnchor."
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_LENGTH = 128

        /** Set when a key was replaced ([KeyCreation.REPLACE]), until the values kept under it are marked as lost. */
        internal val keyReplaced = AtomicBoolean(false)
    }

    // Load the keystore once and cache the key references. AndroidKeyStore
    // SecretKey handles are stable for the lifetime of the process, so reusing the
    // references across every encrypt/decrypt/hmac avoids two binder round-trips
    // (KeyStore.getInstance + load + getEntry) per operation. Cipher ops still hit
    // the keystore daemon per call, which is unavoidable and thread-safe.
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private val masterKey: SecretKey = recoverKey(masterKeyAlias, ::generateMasterKey) {
        Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, it) }.doFinal(ByteArray(1))
    }
    private val hmacKey: SecretKey = recoverKey(hmacKeyAlias, ::generateHmacKey) {
        Mac.getInstance("HmacSHA256").apply { init(it) }.doFinal(ByteArray(1))
    }

    // Stores using other keys (tests) keep their own markers.
    private val tamperInitAlias =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) TAMPER_INIT_ALIAS else "$TAMPER_INIT_ALIAS.$hmacKeyAlias"
    private val tamperClearAlias =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) TAMPER_CLEAR_ALIAS else "$TAMPER_CLEAR_ALIAS.$hmacKeyAlias"

    init {
        // Once initialized, the pending-tamper mark is the absence of the clear
        // alias. The clear alias is created first, so an install interrupted
        // between the two creations is never read as a pending mark. Initialize
        // only once: a pending mark (init present, clear absent) must survive
        // every later construction.
        val aliases = keyStore.listedAliases()
        if (tamperInitAlias !in aliases) {
            if (tamperClearAlias !in aliases) generateMasterKey(tamperClearAlias)
            generateMasterKey(tamperInitAlias)
        }
    }

    /** The key of [alias], created only as [creation] allows ([KeystoreKeyRecovery]). */
    private fun recoverKey(alias: String, generate: (String) -> Unit, use: (SecretKey) -> Unit): SecretKey {
        return KeystoreKeyRecovery(
            // Asked before the key is read: one that reads after the proof is kept.
            isListed = {
                it in if (creation == KeyCreation.REPLACE) keyStore.aliasesOnceProven(generate, use) else keyStore.aliases().toList()
            },
            // Not getEntry: it hides a failed lookup and a damaged key.
            readSecretKey = { keyStore.getKey(it, null) as SecretKey? },
            deleteAlias = { keyStore.deleteEntry(it) },
            generateKey = {
                generate(it)
                if (creation == KeyCreation.REPLACE) keyReplaced.set(true)
            }
        ).ensureKey(alias, creation)
    }

    private fun generateMasterKey(alias: String) {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE
        )
        val parameterSpec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()

        keyGenerator.init(parameterSpec)
        keyGenerator.generateKey()
    }

    private fun generateHmacKey(alias: String) {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
            ANDROID_KEYSTORE
        )
        val parameterSpec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN
        )
            .setKeySize(256)
            .build()

        keyGenerator.init(parameterSpec)
        keyGenerator.generateKey()
    }

    override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, masterKey)
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(data)
        val iv = cipher.iv
        return Pair(ciphertext, iv)
    }

    override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_LENGTH, iv)
        cipher.init(Cipher.DECRYPT_MODE, masterKey, spec)
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    /** The marker is a keystore alias: an app-data file edit cannot delete it. */
    override fun isStateAnchored(): Boolean = STATE_ANCHOR_ALIAS in keyStore.listedAliases()

    override fun anchorState() {
        if (!isStateAnchored()) generateMasterKey(STATE_ANCHOR_ALIAS)
    }

    // Stores using other keys (tests) keep their own marker.
    private val liveArmedAlias =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) LIVE_ARMED_ALIAS else "$LIVE_ARMED_ALIAS.$hmacKeyAlias"

    /** The marker is a keystore alias: an app-data file edit cannot delete it. */
    override fun isLiveArmed(): Boolean = liveArmedAlias in keyStore.listedAliases()

    override fun recordLiveArmed(live: Boolean) {
        val present = isLiveArmed()
        if (live && !present) generateMasterKey(liveArmedAlias)
        if (!live && present) keyStore.deleteEntry(liveArmedAlias)
    }

    // Stores using other keys (tests) keep their own records.
    private val wipeDeadlinePrefix =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) WIPE_DEADLINE_PREFIX else "$WIPE_DEADLINE_PREFIX$hmacKeyAlias."

    /** The deadline, with its mode when recorded, is carried in an alias name, like the generation below. */
    override fun wipeDeadline(): Long? = wipeDeadlineRecord()?.first

    override fun wipeDeadlineLive(): Boolean? = wipeDeadlineRecord()?.second

    override fun recordWipeDeadline(deadline: Long, live: Boolean?) {
        val existing = wipeDeadlineAliases()
        val alias = wipeDeadlineAlias(deadline, live)
        // The new record exists before the old one goes; the highest one counts meanwhile.
        if (deadline > 0L && existing.none { it.first == alias }) generateMasterKey(alias)
        (existing.map { it.first } - alias).forEach { keyStore.deleteEntry(it) }
    }

    private fun wipeDeadlineAlias(deadline: Long, live: Boolean?): String = wipeDeadlinePrefix + deadline + when (live) {
        true -> ".live"
        false -> ".sim"
        null -> ""
    }

    /** The record of the highest deadline alias: its deadline and the mode recorded with it. */
    private fun wipeDeadlineRecord(): Pair<Long, Boolean?>? =
        wipeDeadlineAliases().maxByOrNull { it.second.first }?.second

    private fun wipeDeadlineAliases(): List<Pair<String, Pair<Long, Boolean?>>> =
        // A numeric rest only: the default prefix also starts the other stores' names.
        keyStore.listedAliases().filter { it.startsWith(wipeDeadlinePrefix) }.mapNotNull { alias ->
            val parts = alias.removePrefix(wipeDeadlinePrefix).split('.', limit = 2)
            val deadline = parts[0].toLongOrNull() ?: return@mapNotNull null
            val live = when (parts.getOrNull(1)) {
                null -> null
                "live" -> true
                "sim" -> false
                else -> return@mapNotNull null
            }
            alias to (deadline to live)
        }

    /**
     * The generation is carried in an alias name, so it lives in the keystore
     * and survives a restore of the app's files. Only the highest alias counts.
     */
    // Stores using other keys (tests) keep their own records.
    private val generationPrefix =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) STATE_GENERATION_PREFIX else "$STATE_GENERATION_PREFIX$hmacKeyAlias."

    override fun stateGeneration(): Long? = highest(generationPrefix)

    override fun recordStateGeneration(generation: Long) = raise(generationPrefix, generation)

    /** The clock floor is carried in an alias name, like the generation. */
    private val clockFloorPrefix =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) CLOCK_FLOOR_PREFIX else "$CLOCK_FLOOR_PREFIX$hmacKeyAlias."

    override fun clockFloor(): Long? = highest(clockFloorPrefix)

    override fun recordClockFloor(floor: Long) = raise(clockFloorPrefix, floor)

    /** The mark is the absence of [tamperClearAlias] once [tamperInitAlias] exists. */
    override fun isTamperPending(): Boolean {
        val aliases = keyStore.listedAliases()
        if (tamperInitAlias !in aliases) return false
        return tamperClearAlias !in aliases
    }

    /**
     * Removes [tamperClearAlias]: deleting an alias needs no new key, so a
     * stored-value read on the main thread can record tamper at once. The
     * lookup runs first, so a failed lookup throws and changes nothing.
     */
    override fun recordTamperPending() {
        val aliases = keyStore.listedAliases()
        if (tamperInitAlias !in aliases) throw KeyStoreException("the pending-tamper marker is not initialized")
        if (tamperClearAlias in aliases) keyStore.deleteEntry(tamperClearAlias)
    }

    /** Creates [tamperClearAlias] again, unless it exists already. */
    override fun answerTamperPending() {
        val aliases = keyStore.listedAliases()
        if (tamperClearAlias !in aliases) generateMasterKey(tamperClearAlias)
        if (tamperInitAlias !in aliases) generateMasterKey(tamperInitAlias)
    }

    /** The clock anchor is carried in an alias name too: reading, elapsed realtime and boot id. */
    private val clockAnchorPrefix =
        if (hmacKeyAlias == HMAC_KEY_ALIAS) CLOCK_ANCHOR_PREFIX else "$CLOCK_ANCHOR_PREFIX$hmacKeyAlias."

    override fun refusedClockAnchor(): ClockAnchor? = clockAnchorAliases().map { it.second }.maxByOrNull { it.reading }

    override fun recordRefusedClockAnchor(anchor: ClockAnchor) {
        val existing = clockAnchorAliases()
        if (existing.any { it.second.reading >= anchor.reading }) return
        generateMasterKey("$clockAnchorPrefix${anchor.reading}.${anchor.elapsed}.${anchor.bootId.orEmpty()}")
        existing.forEach { runCatching { keyStore.deleteEntry(it.first) } }
    }

    private fun clockAnchorAliases(): List<Pair<String, ClockAnchor>> =
        keyStore.listedAliases().filter { it.startsWith(clockAnchorPrefix) }.mapNotNull { alias ->
            val parts = alias.removePrefix(clockAnchorPrefix).split('.', limit = 3)
            // Numbers only: the default prefix also starts the other stores' names.
            val reading = parts[0].toLongOrNull() ?: return@mapNotNull null
            val elapsed = parts.getOrNull(1)?.toLongOrNull() ?: return@mapNotNull null
            alias to ClockAnchor(reading, elapsed, parts.getOrNull(2)?.ifEmpty { null })
        }

    private fun highest(prefix: String): Long? = numberedAliases(prefix).maxOfOrNull { it.second }

    /** Raises the number carried by the [prefix] alias to [value], keeping one alias. */
    private fun raise(prefix: String, value: Long) {
        val existing = numberedAliases(prefix)
        if (existing.any { it.second >= value }) return
        generateMasterKey(prefix + value)
        existing.forEach { runCatching { keyStore.deleteEntry(it.first) } }
    }

    private fun numberedAliases(prefix: String): List<Pair<String, Long>> =
        keyStore.listedAliases().mapNotNull { alias ->
            alias.removePrefix(prefix).takeIf { alias.startsWith(prefix) }
                ?.toLongOrNull()?.let { alias to it }
        }

    override fun hmac(data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(hmacKey)
        return mac.doFinal(data)
    }
}
