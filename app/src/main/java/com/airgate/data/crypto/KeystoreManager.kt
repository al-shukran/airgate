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
    aliases().toList().ifEmpty { throw KeyStoreException("the keystore could not be read") }

/**
 * AndroidKeyStore-backed [PrefsCrypto]: AES-GCM for confidentiality and an
 * HMAC-SHA256 key for the tamper-detection MAC. Both keys are generated and
 * held inside the Android Keystore so the material never appears in the app
 * package or a backup.
 *
 * Key aliases are injectable so on-device tests can exercise key loss and
 * regeneration without touching the production keys. A key that exists but
 * cannot be recovered (corrupted / permanently invalidated) is deleted and
 * regenerated so protected values keep working; values encrypted under the lost
 * key can no longer be verified and fail closed at the store layer.
 */
class KeystoreManager(
    private val masterKeyAlias: String = KEY_ALIAS,
    private val hmacKeyAlias: String = HMAC_KEY_ALIAS
) : PrefsCrypto {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "AirgateMasterKey"
        private const val HMAC_KEY_ALIAS = "AirgateHmacKey"
        private const val STATE_ANCHOR_ALIAS = "AirgateStateAnchor"
        private const val LIVE_ARMED_ALIAS = "AirgateLiveArmed"
        private const val STATE_GENERATION_PREFIX = "AirgateStateGen."
        private const val WIPE_DEADLINE_PREFIX = "AirgateWipeDeadline."
        private const val CLOCK_FLOOR_PREFIX = "AirgateClockFloor."
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_LENGTH = 128
    }

    // Load the keystore once and cache the key references. AndroidKeyStore
    // SecretKey handles are stable for the lifetime of the process, so reusing the
    // references across every encrypt/decrypt/hmac avoids two binder round-trips
    // (KeyStore.getInstance + load + getEntry) per operation. Cipher ops still hit
    // the keystore daemon per call, which is unavoidable and thread-safe.
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private val masterKey: SecretKey = recoverKey(masterKeyAlias, ::generateMasterKey)
    private val hmacKey: SecretKey = recoverKey(hmacKeyAlias, ::generateHmacKey)

    /**
     * Fetches-or-recovers the key for [alias] via a pure, JVM-testable
     * [KeystoreKeyRecovery]: an absent key is generated, and an existing key
     * whose material cannot be recovered (corrupted) is deleted and regenerated.
     * Regeneration is the recovery path — values encrypted under the lost key
     * can no longer be verified and fail closed at the store layer, so the owner
     * re-provisions. Only `UnrecoverableKeyException` triggers regeneration: it
     * is the documented "key cannot be recovered" signal, and deleting a healthy
     * key on a transient keystore blip would force an unnecessary full
     * re-provision.
     */
    private fun recoverKey(alias: String, generate: (String) -> Unit): SecretKey {
        return KeystoreKeyRecovery(
            containsAlias = { keyStore.containsAlias(it) },
            readSecretKey = { (keyStore.getEntry(it, null) as KeyStore.SecretKeyEntry).secretKey },
            deleteAlias = { keyStore.deleteEntry(it) },
            generateKey = generate
        ).ensureKey(alias)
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

    /** The deadline is carried in an alias name, like the generation below. */
    override fun wipeDeadline(): Long? = wipeDeadlineAliases()
        .maxOfOrNull { it.removePrefix(wipeDeadlinePrefix).toLong() }

    override fun recordWipeDeadline(deadline: Long) {
        wipeDeadlineAliases().forEach { keyStore.deleteEntry(it) }
        if (deadline > 0L) generateMasterKey(wipeDeadlinePrefix + deadline)
    }

    private fun wipeDeadlineAliases(): List<String> =
        // A numeric rest only: the default prefix also starts the other stores' names.
        keyStore.listedAliases().filter {
            it.startsWith(wipeDeadlinePrefix) && it.removePrefix(wipeDeadlinePrefix).toLongOrNull() != null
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
