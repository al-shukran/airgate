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
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import java.util.Base64
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Derives and checks Armed PIN hashes.
 *
 * A PIN set by this version is first keyed with HMAC-SHA256 under a key held
 * in the Android Keystore ([keyedMac]), then run through PBKDF2 with
 * [CURRENT_ITERATIONS]. The keyed step binds the hash to this device's
 * keystore: a copy of the stored record cannot be guessed offline, every guess
 * needs the device. The key has no user-authentication requirement, so the PIN
 * still verifies on the alarm screen over the lock screen.
 *
 * Records written by earlier versions ([DEFAULT_ALGORITHM], fewer iterations)
 * still verify with the parameters stored with them; [needsUpgrade] tells the
 * caller to re-hash such a record after a successful verification.
 */
class PinManager(
    private val iterations: Int = DEFAULT_ITERATIONS,
    private val keyLengthBits: Int = DEFAULT_KEY_LENGTH_BITS,
    private val keyedMac: (ByteArray) -> ByteArray = ::keystorePinMac,
    private val ensureKey: (releaseKey: () -> Boolean) -> Unit = ::ensurePinKey
) {
    companion object {
        /** Plain PBKDF2, as stored by earlier versions. */
        const val DEFAULT_ALGORITHM = "PBKDF2WithHmacSHA256"
        /** PBKDF2 over the PIN keyed by the device's keystore PIN key. */
        const val KEYED_ALGORITHM = "KeystoreHmacSHA256+PBKDF2WithHmacSHA256"
        const val DEFAULT_ITERATIONS = 120_000
        /** PBKDF2 rounds for a PIN set or upgraded by this version. */
        const val CURRENT_ITERATIONS = 600_000
        const val DEFAULT_KEY_LENGTH_BITS = 256
        private const val SALT_LENGTH_BYTES = 16
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PIN_KEY_ALIAS = "AirgatePinKey"

        private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        /**
         * Creates the keystore PIN key unless it exists. Only a PIN being set
         * calls this. Throws when the keystore cannot answer, and changes no key
         * then. A missing or damaged key is created only once [releaseKey] says
         * that no stored PIN can read as made with it: a PIN checked under
         * another key is always wrong. So a key replaced here is one that no
         * stored PIN needs, and the keystore is not asked to prove itself first as
         * in [isPinKeyDamaged]. Synchronized: two first uses must not each
         * create a key and leave a record hashed under the replaced one.
         */
        @Synchronized
        fun ensurePinKey(releaseKey: () -> Boolean) {
            val damage = try {
                if (pinKeyExists()) return
                null
            } catch (e: UnrecoverableKeyException) {
                e
            }
            if (!releaseKey()) throw damage ?: KeyStoreException("the stored PIN still depends on the missing PIN key")
            generatePinKey(PIN_KEY_ALIAS)
        }

        private fun generatePinKey(alias: String) {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE).apply {
                init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).setKeySize(256).build())
                generateKey()
            }
        }

        /**
         * True when the keystore PIN key exists, false when it is gone. A keyed
         * record without it can never verify: callers treat it as unreadable,
         * never as a wrong PIN. Throws when the keystore cannot answer, so a
         * keystore failure is never taken for a deleted key; an
         * [UnrecoverableKeyException] is for a listed key, which may be damaged.
         * The app's own keys are created first, so the keystore has a key.
         */
        fun pinKeyExists(): Boolean {
            val keyStore = keyStore()
            if (PIN_KEY_ALIAS !in keyStore.listedAliases()) return false
            keyStore.getKey(PIN_KEY_ALIAS, null) ?: throw KeyStoreException("the PIN key could not be read")
            return true
        }

        /**
         * True when the PIN key is listed but cannot be read. Only for a keystore
         * failure that lasted: one failed read says nothing about the key. Throws
         * unless the keystore proves first that it works ([aliasesOnceProven]). Both
         * run twice: one failed read right after the proof says nothing either. The
         * key is kept: only a new PIN replaces it ([ensurePinKey]).
         */
        @Synchronized
        fun isPinKeyDamaged(): Boolean = pinKeyFailsOnceProven() && pinKeyFailsOnceProven()

        private fun pinKeyFailsOnceProven(): Boolean {
            val keyStore = keyStore()
            if (PIN_KEY_ALIAS !in keyStore.aliasesOnceProven(::generatePinKey) { mac(it, ByteArray(1)) }) return false
            return try {
                keyStore.getKey(PIN_KEY_ALIAS, null)
                false
            } catch (e: UnrecoverableKeyException) {
                true
            }
        }

        /**
         * HMAC-SHA256 of [data] under the keystore PIN key. The key never leaves
         * the keystore and needs no user authentication. Throws when the key is
         * missing: a check never creates a replacement key.
         */
        fun keystorePinMac(data: ByteArray): ByteArray {
            return mac((keyStore().getEntry(PIN_KEY_ALIAS, null) as KeyStore.SecretKeyEntry).secretKey, data)
        }

        private fun mac(key: SecretKey, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(key)
            doFinal(data)
        }

        /** True when a record with these parameters should be re-hashed with the current ones. */
        fun needsUpgrade(iterations: Int, algorithm: String): Boolean =
            algorithm != KEYED_ALGORITHM || iterations < CURRENT_ITERATIONS
    }

    fun generateSalt(): ByteArray {
        val random = SecureRandom()
        val salt = ByteArray(SALT_LENGTH_BYTES)
        random.nextBytes(salt)
        return salt
    }

    fun hashPin(
        pin: String,
        salt: ByteArray,
        iterations: Int = this.iterations,
        algorithm: String = DEFAULT_ALGORITHM
    ): ByteArray {
        require(pin.length >= 6) { "PIN must be at least 6 digits/characters" }
        val (password, pbkdf2) = if (algorithm == KEYED_ALGORITHM) {
            val keyed = keyedMac(pin.toByteArray(Charsets.UTF_8))
            Base64.getEncoder().encodeToString(keyed).toCharArray() to DEFAULT_ALGORITHM
        } else {
            pin.toCharArray() to algorithm
        }
        val spec = PBEKeySpec(password, salt, iterations, keyLengthBits)
        try {
            val factory = SecretKeyFactory.getInstance(pbkdf2)
            return factory.generateSecret(spec).encoded
        } finally {
            // The derived key material is held in memory; clearing the PBEKeySpec
            // also wipes its internal key copy.
            spec.clearPassword()
            password.fill(0.toChar())
        }
    }

    /**
     * Hashes a PIN being set now with the current parameters ([KEYED_ALGORITHM],
     * [CURRENT_ITERATIONS]). [releaseKey]: see [ensurePinKey].
     */
    fun hashNewPin(pin: String, salt: ByteArray, releaseKey: () -> Boolean): ByteArray {
        ensureKey(releaseKey)
        return hashPin(pin, salt, CURRENT_ITERATIONS, KEYED_ALGORITHM)
    }

    /**
     * True when [pin] matches. A keyed record whose keystore PIN key cannot be
     * used does not match (it never throws).
     */
    fun verifyPin(
        pin: String,
        salt: ByteArray,
        expectedHash: ByteArray,
        iterations: Int = this.iterations,
        algorithm: String = DEFAULT_ALGORITHM
    ): Boolean = checkPin(pin, salt, expectedHash, iterations, algorithm) == true

    /**
     * Like [verifyPin], but null when the PIN could not be checked (the hash
     * could not be computed, for example a keystore error on a keyed record):
     * such a failure is not a wrong PIN and must not count as an attempt.
     */
    fun checkPin(
        pin: String,
        salt: ByteArray,
        expectedHash: ByteArray,
        iterations: Int = this.iterations,
        algorithm: String = DEFAULT_ALGORITHM
    ): Boolean? {
        if (pin.length < 6) return false
        val computedHash = runCatching { hashPin(pin, salt, iterations, algorithm) }.getOrNull() ?: return null
        return MessageDigest.isEqual(computedHash, expectedHash)
    }
}
