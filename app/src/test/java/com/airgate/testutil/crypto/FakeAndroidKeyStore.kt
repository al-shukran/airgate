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

package com.airgate.testutil.crypto

import com.airgate.testutil.crypto.FakeAndroidKeyStore.SpareKeyStep
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.ProviderException
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey

/**
 * Registers a JCE [Provider] named `AndroidKeyStore` so the app's real
 * [com.airgate.data.crypto.KeystoreManager] runs under Robolectric.
 *
 * Robolectric cannot shadow the `java.security` classes, so the platform
 * AndroidKeyStore is absent on the JVM and `KeyStore.getInstance("AndroidKeyStore")`
 * throws "AndroidKeyStore not found". The community-standard workaround (see
 * the Robolectric issue #1518 discussion and ProAndroidDev "Testing Jetpack
 * Security with Robolectric") is to register our own JCE provider under that
 * name that backs the keystore with real crypto:
 *
 *  - keys are held in an in-memory, per-sandbox registry keyed by alias
 *    ([FakeAndroidKeyStoreRegistry]), so alias-based recovery behaves like a
 *    real keystore within one test process;
 *  - `KeyGenerator` for AES and HmacSHA256 delegates to the JVM's real
 *    implementations, reading the alias out of the [android.security.keystore.KeyGenParameterSpec];
 *  - the actual AES-GCM + HMAC-SHA256 work is the real JCE crypto
 *    ([KeystoreManager.encrypt]/[KeystoreManager.decrypt]/[KeystoreManager.hmac]
 *    use the default provider), so the protected-store tamper tests exercise
 *    genuine cipher integrity checks, not a mock.
 *
 * java.security.Security is shared by every Robolectric sandbox in the JVM,
 * but each sandbox loads its own copy of these classes and of [Registry]. A
 * provider left by another sandbox would serve that sandbox's registry (state
 * from earlier test classes, never cleared by [AndroidKeyStoreRule]) and its
 * classes (a ClassCastException on the key spec), so [install] replaces it.
 * Calling [install] repeatedly is harmless.
 */
object FakeAndroidKeyStore {

    private const val PROVIDER_NAME = "AndroidKeyStore"

    /**
     * Registers the fake provider if it is not already present. Calling this
     * from a JUnit `@Before` (or a TestRule) of any test that builds a
     * [com.airgate.data.repository.SecurityStateRepository] with the default
     * AndroidKeyStore-backed crypto makes the real [com.airgate.data.crypto.KeystoreManager]
     * usable on the JVM.
     */
    fun install() {
        val current = Security.getProvider(PROVIDER_NAME)
        if (current?.javaClass?.classLoader == FakeAndroidKeyStore::class.java.classLoader) return
        if (current != null) Security.removeProvider(PROVIDER_NAME)
        Security.insertProviderAt(
            object : Provider(PROVIDER_NAME, 1.0, "Robolectric fake AndroidKeyStore backed by real JCE crypto") {
                init {
                    put("KeyStore.AndroidKeyStore", FakeAndroidKeyStoreSpi::class.java.name)
                    put("KeyGenerator.AES", FakeAesKeyGenerator::class.java.name)
                    put("KeyGenerator.HmacSHA256", FakeHmacKeyGenerator::class.java.name)
                }
            },
            1
        )
    }

    /**
     * In-memory alias → key storage, shared by the keystore SPI and the
     * generators. Concurrent: protected writes generate keys on their own thread.
     */
    internal object Registry {
        val keys = ConcurrentHashMap<String, SecretKey>()

        /** The thread each alias was last generated on. */
        val generatedOn = ConcurrentHashMap<String, Thread>()

        /** See [FakeAndroidKeyStore.failLookups]. */
        @Volatile
        var failLookups = false

        /** See [FakeAndroidKeyStore.failLookups]. */
        @Volatile
        var silentLookups = false

        /** See [FakeAndroidKeyStore.failKeyUse]. */
        @Volatile
        var failKeyUse = false

        /** Runs before a key is generated, with its alias. [AndroidKeyStoreRule] ends it before each test. */
        @Volatile
        var onGenerate: (String) -> Unit = {}

        /** See [FakeAndroidKeyStore.failSpareKey]. */
        @Volatile
        var failedStep: SpareKeyStep? = null

        /** See [FakeAndroidKeyStore.failNextRead]. */
        val failNextRead: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /** See [FakeAndroidKeyStore.damage]. */
        val damaged: MutableSet<String> = ConcurrentHashMap.newKeySet()
    }

    /**
     * Makes every key lookup fail as on a phone: the platform then finds no alias
     * and lists none, and only `getKey` throws (Android 12 and later) or, when
     * [silent], finds nothing either (Android 8 to 11). [AndroidKeyStoreRule] ends
     * it before each test.
     */
    fun failLookups(failing: Boolean = true, silent: Boolean = false) {
        Registry.silentLookups = silent
        Registry.failLookups = failing
    }

    /**
     * Makes every key read and generation fail while lookups, lists and deletions
     * work, as on Android 8 and 9 when only the secure hardware behind the
     * Keystore fails: the aliases are files there. [AndroidKeyStoreRule] ends it
     * before each test.
     */
    fun failKeyUse(failing: Boolean = true) {
        Registry.failKeyUse = failing
    }

    /**
     * Damages the key of [alias] as on Android 12 and later: the alias is still
     * listed, but not found, and `getKey` throws. Ends when the key is generated
     * again or deleted, or with [repair].
     */
    fun damage(alias: String) {
        Registry.damaged += alias
    }

    fun repair(alias: String) {
        Registry.damaged -= alias
    }

    /** Makes only the next read of the key of [alias] fail, as a damaged key does. */
    fun failNextRead(alias: String) {
        Registry.failNextRead += alias
    }

    /** What the app does with the spare key that proves the Keystore works. */
    enum class SpareKeyStep { CREATE, LIST, READ, USE, DELETE }

    /**
     * Makes one [step] with the spare key fail and every other one work; null ends
     * it. A failed [SpareKeyStep.CREATE] still leaves a key that works, so only
     * the error tells. A failed [SpareKeyStep.LIST] lists no alias, and a
     * [damage]d key is then not found without an error, as on Android 8 to 11.
     */
    fun failSpareKey(step: SpareKeyStep?) {
        Registry.failedStep = step
    }

    internal fun failsSpareKey(alias: String, step: SpareKeyStep) = alias == SPARE_KEY && Registry.failedStep == step

    private const val SPARE_KEY = "AirgateKeystoreProbe"

    /** Aliases generated since [Registry.generatedOn] was last cleared, by the thread they were generated on. */
    fun generatedOn(): Map<String, Thread> = HashMap(Registry.generatedOn)

    /** Forgets which threads generated keys so far. */
    fun clearGeneratedOn() = Registry.generatedOn.clear()
}

/**
 * A `KeyStoreSpi` for the fake `AndroidKeyStore` provider. Only the operations
 * [com.airgate.data.crypto.KeystoreManager] and its recovery path use are
 * supported: alias checks, secret-key reads, deletion, and get-entry (the
 * generated keys are stored by the generators via the registry, mirroring how a
 * real keystore persists key material by alias).
 */
class FakeAndroidKeyStoreSpi : KeyStoreSpi() {
    private val keys = FakeAndroidKeyStore.Registry.keys
    private val failing get() = FakeAndroidKeyStore.Registry.failLookups

    override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit

    private val damaged = FakeAndroidKeyStore.Registry.damaged
    private val failedStep get() = FakeAndroidKeyStore.Registry.failedStep

    private fun found(alias: String) = !failing && alias !in damaged && keys.containsKey(alias)

    override fun engineContainsAlias(alias: String): Boolean = found(alias)
    override fun engineIsKeyEntry(alias: String): Boolean = found(alias)
    override fun engineIsCertificateEntry(alias: String): Boolean = false
    override fun engineDeleteEntry(alias: String) {
        if (FakeAndroidKeyStore.failsSpareKey(alias, SpareKeyStep.DELETE)) throw KeyStoreException("Failed to delete entry")
        keys.remove(alias)
        damaged.remove(alias)
    }
    override fun engineSize(): Int = keys.size
    override fun engineAliases(): Enumeration<String> = Collections.enumeration(if (failing || failedStep == SpareKeyStep.LIST) emptySet() else keys.keys)

    override fun engineGetKey(alias: String, password: CharArray?): Key? {
        if (failing && FakeAndroidKeyStore.Registry.silentLookups) return null
        if (alias in damaged && failedStep == SpareKeyStep.LIST) return null
        if (FakeAndroidKeyStore.Registry.failNextRead.remove(alias) || FakeAndroidKeyStore.failsSpareKey(alias, SpareKeyStep.READ)) {
            throw java.security.UnrecoverableKeyException("Failed to obtain information about key")
        }
        if (FakeAndroidKeyStore.failsSpareKey(alias, SpareKeyStep.USE)) return UnusableKey
        if (failing || alias in damaged || FakeAndroidKeyStore.Registry.failKeyUse && keys.containsKey(alias)) throw java.security.UnrecoverableKeyException("Failed to obtain information about key")
        return keys[alias]
    }

    override fun engineGetCertificate(alias: String): Certificate? = null
    override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
    override fun engineGetCreationDate(alias: String): Date? = keys[alias]?.let { Date() }
    override fun engineGetCertificateAlias(cert: Certificate): String? = null

    override fun engineGetEntry(alias: String, protParam: KeyStore.ProtectionParameter?): KeyStore.Entry? =
        keys[alias]?.takeIf { found(alias) && !FakeAndroidKeyStore.Registry.failKeyUse }?.let { KeyStore.SecretKeyEntry(it) }

    override fun engineSetKeyEntry(alias: String, key: Key?, password: CharArray?, chain: Array<out Certificate>?) {
        keys[alias] = key as SecretKey
    }

    override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<out Certificate>?) =
        throw UnsupportedOperationException("byte[] key material is not supported by the fake keystore")

    override fun engineSetCertificateEntry(alias: String, cert: Certificate) =
        throw UnsupportedOperationException("certificate entries are not supported by the fake keystore")
}

/** A key every cipher and MAC refuses. */
private object UnusableKey : SecretKey {
    override fun getAlgorithm() = "AES"
    override fun getFormat(): String? = null
    override fun getEncoded(): ByteArray? = null
}

/**
 * Delegating [KeyGeneratorSpi]: generates a real key of [algorithm] on the JVM
 * and stores it in the fake keystore's registry under the alias carried by the
 * [android.security.keystore.KeyGenParameterSpec], exactly as the platform
 * AndroidKeyStore does.
 */
abstract class FakeKeyGeneratorSpi(private val algorithm: String) : KeyGeneratorSpi() {
    private var alias: String = ""
    private var random: SecureRandom = SecureRandom()

    override fun engineInit(random: SecureRandom?) { this.random = random ?: SecureRandom() }

    override fun engineInit(params: AlgorithmParameterSpec?, random: SecureRandom?) {
        @Suppress("DEPRECATION")
        this.alias = (params as android.security.keystore.KeyGenParameterSpec).keystoreAlias
        this.random = random ?: SecureRandom()
    }

    override fun engineInit(keysize: Int, random: SecureRandom?) { this.random = random ?: SecureRandom() }

    override fun engineGenerateKey(): SecretKey {
        FakeAndroidKeyStore.Registry.onGenerate(alias)
        // As on the platform: the old key goes before the new one is made.
        FakeAndroidKeyStore.Registry.keys.remove(alias)
        FakeAndroidKeyStore.Registry.damaged.remove(alias)
        if (FakeAndroidKeyStore.Registry.failKeyUse) throw ProviderException("Keystore operation failed")
        // Ask a real JCE provider, never the fake "AndroidKeyStore" provider: an
        // unqualified lookup would resolve back to this SPI and recurse forever.
        val generator = KeyGenerator.getInstance(algorithm, REAL_JCE_PROVIDER)
        generator.init(random)
        val key = generator.generateKey()
        FakeAndroidKeyStore.Registry.keys[alias] = key
        FakeAndroidKeyStore.Registry.generatedOn[alias] = Thread.currentThread()
        if (FakeAndroidKeyStore.failsSpareKey(alias, SpareKeyStep.CREATE)) throw ProviderException("Keystore operation failed")
        return key
    }

    private companion object {
        const val REAL_JCE_PROVIDER = "SunJCE"
    }
}

/** AES key generation for the fake `AndroidKeyStore` provider. */
class FakeAesKeyGenerator : FakeKeyGeneratorSpi("AES")

/** HmacSHA256 key generation for the fake `AndroidKeyStore` provider. */
class FakeHmacKeyGenerator : FakeKeyGeneratorSpi("HmacSHA256")
