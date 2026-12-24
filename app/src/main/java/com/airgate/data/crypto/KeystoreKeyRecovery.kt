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

import java.security.UnrecoverableKeyException
import javax.crypto.SecretKey

/** What may be done about a key that is missing or cannot be read. */
enum class KeyCreation {
    /** Nothing: stored values depend on the key, so it exists or was lost. */
    NEVER,

    /** A missing key is created: nothing stored depends on it. */
    MISSING,

    /** A missing or damaged key is created again: the failure lasted, and the tamper response starts. */
    REPLACE
}

/**
 * Reads the keystore key of an alias and creates it only as [KeyCreation] allows.
 *
 * The platform answers a lookup that failed like one that found nothing, or with
 * the [UnrecoverableKeyException] a damaged key gives. One failure therefore says
 * nothing about the key: it is thrown, and no key is created or deleted. For
 * [KeyCreation.REPLACE], [isListed] throws unless the keystore just proved that it
 * works ([aliasesOnceProven]), and the key is read again after that. Both run
 * twice before a key is deleted or created, so one failed read right after the
 * proof changes nothing. Values protected with a replaced key can no longer be verified and fail closed at the
 * store layer.
 *
 * Pure and JVM-testable: the keystore operations are injected as lambdas.
 */
internal class KeystoreKeyRecovery(
    private val isListed: (String) -> Boolean,
    private val readSecretKey: (String) -> SecretKey?,
    private val deleteAlias: (String) -> Unit,
    private val generateKey: (String) -> Unit
) {
    fun ensureKey(alias: String, creation: KeyCreation): SecretKey =
        ensureKey(alias, creation, confirmed = creation != KeyCreation.REPLACE)

    /** [confirmed]: a loss seen now is acted on, else everything is asked once more first. */
    private fun ensureKey(alias: String, creation: KeyCreation, confirmed: Boolean): SecretKey {
        val listed = isListed(alias)
        try {
            readSecretKey(alias)?.let { return it }
        } catch (e: UnrecoverableKeyException) {
            // Listed by a keystore that works, so the key itself is damaged.
            if (creation != KeyCreation.REPLACE || !listed) throw e
            if (!confirmed) return ensureKey(alias, creation, confirmed = true)
            deleteAlias(alias)
            return create(alias)
        }
        if (listed || creation == KeyCreation.NEVER) throw UnrecoverableKeyException("the key $alias could not be read")
        if (!confirmed) return ensureKey(alias, creation, confirmed = true)
        return create(alias)
    }

    private fun create(alias: String): SecretKey {
        generateKey(alias)
        return readSecretKey(alias) ?: throw UnrecoverableKeyException("the new key $alias could not be read")
    }
}
