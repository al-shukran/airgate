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
 */package com.airgate.testutil

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PrefsCrypto

/** Working crypto whose Keystore operations fail for chosen preference keys and markers. */
class FailingReadsCrypto(private val working: PrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by working {
    /** Preference keys whose MAC cannot be computed. */
    val failMacFor = mutableSetOf<String>()

    /** Preference keys whose value cannot be decrypted. */
    val failDecryptFor = mutableSetOf<String>()

    /** The markers held outside the preferences file cannot be read. */
    var failMarkers = false

    private var anchored = false
    private var generation: Long? = null

    private fun fail(): Nothing = throw java.security.ProviderException("Keystore operation failed")

    // The MAC input starts with the preference key.
    override fun hmac(data: ByteArray): ByteArray {
        val input = String(data, Charsets.ISO_8859_1)
        if (failMacFor.any { input.startsWith(it) }) fail()
        return working.hmac(data)
    }

    override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
        if (String(aad, Charsets.UTF_8) in failDecryptFor) fail()
        return working.decrypt(ciphertext, iv, aad)
    }

    override fun isStateAnchored(): Boolean = if (failMarkers) fail() else anchored

    override fun anchorState() {
        anchored = true
    }

    override fun stateGeneration(): Long? = if (failMarkers) fail() else generation

    override fun recordStateGeneration(generation: Long) {
        if (failMarkers) fail()
        this.generation = maxOf(this.generation ?: 0L, generation)
    }

    override fun isLiveArmed(): Boolean = if (failMarkers) fail() else working.isLiveArmed()
}
