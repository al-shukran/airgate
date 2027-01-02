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

    /** Preference keys whose next MAC fails once. */
    val failMacOnceFor = mutableSetOf<String>()

    /** Preference keys whose value cannot be decrypted. */
    val failDecryptFor = mutableSetOf<String>()

    /** Preference keys whose value cannot be encrypted: they can be read, not written. */
    val failEncryptFor = mutableSetOf<String>()

    /** Runs before a value is encrypted, with its preference key. */
    var onEncrypt: (String) -> Unit = {}

    /** The markers held outside the preferences file cannot be read. */
    var failMarkers = false

    /** Runs after each successful MAC, with its input. */
    var onMac: (String) -> Unit = {}

    private var anchored = false
    private var generation: Long? = null

    private fun fail(): Nothing = throw java.security.ProviderException("Keystore operation failed")

    // The MAC input starts with the preference key.
    override fun hmac(data: ByteArray): ByteArray {
        val input = String(data, Charsets.ISO_8859_1)
        if (failMacFor.any { input.startsWith(it) }) fail()
        if (failMacOnceFor.removeAll { input.startsWith(it) }) fail()
        return working.hmac(data).also { onMac(input) }
    }

    override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
        onEncrypt(String(aad, Charsets.UTF_8))
        if (String(aad, Charsets.UTF_8) in failEncryptFor) fail()
        return working.encrypt(data, aad)
    }

    override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
        if (String(aad, Charsets.UTF_8) in failDecryptFor) fail()
        return working.decrypt(ciphertext, iv, aad)
    }

    /** Only the marker saying that protected state was written cannot be read. */
    var failAnchor = false

    override fun isStateAnchored(): Boolean = if (failMarkers || failAnchor) fail() else anchored

    /** How often the marker was set. */
    var anchorWrites = 0

    override fun anchorState() {
        anchorWrites++
        anchored = true
    }

    override fun stateGeneration(): Long? = if (failMarkers) fail() else generation

    override fun recordStateGeneration(generation: Long) {
        if (failMarkers) fail()
        this.generation = maxOf(this.generation ?: 0L, generation)
    }

    override fun isLiveArmed(): Boolean = if (failMarkers) fail() else working.isLiveArmed()

    /** How often the live-armed marker was set or cleared. */
    var liveWrites = 0

    override fun recordLiveArmed(live: Boolean) {
        liveWrites++
        working.recordLiveArmed(live)
    }

    /** Only the wipe deadline cannot be read. */
    var failWipeDeadline = false

    override fun wipeDeadline(): Long? = if (failMarkers || failWipeDeadline) fail() else working.wipeDeadline()

    override fun wipeDeadlineLive(): Boolean? = if (failMarkers || failWipeDeadline) fail() else working.wipeDeadlineLive()

    /** The wipe deadline can be read, not recorded or removed. */
    var failWipeDeadlineWrite = false

    override fun recordWipeDeadline(deadline: Long, live: Boolean?) {
        if (failWipeDeadlineWrite) fail()
        working.recordWipeDeadline(deadline, live)
    }

    /** Only the clock floor cannot be read. */
    var failClockFloor = false

    override fun clockFloor(): Long? = if (failMarkers || failClockFloor) fail() else working.clockFloor()

    override fun refusedClockAnchor() = if (failMarkers) fail() else working.refusedClockAnchor()

    override fun isTamperPending(): Boolean = if (failMarkers) fail() else working.isTamperPending()

    override fun recordTamperPending() {
        if (failMarkers) fail()
        working.recordTamperPending()
    }

    override fun answerTamperPending() {
        if (failMarkers) fail()
        working.answerTamperPending()
    }

    /** Every stored value and marker cannot be read. */
    fun failAll(failing: Boolean = true) {
        failMarkers = failing
        if (failing) failMacFor += "" else failMacFor.clear()
    }
}
