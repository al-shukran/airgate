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

/**
 * Encryption + keyed-MAC (integrity) over persisted protected values.
 *
 * The keyed-MAC is the tamper-detection layer: every protected value is stamped
 * with a message authentication code computed under a key that never leaves the
 * Android Keystore, and the stamp is re-verified before the value is trusted.
 * AES-GCM already authenticates the ciphertext, but the MAC makes the integrity
 * check explicit and independent of the encryption cipher, and it is what a
 * tampered value fails before the code even attempts a decryption.
 *
 * Every ciphertext is additionally bound to the pref key that owns it: [aad] is
 * fed to the AES-GCM operation as associated data, so the authentication tag
 * only verifies when the exact same [aad] is supplied on decrypt. A ciphertext
 * moved between keys therefore fails decryption (not just the MAC check).
 *
 * The values held outside the preferences file (the markers, the generation, the
 * deadline, the clock floor and the clock anchor) are answered as missing only when none is
 * recorded: a read that failed throws.
 */
interface PrefsCrypto {
    /** Encrypts [data] bound to [aad], returning (ciphertext, iv). */
    fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray>

    /** Decrypts [ciphertext] produced by [encrypt] with the same [iv] and [aad]. */
    fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray

    /** Keyed-MAC over [data] under a keystore-held key. */
    fun hmac(data: ByteArray): ByteArray

    /**
     * True when the marker set by [anchorState] exists. The marker lives outside
     * the preferences file, so deleting that file cannot remove it.
     */
    fun isStateAnchored(): Boolean = false

    /** Records, outside the preferences file, that protected state has been written. */
    fun anchorState() {}

    /**
     * The write generation recorded outside the preferences file, or null when
     * none is recorded. Each protected write raises it after the file commit, so
     * a preferences file that carries a lower generation is an older copy.
     */
    fun stateGeneration(): Long? = null

    /** Raises the generation recorded outside the preferences file to [generation]. */
    fun recordStateGeneration(generation: Long) {}

    /**
     * True when the marker set by [recordLiveArmed] exists: the last saved
     * config was armed and not in Dry-Run. Like [isStateAnchored] it lives
     * outside the preferences file, so deleting or corrupting the stored
     * config cannot clear it.
     */
    fun isLiveArmed(): Boolean = false

    /** Sets ([live] true) or clears the marker read by [isLiveArmed]. */
    fun recordLiveArmed(live: Boolean) {}

    /**
     * True when a tamper response found by a stored-value check is recorded as
     * unanswered. The mark lives outside the preferences file, so clearing or
     * editing any stored file cannot remove it. Throws when the mark cannot be
     * read: a failed read is not "answered".
     */
    fun isTamperPending(): Boolean = false

    /**
     * Records that a tamper response is pending, durably when it returns. A
     * stored-value read can find tamper on the main thread, so this must not
     * generate a new Keystore key. Throws when the mark cannot be recorded,
     * changing nothing.
     */
    fun recordTamperPending() {}

    /**
     * Records that the pending tamper response was answered. Throws when it
     * cannot be recorded, leaving the mark pending.
     */
    fun answerTamperPending() {}

    /**
     * The running wipe countdown's deadline recorded by [recordWipeDeadline],
     * or null when none is recorded. It lives outside the preferences file, so
     * editing, deleting or restoring that file cannot move the deadline.
     */
    fun wipeDeadline(): Long? = null

    /**
     * The mode recorded with [wipeDeadline]: true when the countdown runs real,
     * false when simulated, null when no mode is recorded for it (none yet, or an
     * earlier version). It lives in the Keystore, so neither the settings file nor
     * the device-protected countdown record can change it.
     */
    fun wipeDeadlineLive(): Boolean? = null

    /**
     * Records [deadline] and, when known, its [live] mode for [wipeDeadline]; 0
     * removes the record and its mode, and the one already recorded changes nothing.
     * A failure keeps the earlier record.
     */
    fun recordWipeDeadline(deadline: Long, live: Boolean? = null) {}

    /**
     * The highest monotonic clock anchor recorded by [recordClockFloor], or
     * null when none is. It lives outside the preferences file, so putting back
     * an older clock anchor there cannot move the timeline below it.
     */
    fun clockFloor(): Long? = null

    /** Raises the value read by [clockFloor] to [floor]; a lower value is ignored. */
    fun recordClockFloor(floor: Long) {}

    /**
     * The latest clock anchor recorded by [recordRefusedClockAnchor], or null
     * when none is. It lives outside the preferences file, which refused it.
     */
    fun refusedClockAnchor(): ClockAnchor? = null

    /** Records [anchor] for [refusedClockAnchor]; one with a lower reading is ignored. A failure keeps the earlier record. */
    fun recordRefusedClockAnchor(anchor: ClockAnchor) {}
}

/** A monotonic clock [reading], with the elapsed realtime and the boot id (null when it cannot be read) of that moment. */
data class ClockAnchor(val reading: Long, val elapsed: Long, val bootId: String?)
