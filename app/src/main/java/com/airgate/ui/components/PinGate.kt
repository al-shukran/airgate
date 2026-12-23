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

package com.airgate.ui.components

import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.PinTry
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.StoredPin

/**
 * Result of resolving the armed-PIN gate for a security-sensitive action,
 * evaluated before any typed PIN is verified.
 *
 * The gate fails closed: a PIN that was never configured, or whose stored
 * material cannot be read, must never authorize an action.
 */
internal sealed class PinGateDecision {
    /** No PIN has ever been configured. The action is refused. */
    data object NoPinConfigured : PinGateDecision()

    /**
     * A PIN is configured but its stored material cannot be read or decoded
     * (tamper, corruption, a deleted keystore key). The action is refused.
     */
    data object PinUnreadable : PinGateDecision()

    /** The PIN could not be checked (a keystore error). The action is refused; a retry can succeed. */
    data object CheckFailed : PinGateDecision()

    /**
     * PIN material is available; the typed PIN must be verified against it.
     *
     * @property expectedHash the stored derived key
     * @property salt the per-install salt
     * @property iterations the PBKDF2 iteration count used to produce [expectedHash]
     * @property algorithm the PBKDF2 algorithm name used to produce [expectedHash]
     */
    data class Verify(
        val expectedHash: ByteArray,
        val salt: ByteArray,
        val iterations: Int,
        val algorithm: String
    ) : PinGateDecision()
}

/**
 * Resolves the armed-PIN gate from the stored PIN material.
 *
 * Returns [PinGateDecision.NoPinConfigured] when no PIN is on file,
 * [PinGateDecision.PinUnreadable] when a PIN exists but its material cannot be
 * read (never treated as authorization), [PinGateDecision.CheckFailed] when the
 * keystore failed, and [PinGateDecision.Verify] with the stored
 * hash/salt/iterations/algorithm when verification should proceed. Part of a
 * PIN try, so a failed read here does not count toward the outage response.
 */
internal fun resolvePinGate(repository: SecurityStateRepository): PinGateDecision = ProtectedPrefsStore.withoutOutageCount {
    when (val pin = repository.readPin()) {
        is StoredPin.NotSet -> PinGateDecision.NoPinConfigured
        is StoredPin.Lost -> PinGateDecision.PinUnreadable
        is StoredPin.CouldNotCheck -> PinGateDecision.CheckFailed
        // No attempt is accepted while the failed attempts or the lockout cannot be read.
        is StoredPin.Usable -> if (repository.readPinLockoutUntil() == null) {
            PinGateDecision.CheckFailed
        } else {
            PinGateDecision.Verify(
                expectedHash = pin.data.hash,
                salt = pin.data.salt,
                iterations = pin.data.iterations,
                algorithm = pin.data.algorithm
            )
        }
    }
}

/** Shown when no PIN is checked because the wrong ones cannot be counted ([PinTry.NotCounted]). */
internal const val PIN_NOT_COUNTED_MESSAGE =
    "The PIN was not checked: the count of wrong PINs cannot be saved now. Try again."

/**
 * Result of an unlock-screen PIN submit, resolved before any typed PIN is
 * verified.
 *
 * The unlock screen must agree with the verify dialog: a missing or unreadable
 * PIN is never a wrong guess (it must not feed the brute-force lockout) and
 * never an authorization. Only genuinely readable PIN material is verified
 * against.
 */
internal sealed class AuthPinSubmitDecision {
    /** The typed PIN verified against the stored material; the owner is authenticated. */
    data object Unlock : AuthPinSubmitDecision()

    /** The typed PIN did not match; the failure is counted ([PinTry.Wrong]). */
    data class IncorrectPin(val attempts: Int, val lockedUntil: Long?) : AuthPinSubmitDecision()

    /** A lockout started since the screen last read it; the typed PIN was not checked. */
    data class Locked(val until: Long) : AuthPinSubmitDecision()

    /** Wrong PINs cannot be counted now, so the typed PIN was not checked. */
    data object NotCounted : AuthPinSubmitDecision()

    /** No PIN is configured; the owner must set one before the app can be entered. */
    data object NoPinConfigured : AuthPinSubmitDecision()

    /** A PIN is configured but its material cannot be read; entry is blocked and nothing is counted. */
    data object PinUnreadable : AuthPinSubmitDecision()

    /** The typed PIN could not be checked (a keystore error); nothing is counted. */
    data object CheckFailed : AuthPinSubmitDecision()
}

/**
 * Decides what an unlock-screen submit does. Shares [resolvePinGate] with the
 * verify dialog so the two PIN entry points can never disagree, and checks the
 * PIN through [SecurityStateRepository.tryPin] like it. [verifyPin] is
 * injectable so the branch logic is exercised in pure-JVM tests without running
 * PBKDF2.
 */
internal fun decideAuthPinSubmit(
    repository: SecurityStateRepository,
    verifyPin: (String, ByteArray, ByteArray, Int, String) -> Boolean?,
    typedPin: String,
    onVerified: (PinGateDecision.Verify) -> Unit = {}
): AuthPinSubmitDecision {
    return when (val decision = resolvePinGate(repository)) {
        is PinGateDecision.NoPinConfigured -> AuthPinSubmitDecision.NoPinConfigured
        is PinGateDecision.PinUnreadable -> AuthPinSubmitDecision.PinUnreadable
        is PinGateDecision.CheckFailed -> AuthPinSubmitDecision.CheckFailed
        is PinGateDecision.Verify -> {
            val result = repository.tryPin {
                verifyPin(typedPin, decision.salt, decision.expectedHash, decision.iterations, decision.algorithm)
            }
            when (result) {
                is PinTry.Correct -> {
                    onVerified(decision)
                    AuthPinSubmitDecision.Unlock
                }
                is PinTry.Wrong -> AuthPinSubmitDecision.IncorrectPin(result.attempts, result.lockedUntil)
                is PinTry.Locked -> AuthPinSubmitDecision.Locked(result.until)
                is PinTry.NotCounted -> AuthPinSubmitDecision.NotCounted
                is PinTry.NotChecked -> AuthPinSubmitDecision.CheckFailed
            }
        }
    }
}

/**
 * Run after [typedPin] verified against [decision]: a record written with
 * older parameters (plain PBKDF2, fewer rounds) is re-hashed with the current
 * ones ([PinManager.hashNewPin]). The new hash is checked against the typed PIN
 * before it is saved, the save is one atomic write, and nothing is saved when
 * the stored record changed since [decision] was read. Any failure keeps the
 * old record, so the upgrade never locks the owner out. Runs PBKDF2: call it
 * off the main thread.
 */
internal fun upgradePinRecord(
    repository: SecurityStateRepository,
    pinManager: PinManager,
    typedPin: String,
    decision: PinGateDecision.Verify
) {
    if (!PinManager.needsUpgrade(decision.iterations, decision.algorithm)) return
    runCatching {
        val salt = pinManager.generateSalt()
        val hash = pinManager.hashNewPin(typedPin, salt, repository::releasePinKey)
        val checked = pinManager.verifyPin(typedPin, salt, hash, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        if (checked) {
            ProtectedPrefsStore.withoutOutageCount {
                repository.replacePinIfUnchanged(
                    decision.expectedHash, hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM
                )
            }
        }
    }
}
