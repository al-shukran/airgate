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
 */package com.airgate.engine

import android.content.Context
import android.os.UserManager
import android.util.Log
import com.airgate.data.crypto.KeyCreation
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.WipeResult
import com.airgate.policy.WipeController
import com.airgate.service.LockedCountdownService

/**
 * Runs a wipe countdown after a restart while the phone is still locked
 * (before the first unlock), from the record in [LockedBootCountdown]. Nothing
 * else Airgate stores can be read then, so the detectors, the audit and the
 * alarm screens start at the first unlock; only the countdown keeps running.
 *
 *  - Time left: the exact alarm is set again for that time only. If it cannot
 *    be set, the first unlock reconciles the countdown and fails closed there.
 *    [LockedCountdownService] then saves the countdown's clock until the
 *    watchdog takes over, so another restart loses only a few seconds of it.
 *  - Deadline passed, real countdown: the wipe runs. The record has no MAC, so
 *    the mode kept in the Keystore decides whenever the Keystore holds one,
 *    whatever the record says, and the record's own flag only when the Keystore
 *    holds no mode. A refused wipe (the
 *    Device Owner may not answer before the first unlock) is tried again every
 *    [RETRY_MS] while the phone stays locked, and the first unlock runs it again.
 *  - Deadline passed, simulated countdown: nothing runs now; the first unlock
 *    records the simulated wipe.
 */
internal object LockedCountdown {
    const val RETRY_MS = 30_000L

    private const val TAG = "LockedCountdown"

    /** Name of the background thread that runs the locked countdown. */
    const val THREAD_NAME = "locked-countdown"

    /** Runs [task] off the main thread (the wipe is a binder call); replaced by tests. */
    internal var background: (Runnable) -> Unit = { Thread(it, THREAD_NAME).start() }

    /** Builds the wipe the locked path runs; replaced by tests. */
    internal var wipeFactory: (Context) -> (AppConfig) -> WipeResult = { context ->
        { config -> DhizukuManager(context).use { WipeController(context, it).executeWipe(config) } }
    }

    /** Builds the countdown record the locked path reads; replaced by tests. */
    internal var countdownFactory: (Context) -> LockedBootCountdown = { LockedBootCountdown(it) }

    fun isUserUnlocked(context: Context): Boolean =
        context.getSystemService(UserManager::class.java)?.isUserUnlocked ?: true

    fun run(context: Context) {
        val appContext = context.applicationContext
        val countdown = countdownFactory(appContext)
        run(countdown, GraceWipeScheduler(appContext), wipeFactory(appContext), ::keystoreLive)
        // After the alarm is set: a service that cannot start never stops the countdown.
        if ((countdown.pending()?.remainingMs ?: 0L) > 0L) {
            runCatching { LockedCountdownService.start(appContext) }
                .onFailure { Log.w(TAG, "The countdown clock is not saved before the first unlock", it) }
        }
    }

    fun run(
        countdown: LockedBootCountdown,
        scheduler: GraceWipeScheduler,
        wipe: (AppConfig) -> WipeResult,
        outsideLive: () -> Boolean? = ::keystoreLive
    ) {
        val pending = countdown.pending() ?: return
        if (pending.remainingMs > 0L) {
            scheduler.scheduleDelay(pending.remainingMs)
            return
        }
        // The record has no MAC: the mode kept in the Keystore decides whenever it holds
        // one, whatever the record's deadline or flag says; the flag counts only without one.
        val live = outsideLive() ?: pending.live
        if (live != true) return
        val result = wipe(AppConfig(dryRunMode = false, includeFRPData = pending.includeFrp))
        if (result != WipeResult.ACCEPTED) scheduler.scheduleDelay(RETRY_MS)
    }

    /**
     * The mode kept in the Keystore with the countdown deadline, or null when none is
     * recorded or the Keystore cannot be read now. The Keystore answers before the first
     * unlock; its keys are not bound to the lock-screen credential.
     */
    private fun keystoreLive(): Boolean? = runCatching {
        val crypto = KeystoreManager(creation = KeyCreation.NEVER)
        if (crypto.wipeDeadline() != null) crypto.wipeDeadlineLive() else null
    }.getOrNull()
}
