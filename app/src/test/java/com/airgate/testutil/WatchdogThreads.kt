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

package com.airgate.testutil

import com.airgate.service.WatchdogService
import org.junit.Assert.assertFalse
import org.robolectric.android.controller.ServiceController

private val WATCHDOG_THREADS = setOf("watchdog-enforcement", "watchdog-audit", "watchdog-receivers")

/**
 * Destroys the service and waits for its threads: work still running when the
 * test ends would block in a preferences commit, holding the store lock, once
 * Robolectric resets the loopers.
 */
fun ServiceController<WatchdogService>.destroyAndWait() {
    destroy()
    Thread.getAllStackTraces().keys.filter { it.name in WATCHDOG_THREADS }.forEach {
        it.join(10_000)
        assertFalse("${it.name} still runs", it.isAlive)
    }
}
