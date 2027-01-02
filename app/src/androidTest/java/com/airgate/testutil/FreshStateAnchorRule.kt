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

import java.security.KeyStore
import org.junit.rules.ExternalResource

/**
 * Drops the state-anchor alias before each test. The alias is shared by the
 * whole app, so an anchor left by an earlier test would read a cleared
 * preferences file as deleted state. It also drops the markers of a pending
 * tamper response, so a tamper left by an earlier test does not reach the next.
 * On a device, clearing app data removes the file and the aliases together. A
 * test with its own preferences file uses [PrivateKeystoreCrypto], so that no
 * shared alias reaches it.
 */
class FreshStateAnchorRule : ExternalResource() {
    override fun before() {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.run {
            deleteEntry("AirgateStateAnchor")
            aliases().toList().filter { it.startsWith("AirgateLiveArmed") }.forEach { deleteEntry(it) }
            aliases().toList().filter { it.startsWith("AirgateStateGen.") }.forEach { deleteEntry(it) }
            aliases().toList().filter { it.startsWith("AirgateWipeDeadline.") }.forEach { deleteEntry(it) }
            aliases().toList().filter {
                it.startsWith("AirgateTamperInit") || it.startsWith("AirgateTamperClear")
            }.forEach { deleteEntry(it) }
        }
    }
}
