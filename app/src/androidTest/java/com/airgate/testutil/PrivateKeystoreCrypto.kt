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

import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.crypto.PrefsCrypto
import java.util.UUID

/**
 * [PrefsCrypto] for a test that has its own preferences file: real Android
 * Keystore keys, and records beside them (state anchor, write generation, wipe
 * deadline, clock floor, live-armed marker) that are this instance's own. The
 * app, its running watchdog and other tests write the app's records at any
 * time, so a store that shared them could see its wipe deadline or the tamper
 * flag change between two reads. Stores over one file share one instance.
 */
// A non-default MAC key alias gives the KeystoreManager its own records.
class PrivateKeystoreCrypto :
    PrefsCrypto by KeystoreManager(hmacKeyAlias = "AirgateTestHmac.${UUID.randomUUID()}") {

    // KeystoreManager has one anchor alias for every MAC key, so it is held here.
    @Volatile
    private var anchored = false

    override fun isStateAnchored(): Boolean = anchored

    override fun anchorState() {
        anchored = true
    }
}
