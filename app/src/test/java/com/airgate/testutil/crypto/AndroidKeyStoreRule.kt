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

import com.airgate.data.crypto.KeystoreManager
import com.airgate.testutil.drainProtectedWrites
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runners.model.Statement

/**
 * Installs the fake `AndroidKeyStore` JCE provider ([FakeAndroidKeyStore]) before
 * every test that exercises the real [com.airgate.data.crypto.KeystoreManager].
 * Robolectric does not provide the platform AndroidKeyStore on the JVM, so any
 * test that builds a [com.airgate.data.repository.SecurityStateRepository] with
 * the default AndroidKeyStore-backed crypto must declare this rule.
 *
 * Each test starts from fresh (empty) preferences, so the rule also drops the
 * state-anchor alias: on a device, clearing app data removes both together, and
 * an anchor left over from an earlier test would read the empty file as deleted
 * state.
 */
class AndroidKeyStoreRule : TestRule {
    override fun apply(base: Statement, description: Description): Statement =
        object : Statement() {
            override fun evaluate() {
                reset()
                try {
                    base.evaluate()
                } finally {
                    drainProtectedWrites()
                }
            }
        }

    /** The keystore of a new install; also for a test that goes through several. */
    fun reset() {
        // A write an earlier test left on the write thread lands before the keystore is reset.
        drainProtectedWrites()
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.failLookups(false)
        FakeAndroidKeyStore.failKeyUse(false)
        FakeAndroidKeyStore.failSpareKey(null)
        FakeAndroidKeyStore.Registry.failNextRead.clear()
        FakeAndroidKeyStore.Registry.damaged.clear()
        FakeAndroidKeyStore.Registry.onGenerate = {}
        KeystoreManager.keyReplaced.set(false)
        FakeAndroidKeyStore.Registry.keys.remove("AirgateStateAnchor")
        // The PIN key goes with the PIN record, as on a device whose app data is cleared.
        FakeAndroidKeyStore.Registry.keys.remove("AirgatePinKey")
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateLiveArmed") }
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateStateGen.") }
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateWipeDeadline.") }
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateClockFloor.") }
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateClockAnchor.") }
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateTamperInit") }
        FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateTamperClear") }
        // The app's own keys exist before any screen runs.
        KeystoreManager()
        FakeAndroidKeyStore.clearGeneratedOn()
    }
}
