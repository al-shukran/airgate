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

package com.airgate.data.repository

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Scoring-point claim dates, occurrence counts, alert limits and the legacy PIN
 * lockout values are protected: editing or deleting one latches tamper and
 * never suppresses a point or an alert, nor clears a lockout. Plain values of
 * earlier builds move over unchanged when a repository opens, and plain values
 * written after that are ignored.
 */
class ProtectedViolationRecordsTest {

    private val prefs = InMemorySharedPreferences()
    private var elapsed = 600_000L
    private val vt = ViolationType.WIFI_TRANSCEIVER_ENABLED
    private val group = vt.scoringGroup.name

    private fun repository() = SecurityStateRepository(prefs, JvmPrefsCrypto()) { elapsed }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `no record is stored in the clear`() {
        val repository = repository()
        repository.recordVtBreach(vt)
        repository.claimScoringGroupPoint(vt)
        repository.shouldTriggerAlarmAlert(vt, 3, 60)

        val plain = prefs.all.filter { (_, value) -> value !is String || !value.startsWith("enc:") }
        assertTrue("plain records: $plain", plain.keys.none { it.contains(vt.name) || it.contains(group) })
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an edited or deleted claim date latches tamper and does not block the point`() {
        for (change in listOf(edit("protected_sg_date_$group"), delete("protected_sg_date_$group"))) {
            val repository = freshRepository()
            assertTrue(repository.claimScoringGroupPoint(vt))
            assertFalse("the point is claimed for the day", repository.claimScoringGroupPoint(vt))

            change()

            assertTrue("the point must be claimable again", repository.claimScoringGroupPoint(vt))
            assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
        }
    }

    @Test
    fun `an edited or deleted alert count or time latches tamper and does not suppress alerts`() {
        val keys = listOf("protected_alert_count_${vt.name}", "protected_alert_timestamp_${vt.name}")
        for (change in keys.flatMap { listOf(edit(it), delete(it)) }) {
            val repository = freshRepository()
            repeat(2) { assertTrue(repository.shouldTriggerAlarmAlert(vt, 2, 60)) }
            assertFalse("the cap is reached", repository.shouldTriggerAlarmAlert(vt, 2, 60))

            change()

            assertTrue("alerts must not be suppressed", repository.shouldTriggerAlarmAlert(vt, 2, 60))
            assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
        }
    }

    @Test
    fun `an edited or deleted occurrence count or time latches tamper`() {
        val keys = listOf("protected_vt_count_${vt.name}", "protected_vt_last_timestamp_${vt.name}")
        for (change in keys.flatMap { listOf(edit(it), delete(it)) }) {
            val repository = freshRepository()
            repeat(3) { repository.recordVtBreach(vt) }
            assertEquals(3, repository.getVtCount(vt))

            change()
            repository.recordVtBreach(vt)

            assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
        }
    }

    @Test
    fun `a reset clears the records without raising tamper`() {
        val repository = repository()
        repository.recordVtBreach(vt)
        repository.claimScoringGroupPoint(vt)
        repository.shouldTriggerAlarmAlert(vt, 1, 60)

        repository.resetStreak()

        assertEquals(0, repository.getVtCount(vt))
        assertTrue(repository.claimScoringGroupPoint(vt))
        assertTrue(repository.shouldTriggerAlarmAlert(vt, 1, 60))
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an upgrade moves plain records over unchanged`() {
        prefs.edit()
            .putInt("vt_count_${vt.name}", 5)
            .putLong("vt_last_timestamp_${vt.name}", elapsed - 1_000L)
            .putLong("sg_date_$group", elapsed - 1_000L)
            .putInt("alert_count_${vt.name}", 2)
            .putLong("alert_timestamp_${vt.name}", elapsed - 1_000L)
            .putInt("pin_failed_attempts", 3)
            .putLong("pin_lockout_until", elapsed + 60_000L)
            .apply()

        val repository = repository()

        assertEquals(5, repository.getVtCount(vt))
        repository.recordVtBreach(vt)
        assertEquals("the moved occurrence time keeps the window open", 6, repository.getVtCount(vt))
        assertFalse("the claimed point stays claimed", repository.claimScoringGroupPoint(vt))
        assertFalse("the alert cap still holds", repository.shouldTriggerAlarmAlert(vt, 2, 60))
        assertEquals(3, repository.getPinFailedAttempts())
        assertEquals(elapsed + 60_000L, repository.getPinLockoutUntil())
        assertFalse("an upgrade raises no tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        val plain = listOf("vt_count_", "vt_last_timestamp_", "sg_date_", "alert_count_", "alert_timestamp_")
        assertTrue(
            prefs.all.keys.toString(),
            prefs.all.keys.none { key -> plain.any { key.startsWith(it) } || key == "pin_failed_attempts" || key == "pin_lockout_until" }
        )
    }

    @Test
    fun `deleting the moved PIN lockout latches tamper and keeps the lockout`() {
        prefs.edit().putInt("pin_failed_attempts", 4).putLong("pin_lockout_until", elapsed + 60_000L).apply()
        val repository = repository()

        prefs.edit().remove("pin_failed_attempts_protected").remove("pin_lockout_until_protected").apply()

        assertTrue(repository.getPinFailedAttempts() >= PinLockoutPolicy.MAX_ATTEMPTS)
        assertTrue(repository.getPinLockoutRemainingMs() > 0L)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `plain records written after the upgrade are ignored`() {
        val repository = repository()
        prefs.edit()
            .putLong("sg_date_$group", elapsed)
            .putInt("alert_count_${vt.name}", 99)
            .putLong("alert_timestamp_${vt.name}", elapsed)
            .apply()

        assertTrue(repository.claimScoringGroupPoint(vt))
        assertTrue(repository.shouldTriggerAlarmAlert(vt, 2, 60))
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `plain PIN failures written after a clean upgrade are ignored`() {
        val repository = repository()
        prefs.edit().putInt("pin_failed_attempts", 4).putLong("pin_lockout_until", elapsed + 3_600_000L).apply()

        assertEquals(0, repository.getPinFailedAttempts())
        assertEquals(0L, repository.getPinLockoutUntil())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a violation reason is protected and moves over`() {
        prefs.edit().putString("vt_reason_${vt.name}", "Missing: wifi").apply()
        val repository = repository()
        assertEquals("Missing: wifi", repository.getVtReason(vt))
        assertFalse(prefs.contains("vt_reason_${vt.name}"))

        repository.recordVtReason(vt, "Missing: bluetooth")
        prefs.edit().putString("protected_vt_reason_${vt.name}", "benign").commit()

        assertEquals(null, repository.getVtReason(vt))
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a plain marker is not trusted`() {
        prefs.edit()
            .putString("violation_records_protected", "1")
            .putLong("sg_date_$group", elapsed - 1_000L)
            .apply()

        assertFalse("the plain claim is moved, not dropped", repository().claimScoringGroupPoint(vt))

        // Removing the marker and planting an expired plain date does not reopen the point.
        prefs.edit().remove("violation_records_protected").putLong("sg_date_$group", -86_400_000L).apply()
        assertFalse(repository().claimScoringGroupPoint(vt))
    }

    @Test
    fun `a plain value under a protected PIN name does not stop the lockout moving`() {
        prefs.edit()
            .putInt("pin_failed_attempts", 5)
            .putLong("pin_lockout_until", elapsed + 60_000L)
            .putString("pin_failed_attempts_protected", "0")
            .putString("pin_lockout_until_protected", "0")
            .apply()

        val repository = repository()

        assertEquals(5, repository.getPinFailedAttempts())
        assertEquals(elapsed + 60_000L, repository.getPinLockoutUntil())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a move that fails at open raises no tamper and is retried`() {
        prefs.edit()
            .putInt("vt_count_${vt.name}", 5)
            .putInt("pin_failed_attempts", 3)
            .apply()
        val crypto = object : com.airgate.data.crypto.PrefsCrypto {
            val delegate = JvmPrefsCrypto()
            var failing = true
            override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> =
                if (failing) throw IllegalStateException("keystore busy") else delegate.encrypt(data, aad)
            override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray =
                delegate.decrypt(ciphertext, iv, aad)
            override fun hmac(data: ByteArray): ByteArray = delegate.hmac(data)
        }

        val failed = SecurityStateRepository(prefs, crypto) { elapsed }
        assertFalse("a failed move is not tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        assertEquals(5, failed.getVtCount(vt))
        assertEquals(3, failed.getPinFailedAttempts())

        crypto.failing = false
        val retried = SecurityStateRepository(prefs, crypto) { elapsed }
        assertEquals(5, retried.getVtCount(vt))
        assertEquals(3, retried.getPinFailedAttempts())
        assertFalse(prefs.contains("vt_count_${vt.name}"))
        assertFalse(prefs.contains("pin_failed_attempts"))
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private fun freshRepository(): SecurityStateRepository {
        prefs.edit().clear().commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        return repository()
    }

    /** Replaces a stored record with a plain value, as a file edit would. */
    private fun edit(key: String): () -> Unit = { prefs.edit().putString(key, "0").commit() }

    private fun delete(key: String): () -> Unit = { prefs.edit().remove(key).commit() }
}
