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

package com.airgate.ui.alarm

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.annotation.GraphicsMode

/**
 * What the alarm reads between a disarm and its close. The v2 rule queues the continuation as the
 * main thread does; the older rule would run it on the write thread the moment the write ends,
 * before anything queued behind it.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AlarmActivityDisarmOrderTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    @Test
    fun aCountdownStartedRightAfterTheDisarmKeepsTheAlarmOpen() =
        assertStaysAfterTheDisarm { setSecurityState(SecurityState.COUNTDOWN_WIPE) }

    @Test
    fun aBreachRaisedRightAfterTheDisarmKeepsTheAlarmOpen() =
        assertStaysAfterTheDisarm { setPendingAlarm(PendingAlarm("USB", "USB data session detected", 1L, false)) }

    /** A disarm that cannot be stored shows the disarmed state before it puts the countdown back. */
    @Test
    fun aRecreatedAlarmDecidesUnderTheWipeLock() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repository = SecurityStateRepository(context)
        val alarm = Thread.currentThread()
        val disarmedShown = CountDownLatch(1)
        val recreated = CountDownLatch(1)
        val disarm = thread {
            synchronized(SecurityStateRepository.wipeTransitionLock) {
                repository.setSecurityState(SecurityState.ARMED_COMPLIANT)
                disarmedShown.countDown()
                // Until the alarm waits for the lock, or has decided without it.
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
                while (!alarm.waitsInAlarmActivity() && System.nanoTime() < deadline &&
                    !recreated.await(10, TimeUnit.MILLISECONDS)
                ) Unit
                repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
            }
        }
        assertTrue(disarmedShown.await(10, TimeUnit.SECONDS))
        val countdown = Intent(context, AlarmActivity::class.java).putExtra("is_countdown", true)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, countdown)
            .create(Bundle().apply { putBoolean("disarm_verified", true) })
        recreated.countDown()
        disarm.join()
        try {
            assertFalse(controller.get().isFinishing)
        } finally {
            controller.destroy()
        }
    }

    private fun Thread.waitsInAlarmActivity() =
        state == Thread.State.BLOCKED && stackTrace.firstOrNull()?.className == AlarmActivity::class.java.name

    /** Disarms a countdown with [next] queued right behind the disarm. */
    private fun assertStaysAfterTheDisarm(next: SecurityStateRepository.() -> Unit) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repository = SecurityStateRepository(context)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        val countdown = Intent(context, AlarmActivity::class.java).putExtra("is_countdown", true)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, countdown).setup()
        try {
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
            // The disarm waits for the wipe lock, so the next breach is queued behind it.
            val nextBreach = synchronized(SecurityStateRepository.wipeTransitionLock) {
                composeRule.onNodeWithText("Cancel Wipe").performClick()
                composeRule.waitUntil(15_000) {
                    composeRule.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().isEmpty()
                }
                SecurityStateRepository.writeAsync { repository.next() }
            }
            runBlocking { nextBreach.await() }
            composeRule.waitForIdle()

            assertFalse(controller.get().isFinishing)
            // The close was decided: a recreation is no longer treated as following a disarm.
            val saved = Bundle()
            controller.saveInstanceState(saved)
            assertFalse(saved.getBoolean("disarm_verified", true))
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private companion object {
        const val PIN = "246810"
    }
}
