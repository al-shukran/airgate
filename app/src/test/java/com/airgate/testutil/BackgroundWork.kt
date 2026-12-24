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

import android.app.Application
import com.airgate.data.repository.SecurityStateRepository
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.robolectric.TestLifecycleApplication
import java.lang.reflect.Method

private const val TIMEOUT_MS = 20_000L

/** Threads the app starts for one piece of work, such as a receiver's. */
private val WORK_THREADS = Regex("Thread-\\d+|grace-wipe|locked-countdown")

private fun busyThreads(): List<String> = Thread.getAllStackTraces().filter { (thread, stack) ->
    thread !== Thread.currentThread() && (
        thread.name.matches(WORK_THREADS) ||
            thread.name.startsWith("DefaultDispatcher-worker") && stack.any { it.className.startsWith("com.airgate.") }
        )
}.map { it.key.name }

private fun drainWrites() = runBlocking { withTimeout(TIMEOUT_MS) { SecurityStateRepository.write { } } }

/**
 * Waits for the background work started so far: receiver and other one-off
 * threads, coroutines off the main thread and protected writes. The threads of a
 * service end with it, see [destroyAndWait].
 */
fun awaitBackgroundWork() {
    val deadline = System.nanoTime() + TIMEOUT_MS * 1_000_000
    while (true) {
        // A write can start a thread and a thread can queue a write.
        drainWrites()
        if (busyThreads().isEmpty()) {
            drainWrites()
            if (busyThreads().isEmpty()) return
        }
        check(System.nanoTime() < deadline) { "background work still runs: ${busyThreads()}" }
        Thread.sleep(5)
    }
}

/**
 * The application of every Robolectric test (robolectric.properties). Work still
 * running when a test ends would block in a preferences commit, holding the store
 * lock, once Robolectric resets the loopers, and hang a later test.
 */
class AwaitingTestApplication : Application(), TestLifecycleApplication {
    override fun beforeTest(method: Method) {}
    override fun prepareTest(test: Any) {}
    override fun afterTest(method: Method) = awaitBackgroundWork()
}
