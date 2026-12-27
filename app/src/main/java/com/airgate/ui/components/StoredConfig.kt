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

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import kotlinx.coroutines.delay

private const val READ_RETRY_MS = 1_000L

/** Reads the stored config on the write thread, again every second while the Keystore cannot read it. */
suspend fun awaitStoredConfig(repository: SecurityStateRepository): AppConfig {
    while (true) {
        SecurityStateRepository.write { repository.readConfig() }?.let { return it }
        delay(READ_RETRY_MS)
    }
}

/**
 * What [read] returns, for a screen: null while the Keystore cannot answer it, and
 * then read again every second. A failed read is no value, so nothing of it is kept.
 */
@Composable
fun <T : Any> rememberRead(repository: SecurityStateRepository, read: () -> T): MutableState<T?> {
    val state = remember(repository) { mutableStateOf(repository.readNow(read)) }
    LaunchedEffect(repository, state.value == null) {
        while (state.value == null) {
            delay(READ_RETRY_MS)
            state.value = repository.readNow(read)
        }
    }
    return state
}

/**
 * The stored config for a screen. Read on the main thread when that read
 * stores nothing; a read that must first store the live-armed marker runs on
 * the write thread instead, and this is null until it arrives. A screen that
 * only shows the config gets the strict fallbacks while the Keystore cannot read
 * it; one that saves changes made to it ([forEditing]) waits for the stored
 * values, so no fallback is ever saved as a setting.
 */
@Composable
fun rememberStoredConfig(repository: SecurityStateRepository, forEditing: Boolean = false): AppConfig? {
    var config by remember(repository) { mutableStateOf(repository.getConfigWithoutRepair()) }
    if (config == null) {
        LaunchedEffect(repository) {
            config = if (forEditing) awaitStoredConfig(repository) else SecurityStateRepository.write { repository.getConfig() }
        }
    }
    return config
}
