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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig

/**
 * The stored config for a screen. Read on the main thread when that read
 * stores nothing; a read that must first store the live-armed marker runs on
 * the write thread instead, and this is null until it arrives.
 */
@Composable
fun rememberStoredConfig(repository: SecurityStateRepository): AppConfig? {
    var config by remember(repository) { mutableStateOf(repository.getConfigWithoutRepair()) }
    if (config == null) {
        LaunchedEffect(repository) { config = SecurityStateRepository.write { repository.getConfig() } }
    }
    return config
}
