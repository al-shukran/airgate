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

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.airgate.ui.theme.ClearAirType

/**
 * Title/subtitle row with the status word on a pill: confirmed when [isOk], a problem otherwise.
 * The pill moves under the text instead of squeezing it until a word breaks.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FriendlyStatusRow(title: String, subtitle: String, status: String, isOk: Boolean = true) {
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(text = title, style = ClearAirType.rowTitle, color = MaterialTheme.colorScheme.onSurface)
            Text(text = subtitle, style = ClearAirType.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Pill(text = status, tone = if (isOk) PillTone.Confirmed else PillTone.Problem)
    }
}
