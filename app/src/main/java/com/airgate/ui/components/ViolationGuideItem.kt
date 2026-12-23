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
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.airgate.domain.model.ViolationType
import com.airgate.ui.theme.ClearAirType

/** Static description of one violation used by the guide screen. */
data class ViolationGuideInfo(
    val violationType: ViolationType,
    val trigger: String,
    val alarmScreen: Boolean,
    val addsPoint: Boolean,
    val note: String? = null
)

/** One violation of the Guide: its name, behaviour pills, trigger and optional note. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ViolationGuideItem(info: ViolationGuideInfo) {
    val scheme = MaterialTheme.colorScheme

    Island(modifier = Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            // The pills move under the title when both do not fit on one line.
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = info.violationType.description,
                    style = ClearAirType.rowTitle,
                    color = scheme.onSurface,
                    modifier = Modifier.padding(end = 12.dp)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Pill(
                        text = if (info.alarmScreen) "Alarm" else "Log only",
                        tone = if (info.alarmScreen) PillTone.Problem else PillTone.Neutral
                    )
                    Pill(
                        text = if (info.addsPoint) "1 pt" else "No pt",
                        tone = if (info.addsPoint) PillTone.Warning else PillTone.Neutral
                    )
                }
            }

            Text(text = info.trigger, style = ClearAirType.small, color = scheme.onSurface)

            info.note?.let { note ->
                Text(text = note, style = ClearAirType.small, color = scheme.onSurfaceVariant)
            }
        }
    }
}
