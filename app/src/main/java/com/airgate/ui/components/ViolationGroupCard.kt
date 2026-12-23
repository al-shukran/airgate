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

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.ScoringGroup
import com.airgate.domain.model.ViolationType
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.clearAir

/**
 * Card for a scoring group listing its per-violation-type counts. When [active] is
 * true the group was claimed today and renders with the "Detected today" subtitle,
 * its point on a pill of [pointTone] and dots in [statusColor]; otherwise it renders
 * as history on a dim island in muted colors.
 */
@Composable
fun ViolationGroupCard(
    group: ScoringGroup,
    entries: List<Map.Entry<ViolationType, Int>>,
    repository: SecurityStateRepository,
    active: Boolean,
    statusColor: Color,
    pointTone: PillTone
) {
    val scheme = MaterialTheme.colorScheme
    Island(modifier = Modifier.fillMaxWidth(), style = if (active) IslandStyle.Plain else IslandStyle.Dim) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = group.displayName,
                    style = ClearAirType.rowTitle,
                    color = if (active) scheme.onSurface else scheme.onSurfaceVariant
                )
                if (active) {
                    Text(text = "Detected today", style = ClearAirType.small, color = scheme.onSurfaceVariant)
                }
            }
            if (active) {
                Pill(text = "+1 pt", tone = pointTone)
            } else {
                Text(text = "0 pts", style = ClearAirType.meta, color = scheme.onSurfaceVariant)
            }
        }

        HorizontalDivider(color = scheme.outlineVariant)

        entries.forEach { (vt, count) ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .background(if (active) statusColor else MaterialTheme.clearAir.ink3, CircleShape)
                )
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = vt.description,
                        style = ClearAirType.body,
                        color = if (active) scheme.onSurface else scheme.onSurfaceVariant
                    )
                    val reason = repository.getVtReason(vt)
                    if (reason != null && reason != vt.description) {
                        Text(text = reason, style = ClearAirType.small, color = scheme.onSurfaceVariant)
                    }
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text(text = "$count×", style = ClearAirType.value, color = scheme.onSurfaceVariant)
            }
        }
    }
}
