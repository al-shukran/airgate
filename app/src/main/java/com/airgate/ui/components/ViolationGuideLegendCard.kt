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
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.airgate.ui.theme.ClearAirType

/**
 * Compact legend explaining the pill system and scoring rules. Each pill is
 * paired with a one-line description so the list below reads without ambiguity.
 */
@Composable
fun ViolationGuideLegendCard(modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme

    Island(modifier = modifier.fillMaxWidth(), style = IslandStyle.Quiet) {
        LegendRow("Alarm", PillTone.Problem, "Full-screen alert with siren")
        LegendRow("Log only", PillTone.Neutral, "Recorded in Security Activity")
        LegendRow("1 pt", PillTone.Warning, "Adds threat score toward wipe")
        LegendRow("No pt", PillTone.Neutral, "No score impact")

        HorizontalDivider(color = scheme.outlineVariant)

        Text(
            text = "1 point per category per day",
            style = ClearAirType.rowTitle,
            color = scheme.onSurface
        )
        Text(
            text = "Wireless, USB and System Tamper each contribute at most one point every 24 hours.",
            style = ClearAirType.small,
            color = scheme.onSurfaceVariant
        )
    }
}

@Composable
private fun LegendRow(label: String, tone: PillTone, description: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Pill(text = label, tone = tone)
        Text(
            text = description,
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
