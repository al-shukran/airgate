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
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airgate.ui.theme.ClearAirType

private const val ALARM_PENDING_SENTENCE = "An alarm is pending. Clear it on Home with your Armed PIN."

/** Hero card summarizing the accumulated threat score against the wipe threshold. */
@Composable
fun ThreatScoreHeroCard(
    streak: Int,
    wipeThreshold: Int,
    isViolated: Boolean,
    isEnabled: Boolean,
    statusColor: Color,
    progressFraction: Float,
    alarmPending: Boolean = false
) {
    val scheme = MaterialTheme.colorScheme
    Island(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.Top
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SectionLabel("THREAT SCORE")
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "$streak",
                        style = ClearAirType.score.copy(fontSize = 38.sp, lineHeight = 44.sp),
                        color = statusColor,
                        modifier = Modifier.alignByBaseline()
                    )
                    Text(
                        text = "/ $wipeThreshold pts",
                        style = ClearAirType.meta,
                        color = scheme.onSurfaceVariant,
                        modifier = Modifier.alignByBaseline()
                    )
                }
            }
            Pill(
                text = when {
                    alarmPending -> "Alarm Pending"
                    isViolated -> "At Risk"
                    isEnabled -> "All Clear"
                    else -> "Paused"
                },
                tone = when {
                    // An alarm that added no point leaves the score clean.
                    alarmPending -> PillTone.Problem
                    isViolated -> scoreTone(streak, wipeThreshold)
                    isEnabled -> PillTone.Confirmed
                    else -> PillTone.Neutral
                }
            )
        }

        LinearProgressIndicator(
            progress = { progressFraction },
            modifier = Modifier
                .fillMaxWidth()
                .height(8.dp)
                .background(scheme.outlineVariant, CircleShape),
            color = statusColor,
            trackColor = Color.Transparent,
            drawStopIndicator = {}
        )

        Text(
            text = when {
                alarmPending && !isEnabled -> "$ALARM_PENDING_SENTENCE Protection is paused."
                alarmPending -> ALARM_PENDING_SENTENCE
                isViolated -> "Breach activity has accumulated threat weight. Review the active categories below."
                isEnabled -> "No active threats. All protection vectors are within safe bounds."
                else -> "No threat points are recorded. Protection is paused."
            },
            style = ClearAirType.small,
            color = scheme.onSurfaceVariant
        )
    }
}
