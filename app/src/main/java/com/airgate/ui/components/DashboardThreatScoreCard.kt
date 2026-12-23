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

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.layout.FirstBaseline
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.layout.Placeable
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.airgate.domain.model.SecurityState
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.scoreColor
import kotlin.math.hypot
import kotlin.math.max

private val DialStroke = 10.dp

/**
 * The score over its line, centred in the ring as a pair. A line that would reach the ring
 * at a large font moves up into the space under the digits, which have no descenders.
 */
@Composable
private fun DialReading(content: @Composable () -> Unit) {
    Layout(content) { measurables, constraints ->
        val loose = constraints.copy(minWidth = 0, minHeight = 0)
        val (digits, line) = measurables.map { it.measure(loose) }
        val innerRadius = constraints.maxWidth / 2f - DialStroke.toPx()
        val reachesRing = hypot(line.width / 2f, (digits.height + line.height) / 2f) > innerRadius
        val tuck = if (reachesRing) digits.height - digits[FirstBaseline] else 0
        val width = max(digits.width, line.width)
        // Centred as a Column centres, to the pixel.
        fun x(placeable: Placeable) = Alignment.CenterHorizontally.align(placeable.width, width, layoutDirection)
        layout(width, digits.height + line.height) {
            digits.place(x(digits), 0)
            line.place(x(line), digits.height - tuck)
        }
    }
}

/** Hero threat score island: the meter towards the wipe threshold and the security state. */
@Composable
fun DashboardThreatScoreCard(
    streak: Int,
    wipeThreshold: Int,
    securityState: SecurityState,
    isEnabled: Boolean,
    alarmPending: Boolean = false,
    onNavigateToBreaches: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val strokeProgress = (streak.toFloat() / wipeThreshold.toFloat()).coerceIn(0f, 1f)
    val statusColor = scheme.scoreColor(
        score = streak,
        threshold = wipeThreshold,
        wiping = securityState == SecurityState.WIPING
    )
    // A paused watchdog is not armed; an alarm or countdown still shows.
    val paused = !isEnabled && securityState == SecurityState.ARMED_COMPLIANT

    Island(modifier = Modifier.fillMaxWidth()) {
        val centered = Modifier.align(Alignment.CenterHorizontally)

        SectionLabel("THREAT SCORE", centered)

        Box(
            contentAlignment = Alignment.Center,
            modifier = centered
                .size(168.dp)
                .clickable { onNavigateToBreaches() }
        ) {
            CircularProgressIndicator(
                progress = { 1f },
                modifier = Modifier.fillMaxSize(),
                color = scheme.outlineVariant,
                strokeWidth = DialStroke,
                strokeCap = StrokeCap.Round,
                trackColor = Color.Transparent
            )
            CircularProgressIndicator(
                progress = { strokeProgress },
                modifier = Modifier.fillMaxSize(),
                color = statusColor,
                strokeWidth = DialStroke,
                strokeCap = StrokeCap.Round,
                trackColor = Color.Transparent
            )
            DialReading {
                Text(text = "$streak", style = ClearAirType.score, color = statusColor)
                Text(
                    text = "of $wipeThreshold points",
                    style = ClearAirType.small,
                    color = scheme.onSurfaceVariant
                )
            }
        }

        Pill(
            text = if (paused) "PAUSED" else securityState.name.replace("_", " "),
            tone = when {
                // An alarm that added no point leaves the state compliant.
                alarmPending -> PillTone.Problem
                paused -> PillTone.Neutral
                securityState == SecurityState.ARMED_COMPLIANT -> scoreTone(streak, wipeThreshold)
                else -> PillTone.Problem
            },
            modifier = centered.clickable { onNavigateToBreaches() }
        )

        Text(
            text = "Tap the meter to review security activity",
            style = ClearAirType.small,
            color = scheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = centered
        )
    }
}
