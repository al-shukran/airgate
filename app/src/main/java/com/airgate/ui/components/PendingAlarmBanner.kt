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

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import com.airgate.domain.model.PendingAlarm
import com.airgate.ui.theme.ClearAirType

/**
 * The persistent, in-app alarm banner: the belt-and-suspenders surface that
 * guarantees an alarm raised while every real-time surface was silent (notifications
 * denied, background activity start suppressed) is still presented to the owner when
 * they open the app. It has no dismiss control — the only way past it is the Armed
 * PIN acknowledgment the caller wires to [onAcknowledge].
 */
@Composable
fun PendingAlarmBanner(
    pendingAlarm: PendingAlarm,
    onAcknowledge: () -> Unit
) {
    Island(modifier = Modifier.fillMaxWidth(), style = IslandStyle.Wash) {
        Text(
            text = if (pendingAlarm.isCountdown)
                "WIPE COUNTDOWN ACTIVE"
            else
                "SECURITY ALARM — ACTION REQUIRED",
            style = ClearAirType.label,
            color = MaterialTheme.colorScheme.onErrorContainer
        )
        Text(
            text = "${pendingAlarm.category} — ${pendingAlarm.description}",
            style = ClearAirType.body,
            color = MaterialTheme.colorScheme.onSurface
        )
        PrimaryActionButton(
            text = if (pendingAlarm.isCountdown) "Disarm & Cancel Wipe" else "Acknowledge with Armed PIN",
            onClick = onAcknowledge,
            style = CapsuleStyle.Danger
        )
    }
}
