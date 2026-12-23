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

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.unit.dp
import com.airgate.R
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.WipePalette

/** What the wipe does, and no more: a factory reset formats the data partition; FRP data is opt-in. */
@Composable
fun WipeActionsPanel(dryRun: Boolean, includeFrpData: Boolean) {
    val actions = listOfNotNull(
        "Factory reset that erases all data in internal storage",
        "Dhizuku device admin policy enforcement",
        "Factory Reset Protection (FRP) data clear".takeIf { includeFrpData },
        "User Profile & Master encryption keys purged"
    )

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = WipePalette.container.copy(alpha = 0.6f),
        border = BorderStroke(1.dp, WipePalette.panelBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            SectionLabel(
                text = if (dryRun) "SIMULATED DESTRUCTIVE ACTIONS" else "DESTRUCTIVE ACTIONS",
                color = WipePalette.detailText
            )

            Spacer(modifier = Modifier.height(12.dp))

            actions.forEachIndexed { index, action ->
                WipeActionRow(text = action)
                if (index < actions.lastIndex) {
                    HorizontalDivider(
                        color = WipePalette.panelBorder,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun WipeActionRow(text: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = ImageVector.vectorResource(R.drawable.ic_check),
            contentDescription = null,
            tint = WipePalette.beacon,
            modifier = Modifier.size(18.dp)
        )
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            text = text,
            modifier = Modifier.weight(1f),
            style = ClearAirType.small,
            color = WipePalette.headline
        )
    }
}
