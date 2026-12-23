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

package com.airgate.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.ui.components.BackNavigationTopAppBar
import com.airgate.ui.theme.ClearAirType

private enum class GuideTab(val label: String) {
    PROTECTION_VECTORS("Protection Vectors"),
    VIOLATIONS("Violations")
}

/**
 * Multi-tab Guide screen. Owns only tab selection; each tab delegates to its own
 * single-purpose content composable ([ProtectionVectorsContent], [ViolationGuideContent])
 * so the screen itself stays a thin navigation container.
 */
@Composable
fun GuideScreen(
    repository: SecurityStateRepository,
    onBack: () -> Unit,
    initialTab: Int = 0
) {
    var selectedTab by remember { mutableIntStateOf(initialTab) }

    Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        topBar = {
            BackNavigationTopAppBar(title = "Guide", onBack = onBack)
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            GuideTabs(selected = selectedTab, onSelect = { selectedTab = it })
            when (GuideTab.entries[selectedTab]) {
                GuideTab.PROTECTION_VECTORS -> ProtectionVectorsContent(repository)
                GuideTab.VIOLATIONS -> ViolationGuideContent()
            }
        }
    }
}

/** Text tabs over a hairline. A label that does not fit beside the other moves to a new line, uncut. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GuideTabs(selected: Int, onSelect: (Int) -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Column(modifier = Modifier.padding(horizontal = 20.dp)) {
        FlowRow(
            modifier = Modifier
                .fillMaxWidth()
                .selectableGroup(),
            horizontalArrangement = Arrangement.spacedBy(24.dp)
        ) {
            GuideTab.entries.forEachIndexed { index, tab ->
                val isSelected = selected == index
                Column(
                    modifier = Modifier
                        .width(IntrinsicSize.Max)
                        .selectable(selected = isSelected, role = Role.Tab, onClick = { onSelect(index) })
                ) {
                    Box(modifier = Modifier.heightIn(min = 46.dp), contentAlignment = Alignment.Center) {
                        Text(
                            text = tab.label,
                            style = ClearAirType.rowTitle,
                            color = if (isSelected) scheme.onSurface else scheme.onSurfaceVariant
                        )
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(2.dp)
                            .background(if (isSelected) scheme.onSurface else Color.Transparent)
                    )
                }
            }
        }
        HorizontalDivider(color = scheme.outlineVariant)
    }
}
