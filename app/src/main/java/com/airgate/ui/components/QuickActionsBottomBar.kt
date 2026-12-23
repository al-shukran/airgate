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

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.unit.dp
import com.airgate.R
import com.airgate.Screen

/**
 * Quick Actions rendered as a persistent bottom tab bar on the paper background: a
 * hairline separator, navigation-bar inset, and equal-width items. Items are
 * [QuickActionNavItem] so the ripple covers the whole cell, MUI-style.
 */
@Composable
fun QuickActionsBottomBar(
    currentScreen: Screen,
    onSelect: (Screen) -> Unit,
    enabled: Boolean = true
) {
    Surface(
        color = MaterialTheme.colorScheme.background,
        contentColor = MaterialTheme.colorScheme.onSurface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
        ) {
            HorizontalDivider(thickness = 1.dp, color = MaterialTheme.colorScheme.outlineVariant)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp)
                    .selectableGroup()
            ) {
                quickActionTabs.forEach { tab ->
                    QuickActionNavItem(
                        selected = currentScreen.parentTab == tab.screen,
                        enabled = enabled,
                        onClick = { onSelect(tab.screen) },
                        icon = ImageVector.vectorResource(tab.icon),
                        label = tab.label,
                        testTag = tab.testTag
                    )
                }
            }
        }
    }
}

/** The tab a screen belongs to: the PIN gate and Change PIN have none of their own. */
private val Screen.parentTab: Screen
    get() = when (this) {
        Screen.AUTH_PIN -> Screen.DASHBOARD
        Screen.PIN_MANAGEMENT -> Screen.SETTINGS
        else -> this
    }

private data class QuickActionTab(
    val screen: Screen,
    val label: String,
    @DrawableRes val icon: Int,
    val testTag: String
)

private val quickActionTabs = listOf(
    QuickActionTab(Screen.DASHBOARD, "Home", R.drawable.ic_home, "tabDashboard"),
    QuickActionTab(Screen.BREACH_DETAILS, "Activity", R.drawable.ic_shield, "tabActivity"),
    QuickActionTab(Screen.SETTINGS, "Settings", R.drawable.ic_gear, "tabSettings"),
    QuickActionTab(Screen.VIOLATION_GUIDE, "Guide", R.drawable.ic_warn, "tabGuide")
)
