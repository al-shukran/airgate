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

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.ui.components.BackNavigationTopAppBar
import com.airgate.ui.components.BreachDetailsEmptyState
import com.airgate.ui.components.SectionLabel
import com.airgate.ui.components.ThreatScoreHeroCard
import com.airgate.ui.components.ViolationGroupCard
import com.airgate.ui.components.rememberRead
import com.airgate.ui.components.rememberStoredConfig
import com.airgate.ui.components.scoreTone
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.scoreColor

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BreachDetailsScreen(
    repository: SecurityStateRepository,
    onBack: () -> Unit,
    onNavigateToViolationGuide: () -> Unit
) {
    val vtCounts = repository.getAllVtCounts()
    val streak = repository.getStreak()
    // Read again on resume: the alarm screen acknowledges the alarm while this screen stays open.
    // Null while it cannot be read: an alarm may be pending then.
    var alarmPending by rememberRead(repository) { repository.getPendingAlarm() != null }
    LifecycleResumeEffect(repository) {
        alarmPending = repository.readNow { repository.getPendingAlarm() != null }
        onPauseOrDispose {}
    }
    val storedConfig = rememberStoredConfig(repository) ?: return
    val config = repository.getConfigWithoutRepair() ?: storedConfig

    val isViolated = streak > 0
    val statusColor = MaterialTheme.colorScheme.scoreColor(streak, config.wipeThreshold)
    val progressFraction = (streak.toFloat() / config.wipeThreshold.toFloat()).coerceIn(0f, 1f)
    val pointTone = scoreTone(streak, config.wipeThreshold)

    val groupedVts = vtCounts.entries.groupBy { it.key.scoringGroup }
    val currentGrouped = groupedVts.filter { (group, _) -> repository.isScoringGroupClaimedToday(group) }
    val previousGrouped = groupedVts.filter { (group, _) -> !repository.isScoringGroupClaimedToday(group) }

    Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        topBar = {
            BackNavigationTopAppBar(
                title = "Security Activity",
                onBack = onBack
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 20.dp)
                .verticalScroll(rememberScrollState())
                .padding(top = 4.dp, bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            ThreatScoreHeroCard(
                streak = streak,
                wipeThreshold = config.wipeThreshold,
                isViolated = isViolated,
                isEnabled = config.isEnabled,
                statusColor = statusColor,
                progressFraction = progressFraction,
                alarmPending = alarmPending != false
            )

            if (currentGrouped.isNotEmpty()) {
                SectionLabel("ACTIVE CATEGORIES")

                currentGrouped.forEach { (group, entries) ->
                    ViolationGroupCard(
                        group = group,
                        entries = entries,
                        repository = repository,
                        active = true,
                        statusColor = statusColor,
                        pointTone = pointTone
                    )
                }
            }

            if (previousGrouped.isNotEmpty()) {
                SectionLabel("INACTIVE CATEGORIES")

                previousGrouped.forEach { (group, entries) ->
                    ViolationGroupCard(
                        group = group,
                        entries = entries,
                        repository = repository,
                        active = false,
                        statusColor = statusColor,
                        pointTone = pointTone
                    )
                }
            }

            if (currentGrouped.isEmpty() && previousGrouped.isEmpty()) {
                BreachDetailsEmptyState()
            }

            TextButton(
                onClick = onNavigateToViolationGuide,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "What triggers a violation?",
                    style = ClearAirType.rowTitle
                )
            }
        }
    }
}
