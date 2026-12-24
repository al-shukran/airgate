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

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airgate.R
import com.airgate.domain.model.ScoringGroup
import com.airgate.domain.model.ViolationType
import com.airgate.ui.components.SectionLabel
import com.airgate.ui.components.ViolationGuideInfo
import com.airgate.ui.components.ViolationGuideItem
import com.airgate.ui.components.ViolationGuideLegendCard
import com.airgate.ui.theme.ClearAirType

/** Static catalogue of every detection, its trigger, and its alarm/point behavior. */
internal val guideItems: List<ViolationGuideInfo> = listOf(
    ViolationGuideInfo(
        violationType = ViolationType.WIFI_TRANSCEIVER_ENABLED,
        trigger = "The Wi-Fi transceiver is on \u2014 even with no network connected, with or without validated internet",
        alarmScreen = false,
        addsPoint = false,
        note = "Log entry only, for auditing. No alarm screen and no point."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.VALIDATED_NETWORK,
        trigger = "any validated internet is present \u2014 Wi-Fi, cellular, ethernet or Bluetooth PAN",
        alarmScreen = true,
        addsPoint = true
    ),
    ViolationGuideInfo(
        violationType = ViolationType.AIRPLANE_MODE_OFF,
        trigger = "airplane mode is off \u2014 including if it was already off when monitoring started",
        alarmScreen = true,
        addsPoint = true
    ),
    ViolationGuideInfo(
        violationType = ViolationType.BLUETOOTH_ACTIVITY,
        trigger = "Bluetooth is on \u2014 including if it was already on when monitoring started",
        alarmScreen = true,
        addsPoint = true,
        note = "Passive proximity events (device found / bond changed) are logged only."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.WIFI_HOTSPOT_ENABLED,
        trigger = "the Wi-Fi hotspot is on \u2014 including if it was already on when monitoring started",
        alarmScreen = true,
        addsPoint = true,
        note = "One already on at the first armed start after an update raises the alarm at every start, without a point, until it read as off for about two minutes in a row."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.NFC_ENABLED,
        trigger = "NFC is on \u2014 including if it was already on when monitoring started",
        alarmScreen = true,
        addsPoint = true,
        note = "One already on at the first armed start after an update raises the alarm at every start, without a point, until it read as off for about two minutes in a row."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.TETHERING_RNDIS,
        trigger = "USB tethering (RNDIS) is enabled",
        alarmScreen = true,
        addsPoint = true
    ),
    ViolationGuideInfo(
        violationType = ViolationType.USB_HOST_LINK,
        trigger = "a USB device enumerates as a host link (OTG)",
        alarmScreen = true,
        addsPoint = true,
        note = "Always enforced \u2014 a power-only charger or power bank is not a violation."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.USB_FUNCTION_NOT_NONE,
        trigger = "a USB data function is active \u2014 MTP, PTP, ADB, accessory or MIDI",
        alarmScreen = true,
        addsPoint = true,
        note = "Always enforced, independent of Block Debugging Features. Power-only charge sessions don't trigger it."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.ADB_ENABLED_FLIP,
        trigger = "ADB (USB debugging) is switched on",
        alarmScreen = true,
        addsPoint = true,
        note = "Ignored while Block Debugging Features is off (recovery/install mode)."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.OTG_ETHERNET_ATTACHED,
        trigger = "an ethernet adapter is attached",
        alarmScreen = true,
        addsPoint = true
    ),
    ViolationGuideInfo(
        violationType = ViolationType.DEVELOPER_OPTIONS_TOGGLE,
        trigger = "developer options are switched on",
        alarmScreen = true,
        addsPoint = true,
        note = "Ignored while Block Debugging Features is off."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.SYSTEM_CLOCK_CHANGED,
        trigger = "the system clock moves beyond the clock-skew tolerance",
        alarmScreen = true,
        addsPoint = true
    ),
    ViolationGuideInfo(
        violationType = ViolationType.SIM_STATE_CHANGED,
        trigger = "a SIM card is present on a slot",
        alarmScreen = true,
        addsPoint = true
    ),
    ViolationGuideInfo(
        violationType = ViolationType.DO_RESTRICTION_MISSING,
        trigger = "a device-protection restriction is missing or self-defense fails",
        alarmScreen = true,
        addsPoint = true,
        note = "Off by default \u2014 enable 'Device Protection Bypassed' alarms. A tampered app signature routes straight to the self-tamper response; lost Device Owner status raises an alarm and never wipes."
    ),
    ViolationGuideInfo(
        violationType = ViolationType.MONITOR_REGISTRATION_FAILED,
        trigger = "the network monitor's connectivity listener cannot be registered for a full minute \u2014 the fast detection path is down",
        alarmScreen = true,
        addsPoint = true,
        note = "Retries automatically with backoff; the 10-second radio polls keep running as a backstop."
    )
)

private val scoringGroupIcon: (ScoringGroup) -> Int = { group ->
    when (group) {
        ScoringGroup.WIRELESS -> R.drawable.ic_wifi
        ScoringGroup.USB -> R.drawable.ic_usb
        ScoringGroup.SYSTEM_TAMPER -> R.drawable.ic_shield
    }
}

/**
 * Plain-language reference of every violation: what triggers it, whether it shows the
 * full-screen alarm, and whether it adds a threat point. Grouped by scoring category,
 * with a search field that filters the catalogue live. Rendered as one tab inside [GuideScreen].
 */
@Composable
fun ViolationGuideContent() {
    var query by remember { mutableStateOf("") }
    var filterAlarmScreen by remember { mutableStateOf(false) }
    var filterLogOnly by remember { mutableStateOf(false) }
    var filterAddsPoint by remember { mutableStateOf(false) }
    var filterNoPoint by remember { mutableStateOf(false) }
    var guideExpanded by remember { mutableStateOf(true) }
    val normalized = query.trim()
    val isSearching = normalized.isNotEmpty()
    val anyBehaviorFilter = filterAlarmScreen || filterLogOnly || filterAddsPoint || filterNoPoint
    val isFiltering = isSearching || anyBehaviorFilter
    val filteredItems = guideItems.filter {
        (!anyBehaviorFilter || matchesBehaviorFilter(it, filterAlarmScreen, filterLogOnly, filterAddsPoint, filterNoPoint)) &&
            (!isSearching || matches(it, normalized))
    }

    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp)
            .verticalScroll(rememberScrollState())
            .padding(top = 4.dp, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Search, filters and legend; the 48 dp touch boxes of the chips and the toggle carry part of the gaps.
        Column {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                SearchField(query = query, onQueryChange = { query = it })

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    BehaviorChip("Alarm screen", filterAlarmScreen) { filterAlarmScreen = !filterAlarmScreen }
                    BehaviorChip("Log only", filterLogOnly) { filterLogOnly = !filterLogOnly }
                    BehaviorChip("Adds point", filterAddsPoint) { filterAddsPoint = !filterAddsPoint }
                    BehaviorChip("No point", filterNoPoint) { filterNoPoint = !filterNoPoint }
                }

                if (isFiltering) {
                    SectionLabel(
                        text = if (filteredItems.isEmpty()) "NO MATCHES" else "${filteredItems.size} MATCH${if (filteredItems.size == 1) "" else "ES"}",
                        modifier = Modifier.padding(bottom = 6.dp)
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { guideExpanded = !guideExpanded }
                    .heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionLabel(
                    text = "HOW TO READ THIS GUIDE",
                    modifier = Modifier.weight(1f)
                )
                Icon(
                    imageVector = ImageVector.vectorResource(if (guideExpanded) R.drawable.ic_up else R.drawable.ic_down),
                    contentDescription = if (guideExpanded) "Collapse guide" else "Expand guide",
                    tint = scheme.onSurface
                )
            }
            AnimatedVisibility(visible = guideExpanded) {
                ViolationGuideLegendCard(modifier = Modifier.padding(top = 8.dp))
            }
        }

        ScoringGroup.entries.forEach { group ->
            val items = filteredItems.filter { it.violationType.scoringGroup == group }
            if (items.isEmpty()) return@forEach

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = ImageVector.vectorResource(scoringGroupIcon(group)),
                    contentDescription = null,
                    tint = scheme.onSurface,
                    modifier = Modifier.size(24.dp)
                )
                SectionLabel(text = group.displayName, modifier = Modifier.weight(1f))
                Text(text = "${items.size}", style = ClearAirType.meta, color = scheme.onSurfaceVariant)
            }
            Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                items.forEach { item ->
                    ViolationGuideItem(info = item)
                }
            }
        }

        if (filteredItems.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = ImageVector.vectorResource(R.drawable.ic_search),
                    contentDescription = null,
                    tint = scheme.onSurface,
                    modifier = Modifier.size(28.dp)
                )
                Text(
                    text = "No violations match",
                    style = ClearAirType.rowTitle,
                    color = scheme.onSurface
                )
                Text(
                    text = "Try a different search or clear the filters.",
                    style = ClearAirType.small,
                    color = scheme.onSurfaceVariant
                )
            }
        }

        if (!isFiltering) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 2.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = ImageVector.vectorResource(R.drawable.ic_shield),
                    contentDescription = null,
                    tint = scheme.onSurfaceVariant,
                    modifier = Modifier
                        .size(13.dp)
                        .padding(top = 1.dp)
                )
                Text(
                    text = "A wipe starts when the threat score reaches the wipe threshold. " +
                        "In Dry-Run mode the factory reset is simulated; with Dry-Run off the real reset executes.",
                    fontSize = 11.5.sp,
                    lineHeight = 15.sp,
                    color = scheme.onSurfaceVariant
                )
            }
        }
    }
}

/** The search field, 52 dp at least: Material's own text field stops at 56, so this decorates one. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SearchField(query: String, onQueryChange: (String) -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val interactionSource = remember { MutableInteractionSource() }
    val focused by interactionSource.collectIsFocusedAsState()
    val shape = RoundedCornerShape(16.dp)

    BasicTextField(
        value = query,
        onValueChange = onQueryChange,
        modifier = Modifier.fillMaxWidth(),
        textStyle = ClearAirType.body.copy(color = scheme.onSurface),
        cursorBrush = SolidColor(scheme.primary),
        singleLine = true,
        interactionSource = interactionSource,
        decorationBox = { innerTextField ->
            OutlinedTextFieldDefaults.DecorationBox(
                value = query,
                innerTextField = innerTextField,
                enabled = true,
                singleLine = true,
                visualTransformation = VisualTransformation.None,
                interactionSource = interactionSource,
                placeholder = {
                    Text(
                        "Search violations\u2026",
                        style = ClearAirType.body,
                        color = scheme.onSurfaceVariant
                    )
                },
                leadingIcon = {
                    Icon(
                        imageVector = ImageVector.vectorResource(R.drawable.ic_search),
                        contentDescription = null,
                        tint = scheme.onSurface
                    )
                },
                trailingIcon = {
                    if (query.isNotEmpty()) {
                        IconButton(onClick = { onQueryChange("") }) {
                            Icon(
                                imageVector = ImageVector.vectorResource(R.drawable.ic_x),
                                contentDescription = "Clear search",
                                tint = scheme.onSurface
                            )
                        }
                    }
                },
                contentPadding = OutlinedTextFieldDefaults.contentPadding(top = 14.dp, bottom = 14.dp),
                container = {
                    Box(
                        Modifier
                            .background(scheme.surfaceVariant, shape)
                            .border(
                                if (focused) 2.dp else 1.5.dp,
                                if (focused) scheme.onSurface else scheme.outline,
                                shape
                            )
                    )
                }
            )
        }
    )
}

@Composable
private fun BehaviorChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = { Text(label, style = ClearAirType.label) },
        modifier = Modifier.heightIn(min = 36.dp),
        shape = CircleShape,
        colors = FilterChipDefaults.filterChipColors(
            containerColor = scheme.surface,
            labelColor = scheme.onSurface,
            selectedContainerColor = scheme.primary,
            selectedLabelColor = scheme.onPrimary
        ),
        border = FilterChipDefaults.filterChipBorder(
            enabled = true,
            selected = selected,
            borderColor = scheme.outlineVariant
        )
    )
}

private fun matches(info: ViolationGuideInfo, query: String): Boolean {
    val haystack = listOf(
        info.violationType.description,
        info.violationType.scoringGroup.displayName,
        info.trigger,
        info.note.orEmpty()
    )
    return haystack.any { it.contains(query, ignoreCase = true) }
}

private fun matchesBehaviorFilter(
    info: ViolationGuideInfo,
    filterAlarmScreen: Boolean,
    filterLogOnly: Boolean,
    filterAddsPoint: Boolean,
    filterNoPoint: Boolean
): Boolean =
    (filterAlarmScreen && info.alarmScreen) ||
        (filterLogOnly && !info.alarmScreen) ||
        (filterAddsPoint && info.addsPoint) ||
        (filterNoPoint && !info.addsPoint)
