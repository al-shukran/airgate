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

import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.indication
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentSize
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderState
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.clearAir

/** Title + hint + switch row used by every settings toggle card. */
@Composable
fun SettingToggleRow(
    title: String,
    hint: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String? = null
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 16.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(text = title, style = ClearAirType.rowTitle, color = MaterialTheme.colorScheme.onSurface)
            Text(text = hint, style = ClearAirType.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        ClearAirSwitch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = if (testTag != null) Modifier.testTag(testTag) else Modifier
        )
    }
}

/** A 46 x 28 switch with an 18 knob; Material's switch has fixed, larger dimensions. */
@Composable
fun ClearAirSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val off = MaterialTheme.clearAir.ink3
    val interactionSource = remember { MutableInteractionSource() }
    val knobStart by animateDpAsState(
        targetValue = if (checked) 23.dp else 5.dp,
        animationSpec = tween(durationMillis = 100),
        label = "switchKnob"
    )
    Box(
        modifier = modifier
            .minimumInteractiveComponentSize()
            .toggleable(
                value = checked,
                onValueChange = onCheckedChange,
                role = Role.Switch,
                interactionSource = interactionSource,
                indication = null
            )
            .wrapContentSize(Alignment.Center)
            .requiredSize(width = 46.dp, height = 28.dp)
            .background(if (checked) scheme.primary else scheme.surfaceVariant, CircleShape)
            .then(if (checked) Modifier else Modifier.border(1.5.dp, off, CircleShape)),
        contentAlignment = Alignment.CenterStart
    ) {
        Box(
            Modifier
                .offset { IntOffset(knobStart.roundToPx(), 0) }
                .size(18.dp)
                .indication(interactionSource, ripple(bounded = false, radius = 20.dp))
                .background(if (checked) scheme.onPrimary else off, CircleShape)
        )
    }
}

/**
 * The width of the widest word of [texts] in [style]: a narrower line cuts that word.
 * A FlowRow needs it as a minimum width, or it keeps items side by side and cuts words.
 */
@Composable
internal fun longestWordWidth(style: TextStyle, vararg texts: String): Dp {
    val measurer = rememberTextMeasurer()
    val merged = LocalTextStyle.current.merge(style)
    val width = texts.flatMap { it.split(' ') }.maxOf { measurer.measure(it, merged, softWrap = false).size.width }
    return with(LocalDensity.current) { width.toDp() }
}

/** A row title with its pill, which moves under the title when they do not fit on one line. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TitleAndPill(title: String, pill: @Composable () -> Unit) {
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = title,
            style = ClearAirType.rowTitle,
            color = MaterialTheme.colorScheme.onSurface,
            // Too narrow for the longest word beside the pill: the pill moves down.
            modifier = Modifier
                .weight(1f)
                .widthIn(min = longestWordWidth(ClearAirType.rowTitle, title))
                .align(Alignment.CenterVertically)
        )
        Box(modifier = Modifier.align(Alignment.CenterVertically)) { pill() }
    }
}

/** Title + current-value pill + hint + slider row used by every threshold card. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SliderSettingRow(
    title: String,
    hint: String,
    valueText: String,
    value: Float,
    valueRange: ClosedFloatingPointRange<Float>,
    steps: Int = 0,
    onValueChange: (Float) -> Unit,
    testTag: String? = null
) {
    val interactionSource = remember { MutableInteractionSource() }
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        TitleAndPill(title) { Pill(text = valueText, tone = PillTone.Neutral, style = ClearAirType.value) }
        Text(text = hint, style = ClearAirType.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Slider(
            value = value,
            valueRange = valueRange,
            steps = steps,
            onValueChange = onValueChange,
            interactionSource = interactionSource,
            thumb = { StopSliderThumb(interactionSource) },
            track = { StopSliderTrack(it) },
            modifier = Modifier.fillMaxWidth().height(40.dp).let { if (testTag != null) it.testTag(testTag) else it }
        )
    }
}

/** Ink thumb 22 with a 4 halo in the island colour, which cuts the track around it. */
@Composable
private fun StopSliderThumb(interactionSource: MutableInteractionSource) {
    val halo = MaterialTheme.colorScheme.surface
    val ink = MaterialTheme.colorScheme.onSurface
    Box(
        Modifier
            .size(22.dp)
            .indication(interactionSource, ripple(bounded = false, radius = 20.dp))
            .drawBehind { drawCircle(halo, radius = size.minDimension / 2 + 4.dp.toPx()) }
            .background(ink, CircleShape)
    )
}

/** Stop dots are drawn only for a slider with at most 10 values; 0 [steps] is a continuous slider. */
internal fun sliderStops(steps: Int): Int = if (steps in 1..8) steps + 2 else 0

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun StopSliderTrack(state: SliderState) {
    val rail = MaterialTheme.colorScheme.outlineVariant
    val ink = MaterialTheme.colorScheme.onSurface
    val stop = MaterialTheme.clearAir.ink3
    val rightToLeft = LocalLayoutDirection.current == LayoutDirection.Rtl
    Canvas(Modifier.fillMaxWidth().height(4.dp)) {
        fun at(fraction: Float) = Offset(size.width * if (rightToLeft) 1f - fraction else fraction, center.y)

        val range = state.valueRange
        val filled = ((state.value - range.start) / (range.endInclusive - range.start)).coerceIn(0f, 1f)
        drawLine(rail, at(0f), at(1f), strokeWidth = size.height, cap = StrokeCap.Round)
        drawLine(ink, at(0f), at(filled), strokeWidth = size.height, cap = StrokeCap.Round)
        val stops = sliderStops(state.steps)
        repeat(stops) { drawCircle(stop, radius = 1.5.dp.toPx(), center = at(it / (stops - 1f))) }
    }
}

/** One choice of a [SegmentedControl]. */
class Segment(val label: String, val selected: Boolean, val testTag: String, val onClick: () -> Unit)

/** One-of-several choices as one control: a raised track with the selected segment filled. */
@Composable
fun SegmentedControl(segments: List<Segment>, modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .background(scheme.surfaceVariant, RoundedCornerShape(14.dp))
            .padding(3.dp)
            .selectableGroup()
    ) {
        segments.forEach { segment ->
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .heightIn(min = 38.dp)
                    .clip(RoundedCornerShape(11.dp))
                    .background(if (segment.selected) scheme.primary else Color.Transparent)
                    .selectable(selected = segment.selected, onClick = segment.onClick, role = Role.RadioButton)
                    .testTag(segment.testTag)
                    .padding(horizontal = 8.dp, vertical = 10.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = segment.label,
                    style = ClearAirType.label,
                    color = if (segment.selected) scheme.onPrimary else scheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
            }
        }
    }
}
