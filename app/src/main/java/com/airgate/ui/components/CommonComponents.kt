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

import android.animation.ValueAnimator
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.airgate.R
import com.airgate.ui.theme.ClearAirType
import com.airgate.ui.theme.clearAir

/** Eyebrow: the section header used to label cards and groups across screens. */
@Composable
fun SectionLabel(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant
) {
    Text(
        text = text.uppercase(),
        style = ClearAirType.eyebrow,
        color = color,
        modifier = modifier
    )
}

/** Error line: a rose alert glyph leading the message. */
@Composable
fun ErrorText(message: String, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier.padding(start = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.Top
    ) {
        Icon(
            imageVector = ImageVector.vectorResource(R.drawable.ic_alert),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.error,
            modifier = Modifier
                .padding(top = 1.dp)
                .size(16.dp)
        )
        Text(
            text = message,
            style = ClearAirType.small,
            color = MaterialTheme.colorScheme.error
        )
    }
}

/** Emblem: the tile hosting a screen's glyph (e.g. the PIN screen hero). */
@Composable
fun HeroIconBadge(
    icon: ImageVector,
    modifier: Modifier = Modifier,
    contentDescription: String? = null
) {
    Box(
        modifier = modifier
            .size(56.dp)
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(16.dp)),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(24.dp)
        )
    }
}

/** Note: a filled block with a glyph and the text explaining a security detail. */
@Composable
fun InfoIconRow(
    text: String,
    modifier: Modifier = Modifier,
    icon: ImageVector = ImageVector.vectorResource(R.drawable.ic_shield),
    fill: Color = MaterialTheme.colorScheme.surfaceVariant,
    iconTint: Color = MaterialTheme.colorScheme.onSurface,
    textColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    textStyle: TextStyle = ClearAirType.small
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(fill, RoundedCornerShape(16.dp))
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.Top
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = iconTint,
            modifier = Modifier.size(20.dp)
        )
        Text(
            text = text,
            style = textStyle,
            color = textColor
        )
    }
}

enum class CapsuleStyle { Primary, Quiet, Line, Danger }

@Composable
private fun capsuleColors(style: CapsuleStyle): ButtonColors {
    val scheme = MaterialTheme.colorScheme
    val (container, content) = when (style) {
        CapsuleStyle.Primary -> scheme.primary to scheme.onPrimary
        CapsuleStyle.Quiet -> scheme.surfaceVariant to scheme.onSurface
        CapsuleStyle.Line -> Color.Transparent to scheme.onSurface
        CapsuleStyle.Danger -> scheme.error to scheme.onError
    }
    return ButtonDefaults.buttonColors(
        containerColor = container,
        contentColor = content,
        disabledContainerColor = scheme.surfaceVariant,
        disabledContentColor = MaterialTheme.clearAir.ink3
    )
}

/** Space beside the label of a small capsule. */
internal val SmallCapsuleSidePadding = 22.dp

/** Capsule: the app's full-width action button. */
@Composable
fun PrimaryActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    style: CapsuleStyle = CapsuleStyle.Primary,
    small: Boolean = false,
    colors: ButtonColors = capsuleColors(style)
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    // With animations removed in system settings there is no press scale at all, not an instant one.
    val scale by animateFloatAsState(
        targetValue = if (pressed && ValueAnimator.areAnimatorsEnabled()) 0.98f else 1f,
        label = "capsulePress"
    )
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = if (small) 44.dp else 56.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            },
        shape = CircleShape,
        colors = colors,
        border = if (style == CapsuleStyle.Line && enabled) {
            BorderStroke(1.5.dp, MaterialTheme.colorScheme.outline)
        } else {
            null
        },
        contentPadding = PaddingValues(horizontal = if (small) SmallCapsuleSidePadding else 24.dp, vertical = 8.dp),
        interactionSource = interactionSource
    ) {
        Text(text = text, style = ClearAirType.button, textAlign = TextAlign.Center)
    }
}

enum class PillTone { Confirmed, Problem, Neutral, Warning }

/** Pill: a status word or value on a wash. The words carry the state; the colour is a second signal. */
@Composable
fun Pill(
    text: String,
    tone: PillTone,
    modifier: Modifier = Modifier,
    style: TextStyle = ClearAirType.label
) {
    val scheme = MaterialTheme.colorScheme
    val (fill, content) = when (tone) {
        PillTone.Confirmed -> scheme.secondaryContainer to scheme.onSecondaryContainer
        PillTone.Problem -> scheme.errorContainer to scheme.onErrorContainer
        PillTone.Neutral -> scheme.surfaceVariant to scheme.onSurfaceVariant
        PillTone.Warning -> scheme.tertiaryContainer to scheme.onTertiaryContainer
    }
    Surface(modifier = modifier, shape = CircleShape, color = fill, contentColor = content) {
        Text(text = text, style = style, modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
    }
}

/** TopAppBar with a back navigation button, on the screen background. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BackNavigationTopAppBar(
    title: String,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    contentDescription: String = "Back"
) {
    TopAppBar(
        modifier = modifier,
        // Room around a title that wraps. A one-line title keeps the 64 dp bar.
        title = { Text(title, modifier = Modifier.padding(vertical = 8.dp)) },
        navigationIcon = {
            IconButton(onClick = onBack) {
                Icon(
                    imageVector = ImageVector.vectorResource(R.drawable.ic_back),
                    contentDescription = contentDescription
                )
            }
        },
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = MaterialTheme.colorScheme.background,
            scrolledContainerColor = MaterialTheme.colorScheme.background
        )
    )
}

/** Wash is the alarm banner, Bad a missing requirement, Quiet the testing tools, Dim an inactive group. */
enum class IslandStyle { Plain, Wash, Bad, Quiet, Dim }

/** Island: the flat card shell. */
@Composable
fun Island(
    modifier: Modifier = Modifier,
    style: IslandStyle = IslandStyle.Plain,
    content: @Composable ColumnScope.() -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(24.dp),
        color = when (style) {
            IslandStyle.Plain, IslandStyle.Bad -> scheme.surface
            IslandStyle.Wash -> scheme.errorContainer
            IslandStyle.Quiet -> scheme.surfaceVariant
            IslandStyle.Dim -> Color.Transparent
        },
        contentColor = scheme.onSurface,
        border = when (style) {
            IslandStyle.Plain, IslandStyle.Dim -> BorderStroke(1.dp, scheme.outlineVariant)
            IslandStyle.Bad -> BorderStroke(1.5.dp, scheme.error)
            IslandStyle.Wash, IslandStyle.Quiet -> null
        }
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            content = content
        )
    }
}

/** Settings card: an island with an eyebrow and a hairline rule over its content. */
@Composable
fun SettingsCard(
    title: String,
    modifier: Modifier = Modifier,
    style: IslandStyle = IslandStyle.Plain,
    labelColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    content: @Composable ColumnScope.() -> Unit
) {
    Island(modifier = modifier, style = style) {
        SectionLabel(text = title, color = labelColor)
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        content()
    }
}
