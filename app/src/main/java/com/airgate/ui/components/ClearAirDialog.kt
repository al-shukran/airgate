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

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.text.modifiers.TextAutoSizeLayoutScope
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AlertDialogDefaults
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.layout.layout
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider

/**
 * The dialog shell: an island at radius 28 with the title, the [body] in ink2, an
 * optional [content] block under it, and "Cancel" beside a small capsule ([danger]
 * for a destructive action). The body and [content] scroll together between the
 * fixed title and actions, a fade marks body text cut by the bottom edge, the
 * window behind is dimmed, and the dialog stays above the keyboard.
 */
@Composable
fun ClearAirDialog(
    title: String,
    body: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    danger: Boolean = false,
    confirmEnabled: Boolean = true,
    dismissEnabled: Boolean = true,
    // A caller whose [dismissEnabled] comes from its own state passes this and reads the
    // state when called: the default reads the value of the last composition.
    onDismissRequest: () -> Unit = { if (dismissEnabled) onDismiss() },
    content: @Composable ColumnScope.() -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    val container = AlertDialogDefaults.containerColor
    val shape = RoundedCornerShape(28.dp)
    val scrollState = rememberScrollState()
    var bodyHeight by remember { mutableIntStateOf(0) }

    AlertDialog(
        // Back and a tap beside the panel cancel, so they wait while Cancel does.
        onDismissRequest = onDismissRequest,
        // The dialog keeps itself clear of the system bars and the keyboard. Left to
        // the window, the keyboard covers the actions of a tall dialog.
        properties = DialogProperties(decorFitsSystemWindows = false, usePlatformDefaultWidth = false),
        modifier = Modifier.safeDrawingPadding().dialogWidth().border(1.dp, scheme.outlineVariant, shape),
        shape = shape,
        containerColor = container,
        tonalElevation = 0.dp,
        title = { Text(title, autoSize = WholeWords(LocalTextStyle.current.fontSize)) },
        text = {
            DialogDim()
            Column(
                modifier = Modifier
                    .bottomFade(container) { viewportHeight ->
                        dialogFadeShown(scrollState.value, viewportHeight, bodyHeight)
                    }
                    .verticalScroll(scrollState),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Text(
                    text = body,
                    color = scheme.onSurfaceVariant,
                    modifier = Modifier.onSizeChanged { bodyHeight = it.height }
                )
                content()
            }
        },
        // Both actions in one slot: see [DialogActions].
        confirmButton = {
            DialogActions {
                TextButton(onClick = onDismiss, enabled = dismissEnabled) {
                    Text("Cancel")
                }
                PrimaryActionButton(
                    text = confirmLabel,
                    onClick = onConfirm,
                    modifier = Modifier.width(IntrinsicSize.Max),
                    enabled = confirmEnabled,
                    style = if (danger) CapsuleStyle.Danger else CapsuleStyle.Primary,
                    small = true
                )
            }
        }
    )
}

/**
 * The title keeps its size unless a line of it would end inside a word: at a large font on a
 * narrow screen its longest word is wider than the dialog, and then it shrinks until it fits.
 */
private data class WholeWords(private val from: TextUnit) : TextAutoSize {
    override fun TextAutoSizeLayoutScope.getFontSize(constraints: Constraints, text: AnnotatedString): TextUnit {
        var size = from.value
        while (size > MIN_TITLE_SP && performLayout(constraints, text, size.sp).cutsAWord()) size--
        return size.sp
    }
}

private const val MIN_TITLE_SP = 8f

private fun TextLayoutResult.cutsAWord(): Boolean {
    val text = layoutInput.text
    return (0 until lineCount - 1).any { line ->
        val last = text[getLineEnd(line) - 1]
        !last.isWhitespace() && last != '-'
    }
}

/**
 * Cancel and then the confirm button on one line, or the confirm button above Cancel when
 * they do not fit, both at the end. AlertDialog's own action row places the lower button
 * by its own height instead of the upper one's, so a wrapped confirm label covers Cancel.
 */
@Composable
private fun DialogActions(content: @Composable () -> Unit) {
    Layout(content) { measurables, constraints ->
        val (cancel, confirm) = measurables.map { it.measure(constraints.copy(minWidth = 0, minHeight = 0)) }
        val rowWidth = cancel.width + 8.dp.roundToPx() + confirm.width
        if (rowWidth <= constraints.maxWidth) {
            layout(rowWidth, maxOf(cancel.height, confirm.height)) {
                cancel.placeRelative(0, 0)
                confirm.placeRelative(rowWidth - confirm.width, 0)
            }
        } else {
            val width = maxOf(cancel.width, confirm.width)
            val cancelTop = confirm.height + 12.dp.roundToPx()
            layout(width, cancelTop + cancel.height) {
                confirm.placeRelative(width - confirm.width, 0)
                cancel.placeRelative(width - cancel.width, cancelTop)
            }
        }
    }
}

/**
 * 24 dp from each side of the screen, up to Material's 560 dp. The panel itself takes
 * the width rather than padding around it, so a tap beside it is still outside the dialog.
 */
private fun Modifier.dialogWidth() = layout { measurable, constraints ->
    val width = minOf(constraints.maxWidth - 48.dp.roundToPx(), 560.dp.roundToPx()).coerceAtLeast(constraints.minWidth)
    val placeable = measurable.measure(constraints.copy(minWidth = width, maxWidth = width))
    layout(placeable.width, placeable.height) { placeable.place(0, 0) }
}

/** AlertDialog does not read the scheme's scrim, so the dim is set on the dialog's window. */
@Composable
private fun DialogDim() {
    val window = (LocalView.current.parent as? DialogWindowProvider)?.window ?: return
    val night = MaterialTheme.colorScheme.background.luminance() < 0.5f
    SideEffect { window.setDimAmount(if (night) 0.45f else 0.28f) }
}

/**
 * The fade shows only while the bottom edge of the scroll region cuts the body text,
 * so it is never drawn over what follows the body and is gone once the body is past.
 */
internal fun dialogFadeShown(scrollOffset: Int, viewportHeight: Int, bodyHeight: Int): Boolean =
    scrollOffset + viewportHeight < bodyHeight

/** A 16 dp fade to [color] at the bottom edge while [shown]; drawn only, so it adds no semantics. */
private fun Modifier.bottomFade(color: Color, shown: (viewportHeight: Int) -> Boolean) = drawWithContent {
    drawContent()
    if (shown(size.height.toInt())) {
        val fade = 16.dp.toPx()
        val top = size.height - fade
        drawRect(
            brush = Brush.verticalGradient(listOf(color.copy(alpha = 0f), color), startY = top, endY = size.height),
            topLeft = Offset(0f, top),
            size = Size(size.width, fade)
        )
    }
}

/** Scrolls [content] into view when it appears or [key] changes: a new error or lockout line. */
@Composable
internal fun ScrolledIntoView(key: Any, content: @Composable () -> Unit) {
    val requester = remember { BringIntoViewRequester() }
    LaunchedEffect(key) {
        withFrameNanos { } // it can be scrolled to only once it is laid out
        requester.bringIntoView()
    }
    Box(modifier = Modifier.bringIntoViewRequester(requester)) { content() }
}
