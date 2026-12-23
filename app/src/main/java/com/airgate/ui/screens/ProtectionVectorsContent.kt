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

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.airgate.R
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.policy.ShieldLayerStatus
import com.airgate.ui.components.longestWordWidth
import com.airgate.ui.components.rememberStoredConfig
import com.airgate.policy.ShieldStatusChecker
import com.airgate.ui.components.HeroIconBadge
import com.airgate.ui.components.Island
import com.airgate.ui.components.Pill
import com.airgate.ui.components.PillTone
import com.airgate.ui.components.SectionLabel
import com.airgate.ui.theme.ClearAirType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Live protection-vector overview: the shield architecture hero card plus the
 * defense-layers list. Rendered as one tab inside [GuideScreen]; owns the shield
 * status check lifecycle so the tab always shows fresh layer state.
 */
@Composable
fun ProtectionVectorsContent(repository: SecurityStateRepository) {
    val context = LocalContext.current
    val shieldChecker = remember { ShieldStatusChecker(context) }
    var shieldStatuses by remember { mutableStateOf<List<ShieldLayerStatus>>(emptyList()) }
    // Network breaches are only acted on while protection is enabled.
    val networkMonitored = rememberStoredConfig(repository)?.isEnabled
    val shieldScope = rememberCoroutineScope()

    // The shield check does several system binder reads; keep it off the main thread.
    LaunchedEffect(shieldChecker) {
        shieldStatuses = withContext(Dispatchers.Default) { shieldChecker.check() }
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                shieldScope.launch {
                    shieldStatuses = withContext(Dispatchers.Default) { shieldChecker.check() }
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    ProtectionLayers(shieldStatuses, networkMonitored)
}

/** The tab's content for one reading of the shield layers and of the network monitor. */
@Composable
internal fun ProtectionLayers(shieldStatuses: List<ShieldLayerStatus>, networkMonitored: Boolean?) {
    val scheme = MaterialTheme.colorScheme
    val activeLayers = shieldStatuses.count { it.isOk } + if (networkMonitored == true) 1 else 0

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp)
            .verticalScroll(rememberScrollState())
            .padding(top = 4.dp, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Hero Architecture Card
        Island(modifier = Modifier.fillMaxWidth()) {
            val centered = Modifier.align(Alignment.CenterHorizontally)

            SectionLabel("SHIELD ARCHITECTURE", centered)
            HeroIconBadge(ImageVector.vectorResource(R.drawable.ic_shield), centered)
            Text(
                text = "Layered defense against exfiltration",
                style = ClearAirType.titleL,
                color = scheme.onSurface,
                textAlign = TextAlign.Center,
                modifier = centered
            )
            Text(
                text = "Each layer below shows its current state.",
                style = ClearAirType.body,
                color = scheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = centered
            )
            Pill(
                text = if (shieldStatuses.isEmpty()) {
                    "Checking…"
                } else {
                    if (activeLayers == 1) "1 Layer Active" else "$activeLayers Layers Active"
                },
                tone = if (shieldStatuses.isEmpty() || activeLayers == 0) PillTone.Neutral else PillTone.Confirmed,
                modifier = centered
            )
        }

        // Defense Layers List
        Island(modifier = Modifier.fillMaxWidth()) {
            SectionLabel("DEFENSE LAYERS")

            VectorStatusRow(
                icon = R.drawable.ic_wifi,
                title = "Network & Connectivity",
                explanation = "Monitors real-time network path attempts (Wi-Fi, Mobile Data, VPN, Ethernet) to ensure zero data exfiltration.",
                status = resolveNetworkStatus(networkMonitored),
                tone = if (networkMonitored == true) PillTone.Confirmed else PillTone.Neutral
            )
            HorizontalDivider(color = scheme.outlineVariant)
            VectorStatusRow(
                icon = R.drawable.ic_plane,
                title = "Wireless Transceiver Blockade",
                explanation = "Enforces Airplane mode plus Wi-Fi, Bluetooth, Bluetooth-sharing, tethering, mobile-network, and NFC-beam restrictions.",
                status = resolveVectorStatus(shieldStatuses, layerIndex = 1),
                tone = vectorTone(shieldStatuses, layerIndex = 1)
            )
            HorizontalDivider(color = scheme.outlineVariant)
            VectorStatusRow(
                icon = R.drawable.ic_usb,
                title = "USB & ADB Prevention",
                explanation = "Blocks USB data file transfers and ADB debugging attempts to prevent physical cable extraction.",
                status = resolveVectorStatus(shieldStatuses, layerIndex = 2),
                tone = vectorTone(shieldStatuses, layerIndex = 2)
            )
            HorizontalDivider(color = scheme.outlineVariant)
            VectorStatusRow(
                icon = R.drawable.ic_shield,
                title = "Self-Defense Audit",
                explanation = "Verifies Device Owner authority and pins the app's own signature.",
                status = resolveVectorStatus(shieldStatuses, layerIndex = 0),
                tone = vectorTone(shieldStatuses, layerIndex = 0)
            )
        }
    }
}

internal fun resolveNetworkStatus(monitored: Boolean?): String = when (monitored) {
    null -> "Checking…"
    true -> "Active"
    false -> "Paused"
}

internal fun resolveVectorStatus(
    shieldStatuses: List<ShieldLayerStatus>,
    layerIndex: Int
): String = when {
    shieldStatuses.isEmpty() -> "Checking…"
    else -> shieldStatuses.getOrNull(layerIndex)?.status ?: "Unknown"
}

/** The tone Home gives the layer's `isOk`: neutral before the first check, a problem for a missing layer. */
private fun vectorTone(shieldStatuses: List<ShieldLayerStatus>, layerIndex: Int): PillTone = when {
    shieldStatuses.isEmpty() -> PillTone.Neutral
    shieldStatuses.getOrNull(layerIndex)?.isOk == true -> PillTone.Confirmed
    else -> PillTone.Problem
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VectorStatusRow(
    @DrawableRes icon: Int,
    title: String,
    explanation: String,
    status: String,
    tone: PillTone
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.Top
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .background(scheme.surfaceVariant, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = ImageVector.vectorResource(icon),
                contentDescription = null,
                tint = scheme.onSurface,
                modifier = Modifier.size(24.dp)
            )
        }
        // The pill moves under the text instead of squeezing it until a word breaks.
        FlowRow(
            modifier = Modifier.weight(1f),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Column(
                modifier = Modifier.weight(1f).widthIn(min = longestWordWidth(ClearAirType.rowTitle, title)),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(text = title, style = ClearAirType.rowTitle, color = scheme.onSurface)
                Text(text = explanation, style = ClearAirType.small, color = scheme.onSurfaceVariant)
            }
            Pill(text = status, tone = tone)
        }
    }
}
