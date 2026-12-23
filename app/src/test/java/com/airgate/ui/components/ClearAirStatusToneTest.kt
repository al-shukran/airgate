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

import android.content.Context
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.policy.ShieldLayerStatus
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.screens.BreachDetailsScreen
import com.airgate.ui.screens.DashboardScreen
import com.airgate.ui.screens.GuideScreen
import com.airgate.ui.screens.ProtectionLayers
import com.airgate.ui.theme.AirgateTheme
import com.airgate.ui.theme.scoreColor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * A status colour says what is verified: every status word of Home, the Guide and Security
 * Activity is drawn on the pill of its tone. Measured on the drawn pixels.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w411dp-h891dp-xxhdpi")
class ClearAirStatusToneTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private var content by mutableStateOf<@Composable () -> Unit>({})
    private lateinit var scheme: ColorScheme

    @Test
    fun homeShieldPills_takeTheirToneFromIsOkNotFromTheWord() {
        start()

        draw { ShieldStatusCard(layers("Enforced" to true, "Blocked" to true, "Secured" to true)) }
        assertPills(PillTone.Confirmed, "Enforced", "Blocked", "Secured")
        draw { ShieldStatusCard(layers("Unavailable" to false, "Exposed" to false, "At Risk" to false)) }
        assertPills(PillTone.Problem, "Unavailable", "Exposed", "At Risk")
        draw { ShieldStatusCard(layers("Untrusted" to false, "Unknown" to false, "Enforced" to false)) }
        assertPills(PillTone.Problem, "Untrusted", "Unknown", "Enforced")
        // Before the first check nothing is verified.
        draw { ShieldStatusCard(emptyList()) }
        assertPill("Unknown", PillTone.Problem, count = 3)
    }

    @Test
    fun guideLayerPills_andTheLayerCount() {
        start()

        draw { ProtectionLayers(layers("Enforced" to true, "Blocked" to true, "Secured" to true), true) }
        assertPills(PillTone.Confirmed, "Enforced", "Blocked", "Secured", "Active", "4 Layers Active")
        // Nothing read yet: the count and the four layers.
        draw { ProtectionLayers(emptyList(), null) }
        assertPill("Checking…", PillTone.Neutral, count = 5)
        draw { ProtectionLayers(layers("Unavailable" to false), false) }
        assertPills(PillTone.Neutral, "Paused", "0 Layers Active")
        assertPill("Unavailable", PillTone.Problem)
        assertPill("Unknown", PillTone.Problem, count = 2)
        draw { ProtectionLayers(layers("Enforced" to true), false) }
        assertPill("1 Layer Active", PillTone.Confirmed)
        draw { ProtectionLayers(layers("Enforced" to true, "Blocked" to true), false) }
        assertPill("2 Layers Active", PillTone.Confirmed)
    }

    @Test
    fun guideViolationPills() {
        start()

        draw { ViolationGuideItem(ViolationGuideInfo(ViolationType.USB_HOST_LINK, "trigger", true, true)) }
        assertPill("Alarm", PillTone.Problem)
        assertPill("1 pt", PillTone.Warning)
        draw { ViolationGuideItem(ViolationGuideInfo(ViolationType.USB_HOST_LINK, "trigger", false, false)) }
        assertPills(PillTone.Neutral, "Log only", "No pt")
    }

    @Test
    fun dialPill() {
        start()

        listOf(
            Triple(SecurityState.ARMED_COMPLIANT, 0, PillTone.Confirmed),
            Triple(SecurityState.ARMED_COMPLIANT, 1, PillTone.Warning),
            Triple(SecurityState.ARMED_COMPLIANT, THRESHOLD - 1, PillTone.Warning),
            Triple(SecurityState.ALARM_ACTIVE, 0, PillTone.Problem),
            Triple(SecurityState.COUNTDOWN_WIPE, 0, PillTone.Problem),
            Triple(SecurityState.WIPING, 0, PillTone.Problem)
        ).forEach { (state, streak, tone) ->
            draw { Dial(state, streak, enabled = true) }
            assertPill(state.name.replace("_", " "), tone)
        }
        listOf(0, 1).forEach { streak ->
            draw { Dial(SecurityState.ARMED_COMPLIANT, streak, enabled = false) }
            assertPill("PAUSED", PillTone.Neutral)
        }
    }

    @Test
    fun activityPill() {
        start()

        draw { Hero(streak = 0, enabled = true) }
        assertPill("All Clear", PillTone.Confirmed)
        draw { Hero(streak = 0, enabled = false) }
        assertPill("Paused", PillTone.Neutral)
        draw { Hero(streak = 1, enabled = true) }
        assertPill("At Risk", PillTone.Warning)
        draw { Hero(streak = THRESHOLD - 1, enabled = true) }
        assertPill("At Risk", PillTone.Warning)
        draw { Hero(streak = THRESHOLD, enabled = true) }
        assertPill("At Risk", PillTone.Problem)
    }

    /** An alarm that added no point leaves the state armed: the pill is rose all the same. */
    @Test
    fun dialPill_isRoseWhileAnAlarmIsPending() {
        val repository = repositoryWithPendingAlarm()
        start()

        draw { DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {}) }
        assertPill("PAUSED", PillTone.Problem)

        repository.saveConfig(AppConfig(isEnabled = true))
        draw { key("armed") { DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {}) } }
        assertPill("ARMED COMPLIANT", PillTone.Problem)
    }

    /** The same for a clean score, until the alarm screen acknowledges the alarm and closes. */
    @Test
    fun activityPill_isRoseWhileAnAlarmIsPending() {
        val repository = repositoryWithPendingAlarm().apply { saveConfig(AppConfig(isEnabled = true)) }
        val owner = object : LifecycleOwner {
            val registry = LifecycleRegistry.createUnsafe(this)
            override val lifecycle: Lifecycle get() = registry
        }
        owner.registry.currentState = Lifecycle.State.RESUMED
        start()
        draw {
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                BreachDetailsScreen(repository = repository, onBack = {}, onNavigateToViolationGuide = {})
            }
        }
        assertPill("Alarm Pending", PillTone.Problem)

        composeRule.runOnIdle {
            owner.registry.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
            repository.clearPendingAlarm()
            owner.registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        }
        composeRule.waitForIdle()

        assertPill("All Clear", PillTone.Confirmed)
    }

    /** Armed, at risk or paused: while an alarm is pending no word says that all is clear. */
    @Test
    fun activityWords_sayThatAnAlarmIsPendingInEveryMode() {
        start()
        val pending = "An alarm is pending. Clear it on Home with your Armed PIN."

        listOf(
            Triple(0, true, pending),
            Triple(THRESHOLD - 1, true, pending),
            Triple(0, false, "$pending Protection is paused.")
        ).forEach { (streak, enabled, sentence) ->
            draw { Hero(streak = streak, enabled = enabled, alarmPending = true) }
            assertPill("Alarm Pending", PillTone.Problem)
            composeRule.onNodeWithText(sentence).assertExists()
            listOf("All Clear", "At Risk", "Paused").forEach { composeRule.onNodeWithText(it).assertDoesNotExist() }
        }
    }

    /** Dry-Run is drawn as confirmed, live mode as a problem. */
    @Test
    fun modePill() {
        start()

        draw { ModeLabel(dryRun = true) }
        assertPill("DRY", PillTone.Confirmed)
        draw { ModeLabel(dryRun = false) }
        assertPill("LIVE", PillTone.Problem)
    }

    @Test
    fun snackbar_day() = assertSnackbar(dark = false)

    @Test
    fun snackbar_night() = assertSnackbar(dark = true)

    @Test
    fun guideControls_haveFullTouchTargets() {
        start()
        draw { GuideScreen(repository = repository(), onBack = {}, initialTab = 1) }

        val minimum = with(composeRule.density) { 48.dp.toPx() }
        listOf(
            composeRule.onNodeWithText("Protection Vectors"),
            composeRule.onNodeWithText("Violations"),
            composeRule.onNodeWithText("Alarm screen"),
            composeRule.onNodeWithText("No point"),
            composeRule.onNodeWithContentDescription("Collapse guide")
        ).forEach { node ->
            val target = node.fetchSemanticsNode()
            assertTrue("${target.config}", target.touchBoundsInRoot.height >= minimum)
        }
    }

    @Composable
    private fun Dial(state: SecurityState, streak: Int, enabled: Boolean) = DashboardThreatScoreCard(
        streak = streak,
        wipeThreshold = THRESHOLD,
        securityState = state,
        isEnabled = enabled,
        onNavigateToBreaches = {}
    )

    @Composable
    private fun Hero(streak: Int, enabled: Boolean, alarmPending: Boolean = false) = ThreatScoreHeroCard(
        streak = streak,
        wipeThreshold = THRESHOLD,
        isViolated = streak > 0,
        isEnabled = enabled,
        statusColor = MaterialTheme.colorScheme.scoreColor(streak, THRESHOLD),
        progressFraction = streak.toFloat() / THRESHOLD,
        alarmPending = alarmPending
    )

    private fun layers(vararg words: Pair<String, Boolean>) =
        words.mapIndexed { index, (word, isOk) -> ShieldLayerStatus("Layer $index", "Subtitle $index", word, isOk) }

    private fun assertSnackbar(dark: Boolean) {
        start(dark)

        listOf("Saved", "A message that is long enough to need a second line on this narrow screen").forEach { message ->
            draw {
                val host = remember(message) { SnackbarHostState() }
                LaunchedEffect(host) { host.showSnackbar(message) }
                ClearAirSnackbarHost(host)
            }
            composeRule.waitUntil(timeoutMillis = 15_000) {
                composeRule.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty()
            }

            assertEquals(
                scheme.inverseSurface to scheme.inverseOnSurface,
                drawnColours(composeRule.onNodeWithText(message, useUnmergedTree = true))
            )
        }
    }

    private fun start(dark: Boolean = false) {
        composeRule.setContent {
            AirgateTheme(darkTheme = dark) {
                scheme = MaterialTheme.colorScheme
                Surface(color = MaterialTheme.colorScheme.background) { content() }
            }
        }
    }

    private fun draw(composable: @Composable () -> Unit) {
        composeRule.runOnIdle { content = composable }
        composeRule.waitForIdle()
    }

    private fun assertPills(tone: PillTone, vararg words: String) = words.forEach { assertPill(it, tone) }

    private fun assertPill(word: String, tone: PillTone, count: Int = 1) {
        val expected = when (tone) {
            PillTone.Confirmed -> scheme.secondaryContainer to scheme.onSecondaryContainer
            PillTone.Problem -> scheme.errorContainer to scheme.onErrorContainer
            PillTone.Neutral -> scheme.surfaceVariant to scheme.onSurfaceVariant
            PillTone.Warning -> scheme.tertiaryContainer to scheme.onTertiaryContainer
        }
        val nodes = composeRule.onAllNodesWithText(word, useUnmergedTree = true)
        nodes.assertCountEquals(count)
        repeat(count) { index -> assertEquals("$word is $tone", expected, drawnColours(nodes[index])) }
    }

    /** The fill behind a text node is its commonest colour; the ink is the colour furthest from it. */
    private fun drawnColours(node: SemanticsNodeInteraction): Pair<Color, Color> {
        val image = node.captureToImage().toPixelMap()
        val pixels = (0 until image.width).flatMap { x -> (0 until image.height).map { y -> image[x, y] } }
        val fill = pixels.groupingBy { it }.eachCount().maxBy { it.value }.key
        return fill to pixels.maxBy { contrast(it, fill) }
    }

    private fun contrast(a: Color, b: Color): Float =
        (maxOf(a.luminance(), b.luminance()) + 0.05f) / (minOf(a.luminance(), b.luminance()) + 0.05f)

    /** With an Armed PIN, which enabling needs. */
    private fun repositoryWithPendingAlarm() = repository().apply {
        val pins = PinManager()
        val salt = pins.generateSalt()
        savePin(pins.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        setPendingAlarm(PendingAlarm("USB", "USB data session detected", 1L, isCountdown = false))
    }

    private fun repository(): SecurityStateRepository {
        val context = ApplicationProvider.getApplicationContext<Context>()
        return SecurityStateRepository(context.getSharedPreferences("clear_air_status_tone_test", Context.MODE_PRIVATE))
    }

    private companion object {
        const val THRESHOLD = 3
    }
}
