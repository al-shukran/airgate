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

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.ui.theme.AirgateTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** The Guide's search field filters the catalogue as typed and clears with its button. */
@RunWith(AndroidJUnit4::class)
class ViolationGuideSearchTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun search_filtersTheListAndClears() {
        composeRule.setContent { AirgateTheme { ViolationGuideContent() } }

        composeRule.onNode(hasSetTextAction()).performTextInput("tethering")
        composeRule.onNodeWithText("1 MATCH").assertIsDisplayed()

        composeRule.onNodeWithContentDescription("Clear search").performClick()
        composeRule.onNodeWithText("1 MATCH").assertDoesNotExist()
        composeRule.onNodeWithContentDescription("Clear search").assertDoesNotExist()
    }
}
