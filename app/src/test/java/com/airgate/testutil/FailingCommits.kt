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

package com.airgate.testutil

import android.content.SharedPreferences

/** Like a full disk while [failCommits] is set: the change is made in memory, and the commit fails. */
class FailingCommits(private val inner: SharedPreferences = InMemorySharedPreferences()) : SharedPreferences by inner {
    var failCommits = false

    override fun edit(): SharedPreferences.Editor {
        val editor = inner.edit()
        return object : SharedPreferences.Editor by editor {
            override fun putString(key: String?, value: String?): SharedPreferences.Editor { editor.putString(key, value); return this }
            override fun remove(key: String?): SharedPreferences.Editor { editor.remove(key); return this }
            override fun commit(): Boolean = editor.commit() && !failCommits
        }
    }
}
