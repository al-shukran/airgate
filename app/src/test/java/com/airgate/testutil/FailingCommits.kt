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

/**
 * Like a full disk while [failCommits] is set: the change is made in memory, a
 * commit fails, and nothing reaches the disk until a later write takes everything
 * from memory along. As on Android, a commit with nothing left to write succeeds.
 */
class FailingCommits private constructor(private val memory: InMemorySharedPreferences) : SharedPreferences by memory {
    constructor() : this(InMemorySharedPreferences())

    @Volatile
    var failCommits = false

    private var disk = memory.afterRestart()
    private var unwritten = false

    /** What a new process finds: the disk copy, without what was only in memory. */
    fun afterRestart() = synchronized(this) { FailingCommits(disk.afterRestart()).also { it.failCommits = failCommits } }

    private fun write(change: SharedPreferences.Editor): Boolean = synchronized(this) {
        val before = memory.all
        change.commit()
        if (memory.all != before) unwritten = true
        if (unwritten && failCommits) return false
        disk = memory.afterRestart()
        unwritten = false
        true
    }

    override fun edit(): SharedPreferences.Editor {
        val editor = memory.edit()
        return object : SharedPreferences.Editor by editor {
            override fun putString(key: String?, value: String?) = apply { editor.putString(key, value) }
            override fun putLong(key: String?, value: Long) = apply { editor.putLong(key, value) }
            override fun putInt(key: String?, value: Int) = apply { editor.putInt(key, value) }
            override fun putBoolean(key: String?, value: Boolean) = apply { editor.putBoolean(key, value) }
            override fun remove(key: String?) = apply { editor.remove(key) }
            override fun commit(): Boolean = write(editor)
            override fun apply() { write(editor) }
        }
    }
}
