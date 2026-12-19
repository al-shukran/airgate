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

package com.airgate.dhizuku

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.os.Build
import androidx.annotation.RequiresApi
import com.airgate.domain.model.AppConfig

/**
 * Applies non-destructive device-policy writes (global settings and user
 * restrictions) through the Dhizuku-wrapped device-owner authority.
 *
 * Policy writes below are never gated by dry-run mode; they run for real in every mode.
 * Dry-run only changes whether the destructive wipe/remove executes (see
 * DhizukuDestructiveOps). `config` is retained on the signatures for uniformity with
 * the destructive methods but is unused here.
 *
 * Every privileged call consults [isInvalidated] immediately before the binder
 * invocation so a transaction whose caller has already timed out, been
 * interrupted, or seen the executor shut down refuses to apply the policy
 * change. A late policy write is just as much a security failure as a late
 * wipe: the caller has already reported failure to the owner.
 */
internal class DhizukuPolicyWriter(
    private val bridge: DhizukuDpmBridge
) {
    fun setGlobalSetting(key: String, value: String, config: AppConfig, isInvalidated: () -> Boolean): Boolean {
        if (isInvalidated()) return false
        val admin = bridge.getAdminComponent() ?: return false
        if (isInvalidated()) return false
        if (bridge.wrapper != null) {
            return try {
                bridge.wrapper.setGlobalSetting(admin, key, value)
            } catch (e: Exception) {
                false
            }
        }
        val dpm = bridge.wrappedDpm() ?: return false
        if (isInvalidated()) return false
        return try {
            dpm.setGlobalSetting(admin, key, value)
            true
        } catch (e: Exception) {
            false
        }
    }

    fun addUserRestriction(restrictionKey: String, config: AppConfig, isInvalidated: () -> Boolean): Boolean {
        if (isInvalidated()) return false
        val admin = bridge.getAdminComponent() ?: return false
        if (isInvalidated()) return false
        if (bridge.wrapper != null) {
            return try {
                bridge.wrapper.addUserRestriction(admin, restrictionKey)
            } catch (e: Exception) {
                false
            }
        }
        val dpm = bridge.wrappedDpm() ?: return false
        if (isInvalidated()) return false
        return try {
            dpm.addUserRestriction(admin, restrictionKey)
            true
        } catch (e: Exception) {
            false
        }
    }

    fun setUninstallBlocked(packageName: String, blocked: Boolean, isInvalidated: () -> Boolean): Boolean =
        privileged(
            isInvalidated, onFailure = false,
            viaWrapper = { admin -> setUninstallBlocked(admin, packageName, blocked) },
            viaDpm = { admin -> setUninstallBlocked(admin, packageName, blocked); true }
        )

    @RequiresApi(Build.VERSION_CODES.R)
    fun setUserControlDisabledPackages(packages: List<String>, isInvalidated: () -> Boolean): Boolean =
        privileged(
            isInvalidated, onFailure = false,
            viaWrapper = { admin -> setUserControlDisabledPackages(admin, packages) },
            viaDpm = { admin -> setUserControlDisabledPackages(admin, packages); true }
        )

    fun isUninstallBlocked(packageName: String, isInvalidated: () -> Boolean): Boolean? =
        privileged<Boolean?>(
            isInvalidated, onFailure = null,
            viaWrapper = { admin -> isUninstallBlocked(admin, packageName) },
            viaDpm = { admin -> isUninstallBlocked(admin, packageName) }
        )

    @RequiresApi(Build.VERSION_CODES.R)
    fun getUserControlDisabledPackages(isInvalidated: () -> Boolean): List<String>? =
        privileged<List<String>?>(
            isInvalidated, onFailure = null,
            viaWrapper = { admin -> getUserControlDisabledPackages(admin) },
            viaDpm = { admin -> getUserControlDisabledPackages(admin) }
        )

    fun clearUserRestriction(restrictionKey: String, config: AppConfig, isInvalidated: () -> Boolean): Boolean {
        if (isInvalidated()) return false
        val admin = bridge.getAdminComponent() ?: return false
        if (isInvalidated()) return false
        if (bridge.wrapper != null) {
            return try {
                bridge.wrapper.clearUserRestriction(admin, restrictionKey)
            } catch (e: Exception) {
                false
            }
        }
        val dpm = bridge.wrappedDpm() ?: return false
        if (isInvalidated()) return false
        return try {
            dpm.clearUserRestriction(admin, restrictionKey)
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Runs one privileged call through the test wrapper or the Dhizuku-wrapped
     * DevicePolicyManager, with the same invalidation checks as the writes above.
     * Any failure resolves to [onFailure].
     */
    private fun <T> privileged(
        isInvalidated: () -> Boolean,
        onFailure: T,
        viaWrapper: DhizukuBinderWrapper.(ComponentName) -> T,
        viaDpm: DevicePolicyManager.(ComponentName) -> T
    ): T {
        if (isInvalidated()) return onFailure
        val admin = bridge.getAdminComponent() ?: return onFailure
        if (isInvalidated()) return onFailure
        val wrapper = bridge.wrapper
        if (wrapper != null) {
            return try {
                wrapper.viaWrapper(admin)
            } catch (e: Exception) {
                onFailure
            }
        }
        val dpm = bridge.wrappedDpm() ?: return onFailure
        if (isInvalidated()) return onFailure
        return try {
            dpm.viaDpm(admin)
        } catch (e: Exception) {
            onFailure
        }
    }
}
