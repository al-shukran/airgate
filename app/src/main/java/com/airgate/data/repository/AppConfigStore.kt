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

package com.airgate.data.repository

import android.content.SharedPreferences
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.ResponseTier

/**
 * Persistence of the AppConfig with a fingerprint cache.
 *
 * Config is the hottest read in the app: it is fetched on every breach, every 10s
 * settings poll and every screen composition. Each read decrypts ~17 values via
 * AndroidKeyStore (a binder round-trip each) on the calling thread. The decoded
 * AppConfig is cached against the raw stored strings: reading the raw values back
 * is an in-memory prefs lookup, and while the raw values are unchanged the cached
 * config can be returned without touching the keystore. If prefs are written
 * directly (legacy migration, tests), the fingerprint differs and the cache
 * rebuilds, so the cache can never serve stale data.
 *
 * The cache is primed only after a save has been written AND read back to
 * match: the whole config is committed atomically in a single synchronous
 * SharedPreferences commit, then every field is re-read and compared to the
 * requested value. A partial, refused, or corrupting write clears the cache
 * instead, so the next [getConfig] rebuilds from the actual on-disk state and
 * never serves a value that never landed.
 */
/** Outcome of [AppConfigStore.saveConfig]: committed and read back, committed but not verified, or not committed. */
internal enum class ConfigSave { STORED, STORED_UNVERIFIED, REFUSED }

internal class AppConfigStore(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore
) {
    companion object {
        // Config Keys
        private const val KEY_IS_ENABLED = "config_is_enabled"
        private const val KEY_WIPE_THRESHOLD = "config_wipe_threshold"
        private const val KEY_NOTIF_PER_BREACH = "config_notif_per_breach"
        private const val KEY_NOTIF_TAIL_MINS = "config_notif_tail_mins"
        private const val KEY_GRACE_WINDOW_SECS = "config_grace_window_secs"
        private const val KEY_SAFETY_NET_MINS = "config_safety_net_mins"
        private const val KEY_CLOCK_SKEW_MINS = "config_clock_skew_mins"

        private const val KEY_INCLUDE_FRP = "config_include_frp"
        private const val KEY_AGGRESSIVE_MODE = "config_aggressive_mode"
        private const val KEY_DRY_RUN_MODE = "config_dry_run_mode"
        private const val KEY_SELF_TAMPER_TIER = "config_self_tamper_tier"
        private const val KEY_DEVICE_PROTECTION_ALARM = "config_device_protection_alarm"
        private const val KEY_BLOCK_DEBUGGING_FEATURES = "config_block_debugging_features"

        // Persisted key of a config setting that has since been removed. Older
        // installs may still hold a protected value under this key; it is purged
        // whenever config is saved so no orphaned setting survives the removal.
        private const val LEGACY_KEY_USER_UNLOCK_RESETS = "config_user_unlock_resets"

        /**
         * The config last read or stored, by preferences file: the instance that
         * stores the loss of a key is often not the one that read it. Guarded by itself.
         */
        private val lastConfig = java.util.WeakHashMap<SharedPreferences, CachedConfig>()
    }

    private val configKeys = listOf(
        KEY_IS_ENABLED,
        KEY_WIPE_THRESHOLD,
        KEY_NOTIF_PER_BREACH,
        KEY_NOTIF_TAIL_MINS,
        KEY_GRACE_WINDOW_SECS,
        KEY_SAFETY_NET_MINS,
        KEY_CLOCK_SKEW_MINS,
        KEY_INCLUDE_FRP,
        KEY_AGGRESSIVE_MODE,
        KEY_DRY_RUN_MODE,
        KEY_SELF_TAMPER_TIER,
        KEY_DEVICE_PROTECTION_ALARM,
        KEY_BLOCK_DEBUGGING_FEATURES
    )

    /** Serializes the live-armed marker with the config writes and reads it follows. */
    private val markerLock = AppConfigStore::class.java

    /** A built config with the raw prefs snapshot it was built from, published as one value. */
    private class CachedConfig(val config: AppConfig, val raw: List<String?>)

    @Volatile
    private var configCache: CachedConfig? = null

    /** The last config read in full; a save refused during a Keystore failure returns it. */
    @Volatile
    var lastRead: AppConfig? = null
        private set

    /** The caller holds [markerLock], so an older config never replaces a newer one. */
    private fun cache(config: AppConfig, raw: List<String?>) {
        val cached = CachedConfig(config, raw)
        configCache = cached
        lastRead = config
        synchronized(lastConfig) { lastConfig[prefs] = cached }
    }

    fun getConfig(): AppConfig = readConfig(repair = true)!!

    /**
     * The config, or null when reading it would first store the live-armed
     * marker (an install from before the marker, or a live save whose marker
     * write failed). That write generates a keystore key, so a caller on the
     * main thread reads with [getConfig] on the write thread instead. Also null
     * when the Keystore could not read it now.
     */
    fun getConfigWithoutRepair(): AppConfig? =
        ProtectedPrefsStore.readNow { listOf(readConfig(repair = false)) }?.single()

    private fun readConfig(repair: Boolean): AppConfig? {
        val cached = configCache
        if (cached != null && cached.raw == rawConfig()) {
            return cached.config
        }
        // Every config write holds markerLock, so the values snapshotted under it
        // are the ones the config is built from. A snapshot taken before a
        // concurrent save would pair the saved config with the older values.
        synchronized(markerLock) {
            val raw = rawConfig()
            val failures = ProtectedPrefsStore.operationalFailures()
            val config = buildConfig(repair) ?: return null
            // A config read while the Keystore failed holds fallbacks, not the
            // stored values: it is not kept, so the next read reads them again.
            if (ProtectedPrefsStore.operationalFailures() == failures) {
                cache(config, raw)
            }
            return config
        }
    }

    /**
     * The raw stored config values. prefs.all is snapshotted once: it returns a
     * full map copy, and reading it per key would make 17 copies.
     */
    private fun rawConfig(): List<String?> {
        val snapshot = try {
            prefs.all
        } catch (e: Exception) {
            emptyMap<String, Any?>()
        }
        return configKeys.map { key -> store.rawToString(snapshot[key]) }
    }

    /**
     * The stored value, or [default] when it was never written. One that was
     * written but is now missing or unreadable (tamper is latched) reads as
     * [strictest]: the default can be weaker than what was stored.
     */
    private fun intOrStrictest(key: String, default: Int, strictest: Int): Int =
        store.readProtectedValueOrNull(key)?.toIntOrNull() ?: if (wasWritten(key)) strictest else default

    private fun booleanOrStrictest(key: String, default: Boolean, strictest: Boolean): Boolean =
        store.readProtectedValueOrNull(key)?.toBooleanStrictOrNull() ?: if (wasWritten(key)) strictest else default

    private fun wasWritten(key: String): Boolean = prefs.contains(key) || store.wasWritten(key)

    private fun buildConfig(repair: Boolean = true): AppConfig? = synchronized(markerLock) {
        val defaultConfig = AppConfig()
        // The strictest value of each limit the settings offer. A missing or
        // unreadable self-tamper tier already reads as the strictest (the default).
        val strictest = AppConfig.aggressivePreset()
        // Armed and Dry-Run decide whether a wipe is real. The live-armed marker
        // held in the keystore, outside this file, is set only once a live
        // config is stored and cleared before any other config is: while it is
        // set the device reads armed and live whatever the file says, so
        // deleting these keys, corrupting them or putting back an older
        // readable copy cannot turn the tamper response into a simulated wipe
        // or a disarm. Without the marker a deleted or unreadable value latches
        // the tamper flag: Armed reads armed, so the watchdog keeps watching,
        // and Dry-Run reads dry, also when only Armed is unreadable (a paused
        // config can hold Dry-Run off), so a corrupted value never leads to a
        // real wipe the owner did not set up. An Armed value this store never wrote
        // (a fresh install, or one planted in the file) reads disarmed.
        val enabled = store.readProtectedValueOrNull(KEY_IS_ENABLED)?.toBooleanStrictOrNull()
        val dryRun = store.readProtectedValueOrNull(KEY_DRY_RUN_MODE)?.toBooleanStrictOrNull()
        val storedLive = enabled == true && dryRun == false
        // Installs from before the marker, and a live save whose marker write
        // failed, gain it here. Under [markerLock], so a read of the old live
        // values cannot set it again after a save cleared it.
        // A marker that cannot be read now (null) is not set again.
        val marked = ProtectedPrefsStore.readNow { store.isLiveArmed() }
        if (storedLive && marked == false) {
            if (!repair) return null
            store.recordLiveArmed(true)
        }
        val live = marked == true || storedLive
        val selfTamperTierName = store.protectedGetString(KEY_SELF_TAMPER_TIER, defaultConfig.selfTamperTier.name)
        val selfTamperTier = runCatching { ResponseTier.valueOf(selfTamperTierName) }.getOrDefault(defaultConfig.selfTamperTier)
        return AppConfig(
            isEnabled = live || (enabled ?: store.wasWritten(KEY_IS_ENABLED)),
            wipeThreshold = intOrStrictest(KEY_WIPE_THRESHOLD, defaultConfig.wipeThreshold, strictest.wipeThreshold),
            notificationsPerBreach = store.protectedGetInt(KEY_NOTIF_PER_BREACH, defaultConfig.notificationsPerBreach),
            notificationTailMinutes = store.protectedGetInt(KEY_NOTIF_TAIL_MINS, defaultConfig.notificationTailMinutes),
            graceWindowSeconds = intOrStrictest(KEY_GRACE_WINDOW_SECS, defaultConfig.graceWindowSeconds, strictest.graceWindowSeconds),
            safetyNetIntervalMinutes = intOrStrictest(KEY_SAFETY_NET_MINS, defaultConfig.safetyNetIntervalMinutes, strictest.safetyNetIntervalMinutes),
            clockSkewToleranceMinutes = intOrStrictest(KEY_CLOCK_SKEW_MINS, defaultConfig.clockSkewToleranceMinutes, strictest.clockSkewToleranceMinutes),
            includeFRPData = booleanOrStrictest(KEY_INCLUDE_FRP, defaultConfig.includeFRPData, strictest = true),
            aggressiveMode = booleanOrStrictest(KEY_AGGRESSIVE_MODE, defaultConfig.aggressiveMode, strictest = true),
            dryRunMode = !live && (enabled == null || (dryRun ?: true)),
            selfTamperTier = selfTamperTier,
            deviceProtectionAlarmEnabled = booleanOrStrictest(KEY_DEVICE_PROTECTION_ALARM, defaultConfig.deviceProtectionAlarmEnabled, strictest = true),
            blockDebuggingFeatures = booleanOrStrictest(KEY_BLOCK_DEBUGGING_FEATURES, defaultConfig.blockDebuggingFeatures, strictest = true)
        )
    }

    private fun entriesOf(config: AppConfig): List<Pair<String, String>> = listOf(
        KEY_IS_ENABLED to config.isEnabled.toString(),
        KEY_WIPE_THRESHOLD to config.wipeThreshold.toString(),
        KEY_NOTIF_PER_BREACH to config.notificationsPerBreach.toString(),
        KEY_NOTIF_TAIL_MINS to config.notificationTailMinutes.toString(),
        KEY_GRACE_WINDOW_SECS to config.graceWindowSeconds.toString(),
        KEY_SAFETY_NET_MINS to config.safetyNetIntervalMinutes.toString(),
        KEY_CLOCK_SKEW_MINS to config.clockSkewToleranceMinutes.toString(),
        KEY_INCLUDE_FRP to config.includeFRPData.toString(),
        KEY_AGGRESSIVE_MODE to config.aggressiveMode.toString(),
        KEY_DRY_RUN_MODE to config.dryRunMode.toString(),
        KEY_SELF_TAMPER_TIER to config.selfTamperTier.name,
        KEY_DEVICE_PROTECTION_ALARM to config.deviceProtectionAlarmEnabled.toString(),
        KEY_BLOCK_DEBUGGING_FEATURES to config.blockDebuggingFeatures.toString()
    )

    /** The stored values this process already read, by key; empty when it did not, or the file changed since. */
    fun knownValues(): Map<String, String> =
        synchronized(lastConfig) { lastConfig[prefs] }?.takeIf { it.raw == rawConfig() }?.let { entriesOf(it.config).toMap() }.orEmpty()

    /**
     * Stores [config]: [ConfigSave.STORED] when it was stored and reads back,
     * [ConfigSave.STORED_UNVERIFIED] when the write committed but the read-back
     * check failed (a Keystore failure, not a refused write), [ConfigSave.REFUSED]
     * when it was not stored.
     */
    fun saveConfig(config: AppConfig): ConfigSave = synchronized(markerLock) {
        // The marker is cleared before a non-live config is written, and a
        // non-live config is not written while the marker cannot be cleared:
        // the marker never claims a live config the owner replaced. It is set
        // once a live config is written and reads back.
        val live = config.isEnabled && !config.dryRunMode
        if (!live && !store.recordLiveArmed(false)) {
            configCache = null
            return ConfigSave.REFUSED
        }
        val committed = store.protectedPutAll(entriesOf(config))
        // Purge the removed setting's legacy persisted value (a no-op on fresh
        // installs). The legacy purge is best-effort: it is a cleanup of a dead
        // key and must not gate the cache update.
        store.removeProtected(LEGACY_KEY_USER_UNLOCK_RESETS)
        // Publish the cache only after a complete write-and-read verification:
        // the whole batch committed to disk AND every field reads back to the
        // requested value. A partial, refused, or corrupting write leaves the
        // cache empty so the next getConfig() rebuilds from the actual on-disk
        // state instead of serving values that never landed.
        if (committed && buildConfig() == config) {
            if (live) store.recordLiveArmed(true)
            cache(config, rawConfig())
            return ConfigSave.STORED
        }
        configCache = null
        return if (committed) ConfigSave.STORED_UNVERIFIED else ConfigSave.REFUSED
    }
}
