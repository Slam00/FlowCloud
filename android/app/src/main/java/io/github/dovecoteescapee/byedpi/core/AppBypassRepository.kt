package io.github.dovecoteescapee.byedpi.core

import android.content.Context
import io.github.dovecoteescapee.byedpi.utility.getPreferences

/**
 * Per-app VPN routing policy (adapted from usque-app's PerAppProxy):
 * supports Exclude (bypass selected apps) and Include (VPN only for selected apps)
 * with separate persisted package lists so switching modes never loses selections.
 */
enum class AppRoutingMode {
    Exclude,
    Include;

    companion object {
        fun fromName(value: String?): AppRoutingMode = when (value?.lowercase()) {
            "include" -> Include
            else -> Exclude
        }
    }
}

class AppBypassRepository(context: Context) {
    companion object {
        private const val PACKAGES_KEY = "vpn_bypass_packages"
        private const val INCLUDE_PACKAGES_KEY = "vpn_include_packages"
        private const val MODE_KEY = "vpn_app_routing_mode"
        private const val MAX_PACKAGES = 1024
        private val PACKAGE_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")

        internal fun sanitize(packages: Set<String>, selfPackage: String): Set<String> =
            packages.asSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() && it != selfPackage && PACKAGE_REGEX.matches(it) }
                .take(MAX_PACKAGES)
                .toCollection(sortedSetOf())
    }

    private val selfPackage = context.applicationContext.packageName
    private val preferences = context.getPreferences()

    fun loadMode(): AppRoutingMode =
        AppRoutingMode.fromName(preferences.getString(MODE_KEY, null))

    fun saveMode(mode: AppRoutingMode) {
        preferences.edit().putString(MODE_KEY, mode.name.lowercase()).apply()
    }

    fun load(): Set<String> = loadForMode(AppRoutingMode.Exclude)

    fun save(packages: Set<String>) = saveForMode(AppRoutingMode.Exclude, packages)

    fun loadIncluded(): Set<String> = loadForMode(AppRoutingMode.Include)

    fun saveIncluded(packages: Set<String>) = saveForMode(AppRoutingMode.Include, packages)

    fun loadForMode(mode: AppRoutingMode): Set<String> {
        val key = if (mode == AppRoutingMode.Include) INCLUDE_PACKAGES_KEY else PACKAGES_KEY
        return sanitize(preferences.getStringSet(key, emptySet()).orEmpty(), selfPackage)
    }

    fun saveForMode(mode: AppRoutingMode, packages: Set<String>) {
        val key = if (mode == AppRoutingMode.Include) INCLUDE_PACKAGES_KEY else PACKAGES_KEY
        preferences.edit()
            .putStringSet(key, sanitize(packages, selfPackage).toMutableSet())
            .apply()
    }

    fun loadActivePackages(): Pair<AppRoutingMode, Set<String>> {
        val mode = loadMode()
        return mode to loadForMode(mode)
    }
}
