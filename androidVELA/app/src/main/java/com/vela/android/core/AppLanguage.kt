package com.vela.android.core

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import java.util.Locale

/**
 * The "Language" setting: [SYSTEM], [ENGLISH] or [FRENCH].
 *
 * On Android 13+ this is the system per-app language (the same value as
 * Settings › Apps › VELA › Language), so the system applies it everywhere and
 * restarts the activities. Older versions keep it in preferences, and every
 * activity, service and the application wrap their context with [wrap].
 */
object AppLanguage {
    const val SYSTEM = "system"
    const val ENGLISH = "en"
    const val FRENCH = "fr"

    private const val PREFS = "vela_language"
    private const val KEY = "language"

    fun get(context: Context): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val locales = context.getSystemService(LocaleManager::class.java)?.applicationLocales
            return when (locales?.takeIf { !it.isEmpty }?.get(0)?.language) {
                ENGLISH -> ENGLISH
                FRENCH -> FRENCH
                else -> SYSTEM
            }
        }
        return storedPreference(context)
    }

    fun set(activity: Activity, language: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.getSystemService(LocaleManager::class.java)?.applicationLocales =
                if (language == SYSTEM) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(language)
            return
        }
        activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, language).apply()
        // Text built from the application context (sync errors, notifications)
        // follows too, without waiting for the next app start.
        val app = activity.applicationContext
        @Suppress("DEPRECATION")
        app.resources.updateConfiguration(configurationFor(app, language), app.resources.displayMetrics)
        activity.recreate()
    }

    /** [base] with the chosen language applied (Android 12 and older). */
    fun wrap(base: Context): Context {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return base
        val language = storedPreference(base)
        if (language == SYSTEM) return base
        return base.createConfigurationContext(configurationFor(base, language))
    }

    private fun storedPreference(context: Context): String =
        when (context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, SYSTEM)) {
            ENGLISH -> ENGLISH
            FRENCH -> FRENCH
            else -> SYSTEM
        }

    private fun configurationFor(context: Context, language: String): Configuration {
        val config = Configuration(context.resources.configuration)
        val locales = if (language == SYSTEM) {
            Configuration(android.content.res.Resources.getSystem().configuration).locales
        } else {
            LocaleList(Locale.forLanguageTag(language))
        }
        config.setLocales(locales)
        return config
    }
}
