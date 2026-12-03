package com.vela.android.core

import android.content.Context
import org.json.JSONObject

/**
 * Translates text produced by VELA's Rust core (errors from the native
 * bridge, import labels) with the shared catalogue `core-messages.json`,
 * packaged from `i18n/` at the repo root. The core keeps producing English.
 *
 * A catalogue key is the Rust format string, e.g. "Sync failed: {e}". Its
 * placeholders match any text, and the matched values are translated too,
 * since they are often another core message.
 */
object CoreMessages {
    private const val MAX_DEPTH = 3
    private val placeholder = Regex("\\{[^{}]*\\}")

    private class Template(val pattern: Regex, val tokens: List<String>, val french: String, val literalLength: Int)

    @Volatile private var appContext: Context? = null
    private var exact: Map<String, String> = emptyMap()
    private var templates: List<Template> = emptyList()
    private var loaded = false

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    /** [message] in the app's language; unchanged in English or when unknown. */
    fun localize(message: String): String {
        val context = appContext ?: return message
        if (message.isEmpty() || context.resources.configuration.locales[0].language != "fr") return message
        ensureLoaded(context)
        return translate(message, 0)
    }

    @Synchronized
    private fun ensureLoaded(context: Context) {
        if (loaded) return
        loaded = true
        val json = runCatching {
            context.assets.open("core-messages.json").bufferedReader().use { it.readText() }
        }.getOrNull() ?: return
        val french = JSONObject(json).optJSONObject("fr") ?: return
        val exactMap = HashMap<String, String>()
        val list = ArrayList<Template>()
        for (english in french.keys()) {
            val value = french.getString(english)
            val tokens = placeholder.findAll(english).map { it.value }.toList()
            if (tokens.isEmpty()) {
                exactMap[english] = value
                continue
            }
            val literals = english.split(placeholder)
            val source = literals.joinToString("([\\s\\S]+?)") { Regex.escape(it) }
            list += Template(Regex("^$source$"), tokens, value, literals.sumOf { it.length })
        }
        // Most specific first: "Sync failed: {e}" before "{e}".
        exact = exactMap
        templates = list.sortedByDescending { it.literalLength }
    }

    private fun translate(message: String, depth: Int): String {
        exact[message]?.let { return it }
        if (depth >= MAX_DEPTH) return message
        for (template in templates) {
            val match = template.pattern.matchEntire(message) ?: continue
            val values = match.groupValues.drop(1).map { translate(it, depth + 1) }
            val named = HashMap<String, String>()
            val positional = ArrayList<String>()
            template.tokens.forEachIndexed { index, token ->
                if (token == "{}") positional += values[index] else named.putIfAbsent(token, values[index])
            }
            var next = 0
            return placeholder.replace(template.french) { result ->
                val token = result.value
                if (token == "{}") positional.getOrNull(next++) ?: token else named[token] ?: token
            }
        }
        return message
    }
}
