package local.grapheneanchor.phone

import android.content.Context

internal class BackgroundDuration(context: Context) {
    companion object {
        const val DEFAULT_SECONDS = 1_200
        const val MAX_SECONDS = 1_200
        private const val KEY = "duration_seconds"

        fun parse(text: String): Int? {
            if (text.isEmpty() || !text.all(Char::isDigit)) return null
            return text.toIntOrNull()?.takeIf { it in 1..MAX_SECONDS }
        }
    }

    private val preferences = context.getSharedPreferences("verification", Context.MODE_PRIVATE)

    val seconds: Int
        get() = preferences.getInt(KEY, DEFAULT_SECONDS).takeIf { it in 1..MAX_SECONDS } ?: DEFAULT_SECONDS

    fun save(text: String): Boolean {
        val next = parse(text) ?: return false
        preferences.edit().putInt(KEY, next).apply()
        return true
    }
}
