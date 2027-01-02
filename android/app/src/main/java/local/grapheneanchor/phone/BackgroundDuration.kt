package local.grapheneanchor.phone

import android.content.Context

internal class BackgroundDuration(context: Context) {
    companion object {
        const val DEFAULT_SECONDS = 20 * 60
        val PRESETS_SECONDS = listOf(5, 10, 20, 30, 60, 120, 180).map { it * 60 }
        val MAX_SECONDS = PRESETS_SECONDS.last()
        private const val KEY = "duration_seconds"

        fun fromStored(seconds: Int) = if (seconds in PRESETS_SECONDS) seconds else DEFAULT_SECONDS
    }

    private val preferences = context.getSharedPreferences("verification", Context.MODE_PRIVATE)

    val seconds: Int
        get() = fromStored(preferences.getInt(KEY, DEFAULT_SECONDS))

    fun save(seconds: Int): Boolean {
        if (seconds !in PRESETS_SECONDS) return false
        preferences.edit().putInt(KEY, seconds).apply()
        return true
    }
}
