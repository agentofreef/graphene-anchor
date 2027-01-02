package local.grapheneanchor.phone

import android.Manifest
import android.app.ActivityManager
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.PowerManager

internal enum class SetupAction {
    NOTIFICATIONS, NOTIFICATION_SETTINGS, BACKGROUND, BATTERY, PHONE_LOCK, NEARBY, NEARBY_SETTINGS, BLUETOOTH_SETTINGS
}

private fun backgroundAllowed(context: Context) = runCatching {
    !checkNotNull(context.getSystemService(ActivityManager::class.java)).isBackgroundRestricted
}.getOrNull()

internal fun batteryExempt(context: Context) = runCatching {
    checkNotNull(context.getSystemService(PowerManager::class.java))
        .isIgnoringBatteryOptimizations(context.packageName)
}.getOrNull()

internal data class StartupChecks(
    val notifications: Boolean?,
    val background: Boolean?,
    val battery: Boolean?,
    val lockStatus: PhoneLock.Status
) {
    val phoneLock = lockStatus == PhoneLock.Status.READY
    private val items = listOf(notifications, background, battery, phoneLock)
    val readyCount = items.count { it == true }
    val itemCount = items.size

    companion object {
        fun read(context: Context) = StartupChecks(
            notifications = notificationsAllowed(context),
            background = backgroundAllowed(context),
            battery = batteryExempt(context),
            lockStatus = PhoneLock.status(context)
        )

        fun notificationsAllowed(context: Context): Boolean? = runCatching {
            if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                return@runCatching false
            }
            val manager = checkNotNull(context.getSystemService(NotificationManager::class.java))
            if (!manager.areNotificationsEnabled() || manager.areNotificationsPaused()) false
            else channelEnabled(VerificationService.countdownChannel(manager)?.importance)
        }.getOrNull()

        internal fun channelEnabled(importance: Int?): Boolean? = when (importance) {
            NotificationManager.IMPORTANCE_NONE -> false
            in NotificationManager.IMPORTANCE_MIN..NotificationManager.IMPORTANCE_MAX -> true
            else -> null
        }
    }
}

internal enum class BackgroundPower {
    OPTIMIZED, UNRESTRICTED, RESTRICTED, UNKNOWN;

    companion object {
        fun read(context: Context) = from(backgroundAllowed(context), batteryExempt(context))

        internal fun from(background: Boolean?, battery: Boolean?) = when {
            background == false -> RESTRICTED
            background == null || battery == null -> UNKNOWN
            battery -> UNRESTRICTED
            else -> OPTIMIZED
        }
    }
}
