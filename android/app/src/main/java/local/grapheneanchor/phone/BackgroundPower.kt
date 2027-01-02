package local.grapheneanchor.phone

import android.Manifest
import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.PowerManager
import android.provider.Settings

internal enum class SetupAction {
    NOTIFICATIONS, NOTIFICATION_SETTINGS, LOCK_SCREEN_SETTINGS, COUNTDOWN_SETTINGS, LIVE_UPDATE_SETTINGS,
    BACKGROUND, BATTERY, PHONE_LOCK, NEARBY, NEARBY_SETTINGS, BLUETOOTH_SETTINGS
}

/** Advisory only. A posted notification says nothing about what System UI actually renders. */
internal enum class LockScreenNotice(val label: String) {
    SYSTEM_HIDDEN("系统已关闭"), CHANNEL_HIDDEN("已隐藏"), PRIVATE("可能隐藏内容"),
    QUIET("静默通知"), CHECK("检查设置");

    val hidden get() = this == SYSTEM_HIDDEN || this == CHANNEL_HIDDEN

    companion object {
        fun read(context: Context): LockScreenNotice {
            // AOSP marks this preference readable. Vendors may omit or restrict it.
            val enabled = runCatching {
                Settings.Secure.getInt(context.contentResolver, "lock_screen_show_notifications")
            }.getOrNull()
            val channel = runCatching {
                context.getSystemService(NotificationManager::class.java)?.let(VerificationService::countdownChannel)
            }.getOrNull()
            return status(enabled, channel?.importance, channel?.lockscreenVisibility)
        }

        fun status(enabled: Int?, importance: Int?, visibility: Int?) = when {
            enabled == 0 -> SYSTEM_HIDDEN
            visibility == Notification.VISIBILITY_SECRET -> CHANNEL_HIDDEN
            visibility == Notification.VISIBILITY_PRIVATE -> PRIVATE
            importance in NotificationManager.IMPORTANCE_MIN..NotificationManager.IMPORTANCE_LOW -> QUIET
            else -> CHECK
        }
    }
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
