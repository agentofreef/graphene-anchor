package local.grapheneanchor.phone

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.Bundle
import android.text.format.DateFormat
import java.util.Date
import java.util.UUID

/** One pair of controls per uninterrupted background session, including timer renewals. */
internal class BackgroundNotice(context: Context, private val channel: String) {
    enum class Exit { DISCONNECT, LOCK }

    companion object {
        const val STOP = "local.grapheneanchor.phone.STOP_VERIFICATION"
        const val DISMISS = "local.grapheneanchor.phone.DISMISS_VERIFICATION"
        private const val REVISION = "local.grapheneanchor.phone.NOTIFICATION_REVISION"

        // Presentation only. Permission to promote never grants or renews a session.
        fun liveUpdatesAllowed(context: Context): Boolean? {
            if (Build.VERSION.SDK_INT_FULL < Build.VERSION_CODES_FULL.BAKLAVA_1) return null
            return runCatching {
                context.getSystemService(NotificationManager::class.java)?.canPostPromotedNotifications()
            }.getOrNull()
        }

        fun canUpgrade(importance: Int, chosenImportance: Boolean, chosenSound: Boolean, visibility: Int) =
            importance == NotificationManager.IMPORTANCE_LOW && !chosenImportance && !chosenSound &&
                visibility !in Notification.VISIBILITY_SECRET..Notification.VISIBILITY_PUBLIC

        fun resolve(action: String?, id: String?, current: String?, until: Long?, pending: Long?, now: Long): Exit? {
            // A queued notification must never stop a later session or lock an idle phone.
            if (id == null || id != current || now >= (until ?: pending ?: return null)) return null
            return when (action) {
                STOP -> Exit.LOCK
                DISMISS -> Exit.DISCONNECT
                else -> null
            }
        }
    }

    val id = UUID.randomUUID().toString()
    private fun broadcast(context: Context, action: String): PendingIntent =
        PendingIntent.getBroadcast(context, 0, Intent(action).setPackage(context.packageName).setIdentifier(id),
            PendingIntent.FLAG_IMMUTABLE)

    private val stop = broadcast(context, STOP)
    private val dismiss = broadcast(context, DISMISS)

    fun build(context: Context, revision: Int, displayUntil: Long): Notification {
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val icon = Icon.createWithResource(context, android.R.drawable.ic_lock_lock)
        val action = Notification.Action.Builder(icon, context.getString(R.string.terminate_verification), stop)
            .setAuthenticationRequired(false).build()
        // The lock screen may expose the whole notification. Never include identities or request details.
        return Notification.Builder(context, channel)
            .setContentTitle(context.getString(R.string.background_notification))
            .setCategory(Notification.CATEGORY_STOPWATCH)
            .setContentText(context.getString(R.string.background_ends_at,
                DateFormat.getTimeFormat(context).format(Date(displayUntil))))
            .setDeleteIntent(dismiss)
            .addAction(action)
            .setSmallIcon(R.drawable.anchor)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOngoing(true).setOnlyAlertOnce(true).setLocalOnly(true)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            .addExtras(Bundle().apply { putInt(REVISION, revision) })
            .setWhen(displayUntil).setShowWhen(true).setUsesChronometer(true).setChronometerCountDown(true)
            .apply {
                if (Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1 &&
                    liveUpdatesAllowed(context) == true) {
                    setRequestPromotedOngoing(true)
                }
            }
            .setContentIntent(open).build()
    }

    fun matches(notice: Notification, revision: Int, displayUntil: Long): Boolean =
        notice.channelId == channel && notice.extras?.getInt(REVISION, -1) == revision && notice.`when` == displayUntil &&
            notice.flags and Notification.FLAG_FOREGROUND_SERVICE != 0 && notice.deleteIntent == dismiss &&
            notice.actions?.singleOrNull()?.actionIntent == stop

    fun cancel() {
        stop.cancel()
        dismiss.cancel()
    }
}
