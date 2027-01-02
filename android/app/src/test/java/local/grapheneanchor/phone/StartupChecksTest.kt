package local.grapheneanchor.phone

import android.app.Notification
import android.app.NotificationManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StartupChecksTest {
    @Test fun phoneLockRequiresTheForegroundFullUserCredentialAndGrantedPolicy() {
        fun status(supported: Boolean = true, foreground: Boolean = true, profile: Boolean = false,
                   secure: Boolean = true, active: Boolean = true, granted: Boolean = true) =
            PhoneLock.status(supported, foreground, profile, secure, active, granted)

        assertEquals(PhoneLock.Status.READY, status())
        assertEquals(PhoneLock.Status.UNAVAILABLE, status(supported = false))
        assertEquals(PhoneLock.Status.UNAVAILABLE, status(foreground = false))
        assertEquals(PhoneLock.Status.UNAVAILABLE, status(profile = true))
        assertEquals(PhoneLock.Status.UNAVAILABLE, status(granted = false))
        assertEquals(PhoneLock.Status.CREDENTIAL, status(secure = false))
        assertEquals(PhoneLock.Status.CREDENTIAL, status(secure = false, active = false, granted = false))
        assertEquals(PhoneLock.Status.ADMIN, status(active = false, granted = false))
    }

    @Test fun emergencyLockFailsClosedWhenUnavailableOrDenied() {
        var requests = 0
        for (status in PhoneLock.Status.entries) {
            assertEquals(status == PhoneLock.Status.READY, PhoneLock.submit(status) { requests++ })
        }
        assertEquals(1, requests)
        assertEquals(false, PhoneLock.submit(PhoneLock.Status.READY) { throw SecurityException("revoked") })
    }

    @Test fun startupCountsOnlyConfirmedItems() {
        val checks = StartupChecks(true, true, true, PhoneLock.Status.READY)
        assertEquals(4, checks.itemCount)
        assertEquals(4, checks.readyCount)
        assertEquals(true, checks.phoneLock)
        assertEquals(1, checks.copy(notifications = null, background = false, battery = null).readyCount)
        for (status in PhoneLock.Status.entries.filterNot { it == PhoneLock.Status.READY }) {
            val incomplete = checks.copy(lockStatus = status)
            assertEquals(false, incomplete.phoneLock)
            assertEquals(3, incomplete.readyCount)
            assertEquals(4, incomplete.itemCount)
        }
    }

    @Test fun notificationChecksRequireAnEnabledCountdownChannel() {
        assertNull(StartupChecks.channelEnabled(null))
        assertNull(StartupChecks.channelEnabled(NotificationManager.IMPORTANCE_UNSPECIFIED))
        assertEquals(false, StartupChecks.channelEnabled(NotificationManager.IMPORTANCE_NONE))
        assertEquals(true, StartupChecks.channelEnabled(NotificationManager.IMPORTANCE_LOW))
    }

    @Test fun postingAndLockScreenVisibilityAreSeparate() {
        val normal = NotificationManager.IMPORTANCE_DEFAULT
        val low = NotificationManager.IMPORTANCE_LOW
        val public = Notification.VISIBILITY_PUBLIC
        assertEquals(true, StartupChecks.channelEnabled(normal))
        assertEquals(LockScreenNotice.SYSTEM_HIDDEN, LockScreenNotice.status(0, normal, public))
        assertEquals(LockScreenNotice.CHANNEL_HIDDEN,
            LockScreenNotice.status(1, normal, Notification.VISIBILITY_SECRET))
        assertEquals(LockScreenNotice.PRIVATE, LockScreenNotice.status(1, normal, Notification.VISIBILITY_PRIVATE))
        assertEquals(LockScreenNotice.QUIET, LockScreenNotice.status(1, low, public))
        // Neither posting nor a public notification proves that an OEM shows it.
        assertEquals(LockScreenNotice.CHECK, LockScreenNotice.status(1, normal, public))
        assertEquals(LockScreenNotice.CHECK, LockScreenNotice.status(null, null, null))
        assertEquals(LockScreenNotice.CHECK, LockScreenNotice.status(1, normal, -1000))
    }

    @Test fun batteryExemptionNeverOverridesAnExplicitBackgroundRestriction() {
        for (battery in listOf(false, true, null)) {
            assertEquals(BackgroundPower.RESTRICTED, BackgroundPower.from(false, battery))
            assertEquals(BackgroundPower.UNKNOWN, BackgroundPower.from(null, battery))
        }
        assertEquals(BackgroundPower.UNKNOWN, BackgroundPower.from(true, null))
        assertEquals(BackgroundPower.UNRESTRICTED, BackgroundPower.from(true, true))
        assertEquals(BackgroundPower.OPTIMIZED, BackgroundPower.from(true, false))
    }
}
