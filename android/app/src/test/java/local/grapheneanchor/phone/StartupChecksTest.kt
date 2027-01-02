package local.grapheneanchor.phone

import android.app.NotificationManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StartupChecksTest {
    @Test fun notificationChecksRequireAnEnabledCountdownChannel() {
        assertNull(StartupChecks.channelEnabled(null))
        assertNull(StartupChecks.channelEnabled(NotificationManager.IMPORTANCE_UNSPECIFIED))
        assertEquals(false, StartupChecks.channelEnabled(NotificationManager.IMPORTANCE_NONE))
        assertEquals(true, StartupChecks.channelEnabled(NotificationManager.IMPORTANCE_LOW))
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
