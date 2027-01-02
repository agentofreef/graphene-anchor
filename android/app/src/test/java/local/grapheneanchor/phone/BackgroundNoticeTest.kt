package local.grapheneanchor.phone

import android.app.NotificationManager
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundNoticeTest {
    @Test fun onlyReplaceTheOldSilentDefaultWhenTheUserHasNotChangedIt() {
        fun canUpgrade(importance: Int = NotificationManager.IMPORTANCE_LOW, adjusted: Boolean = false,
                       sound: Boolean = false, visibility: Int = -1000) =
            BackgroundNotice.canUpgrade(importance, adjusted, sound, visibility)

        assertTrue(canUpgrade())
        assertFalse(canUpgrade(importance = NotificationManager.IMPORTANCE_NONE))
        assertFalse(canUpgrade(importance = NotificationManager.IMPORTANCE_MIN))
        assertFalse(canUpgrade(adjusted = true))
        assertFalse(canUpgrade(sound = true))
        for (visibility in -1..1) assertFalse(canUpgrade(visibility = visibility))
    }

    private fun resolve(action: String?, id: String? = "current", current: String? = "current",
                        until: Long? = 200L, pending: Long? = null) =
        BackgroundNotice.resolve(action, id, current, until, pending, now = 100L)

    @Test fun onlyExplicitTerminationRequestsSystemLock() {
        assertEquals(BackgroundNotice.Exit.LOCK, resolve(BackgroundNotice.STOP))
        assertEquals(BackgroundNotice.Exit.DISCONNECT, resolve(BackgroundNotice.DISMISS))
        assertNull(resolve("other"))
        assertNull(resolve(null))
    }

    @Test fun notificationsCannotAffectAnotherSessionOrAnIdlePhone() {
        for (action in listOf(BackgroundNotice.STOP, BackgroundNotice.DISMISS)) {
            assertNull(resolve(action, id = null))
            assertNull(resolve(action, current = null))
            assertNull(resolve(action, id = "old"))
            assertNull(resolve(action, until = null))
            assertNull(resolve(action, until = 100L))
            assertNull(resolve(action, until = 99L, pending = 300L))
        }
    }

    @Test fun visibleStopStillWorksWhileStartingOrRenewing() {
        assertEquals(BackgroundNotice.Exit.LOCK, resolve(BackgroundNotice.STOP, until = null, pending = 200L))
        assertEquals(BackgroundNotice.Exit.LOCK, resolve(BackgroundNotice.STOP, pending = 300L))
        assertNull(resolve(BackgroundNotice.STOP, until = null, pending = 100L))
    }
}
