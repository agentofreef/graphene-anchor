package local.grapheneanchor.phone

import org.junit.Assert.assertEquals
import org.junit.Test

class PhoneNavigationTest {
    @Test fun creatingADiskKeepsDisconnectAvailableWithoutDuplicatingTheHeaderAction() {
        for (permission in listOf(Permission.CREATE, Permission.CREATE_LOCAL, Permission.CREATE_SESSION)) {
            // The footer is independent of whether the Mac is ready for timed verification.
            assertEquals(SessionLock.FOOTER, sessionLock(permission, 2, timed = false))
            assertEquals(SessionLock.NONE, sessionLock(permission, 2, timed = true))
        }
        for (permission in listOf(Permission.OPEN, Permission.OPEN_LOCAL, Permission.OPEN_SESSION)) {
            assertEquals(SessionLock.NONE, sessionLock(permission, 2, timed = false))
        }
        assertEquals(SessionLock.HEADER, sessionLock(Permission.PREVIEW, 2, timed = false))
        assertEquals(SessionLock.HEADER, sessionLock(null, 3, timed = false))
        assertEquals(SessionLock.NONE, sessionLock(Permission.CREATE_SESSION, 1, timed = false))
    }

    @Test fun loginStaysWithTheTappedMacOrIsCancelled() {
        val login = PhonePage.LOGIN
        assertEquals("A", login.loginDevice("A", setOf("A"), true))
        assertEquals(null, login.loginDevice(null, setOf("A"), true))
        assertEquals(null, login.loginDevice("A", setOf("B"), true))
        assertEquals(null, login.loginDevice("A", setOf("A", "B"), true))
        assertEquals(null, login.loginDevice("A", emptySet(), true))
        assertEquals(null, login.loginDevice("A", setOf("A"), false))
        assertEquals(null, PhonePage.DEVICES.loginDevice("A", setOf("A"), true))
        assertEquals(null, PhonePage.BACKGROUND.loginDevice("A", setOf("A"), true))
    }

    @Test fun existingRegistrationNeverOpensFirstBinding() {
        assertEquals(PhonePage.DEVICES, PhonePage.BIND.resolve(1, idle = true))
        assertEquals(PhonePage.DEVICES, PhonePage.DEVICES.resolve(1, idle = true))
        assertEquals(PhonePage.BIND, PhonePage.DEVICES.resolve(0, idle = true))
    }

    @Test fun loginSurvivesSetupButYieldsToSessionsAndRegistrationChanges() {
        assertEquals(PhonePage.LOGIN, PhonePage.LOGIN.resolve(1, idle = true))
        assertEquals(PhonePage.DEVICES, PhonePage.LOGIN.resolve(1, idle = false))
        assertEquals(PhonePage.DEVICES, PhonePage.LOGIN.resolve(2, idle = true))
        assertEquals(PhonePage.BIND, PhonePage.LOGIN.resolve(0, idle = true))
        assertEquals(PhonePage.BACKGROUND, PhonePage.BACKGROUND.resolve(1, idle = false))
    }

    @Test fun leavingOrLosingTheSelectedRegistrationCancelsEvenDuringVerification() {
        val connection = ConnectionState(ConnectionMode.BLUETOOTH, ConnectionStatus.READY)
        val request = Request("12345678", "fixture", Permission.PRESENCE, "A", null, {}, {})
        val verifying = listOf(Screen("等待首次验证", request, 0))
        val bound = mapOf("A" to null)
        fun wait(page: PhonePage = PhonePage.LOGIN, focused: Boolean = true,
                 devices: Map<String, ClientRegistry.Revocation?> = bound) =
            page.loginWait("A", devices, focused, connection, verifying)
        assertEquals(true, wait()?.verifying)
        assertEquals(null, wait(PhonePage.DEVICES))
        assertEquals(null, wait(focused = false))
        assertEquals(null, wait(devices = mapOf("B" to null)))
        assertEquals(null, wait(devices = bound + ("B" to null)))
        for (status in ClientRegistry.Revocation.entries) {
            assertEquals(null, wait(devices = mapOf("A" to status)))
        }
        assertEquals(null, PhonePage.LOGIN.loginWait(null, bound, true, connection, verifying))
        assertEquals(null, PhonePage.LOGIN.loginWait("A", bound, true, null, verifying))
    }
}
