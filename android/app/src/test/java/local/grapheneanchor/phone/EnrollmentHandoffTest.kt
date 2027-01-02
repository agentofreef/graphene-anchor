package local.grapheneanchor.phone

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EnrollmentHandoffTest {
    @Test fun normalLoginRequiresTheSelectedMacAndALiveLink() {
        val link = BleConnection()
        val handoff = EnrollmentHandoff { 0L }
        assertFalse(handoff.admit(link, "a", null))
        assertFalse(handoff.admit(link, "a", "b"))
        assertTrue(handoff.admit(link, "a", "a"))
        link.invalidate()
        assertFalse(handoff.admit(link, "a", "a"))
    }

    @Test fun reenrollmentDoesNotReplaceAnExplicitLogin() {
        val handoff = EnrollmentHandoff { 0L }
        val link = BleConnection()
        handoff.prepare(link, "a", firstRegistration = false).invoke()
        assertFalse(handoff.admit(link, "a", null))
        assertTrue(handoff.admit(link, "a", "a"))
    }

    @Test fun completionCannotReviveADroppedAttemptOrExtendTheDeadline() {
        var now = 0L
        val handoff = EnrollmentHandoff { now }
        val link = BleConnection()
        val dropped = handoff.prepare(link, "a", firstRegistration = true)
        handoff.drop(link)
        val current = handoff.prepare(link, "a", firstRegistration = true)
        dropped()
        assertFalse(handoff.admit(link, "a", null))
        current()
        assertFalse(handoff.admit(link, "a", null))

        val complete = handoff.prepare(link, "a", firstRegistration = true)
        complete()
        now += 5_000
        complete()
        assertFalse(handoff.admit(link, "a", null))
    }

    @Test fun registrationIsBoundToOneConnectionDeviceAndAttempt() {
        var now = 0L
        val link = BleConnection()
        val handoff = EnrollmentHandoff { now }
        handoff.prepare(link, "a", firstRegistration = true).invoke()
        assertFalse(handoff.admit(BleConnection(), "a", null))
        assertTrue(handoff.admit(link, "a", null))
        assertFalse(handoff.admit(link, "a", null))
        handoff.prepare(link, "a", firstRegistration = true).invoke()
        assertFalse(handoff.admit(link, "b", null))
        handoff.prepare(link, "a", firstRegistration = true).invoke()
        now += 5_000
        assertFalse(handoff.admit(link, "a", null))
        handoff.prepare(link, "a", firstRegistration = true).invoke()
        handoff.drop(link)
        assertFalse(handoff.admit(link, "a", null))
    }
}
