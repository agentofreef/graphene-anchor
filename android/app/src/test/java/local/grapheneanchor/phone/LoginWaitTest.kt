package local.grapheneanchor.phone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LoginWaitTest {
    private val bluetooth = ConnectionState(ConnectionMode.BLUETOOTH, ConnectionStatus.READY)
    private val simulator = bluetooth.copy(mode = ConnectionMode.LOOPBACK)
    private val request = Request("12345678", "fixture", Permission.PRESENCE, "A", null, {}, {})
    private val verifying = Screen("等待首次验证", request, 0)

    @Test fun onlyConfirmedAdvertisingEnablesBluetoothWaiting() {
        for (status in ConnectionStatus.entries) {
            val connection = bluetooth.copy(status = status)
            val wait = checkNotNull(connection.loginWait("A", emptyList()))
            assertEquals(status == ConnectionStatus.READY, connection.ready)
            assertEquals(connection.ready, wait.ripples)
            assertEquals(if (connection.ready) "A" else null, wait.loginTarget)
            assertFalse(wait.verifying)
        }
    }

    @Test fun radioActivityAndOtherRequestsCannotIndicateVerification() {
        val idle = checkNotNull(bluetooth.loginWait("A", listOf(Screen("连接已建立"))))
        assertFalse(idle.verifying)
        assertTrue(idle.ripples)
        for (other in listOf(
            verifying.copy(request = request.copy(device = "B")),
            verifying.copy(request = request.copy(permission = Permission.PAIR)),
            verifying.copy(request = request.copy(permission = Permission.DIAGNOSTIC)),
            verifying.copy(startedAt = null)
        )) assertNull(bluetooth.loginWait("A", listOf(other)))
        assertNull(bluetooth.loginWait("A", listOf(verifying, verifying)))
    }

    @Test fun verificationConsumesTargetAndFirstProofLeavesWaitingPage() {
        val wait = checkNotNull(bluetooth.loginWait("A", listOf(verifying)))
        assertTrue(wait.verifying)
        assertFalse(wait.ripples)
        assertNull(wait.loginTarget)
        assertNull(bluetooth.loginWait("A", listOf(verifying.copy(startedAt = 42))))
        assertNull(bluetooth.copy(status = ConnectionStatus.FAILED).loginWait("A", listOf(verifying)))
    }

    @Test fun simulatorIsAlwaysExplicitAndNeverAnimatesBluetooth() {
        for (screens in listOf(emptyList(), listOf(verifying))) {
            val wait = checkNotNull(simulator.loginWait("A", screens))
            assertTrue(wait.loopback)
            assertFalse(wait.ripples)
            assertEquals(screens.isNotEmpty(), wait.verifying)
        }
    }

    @Test fun aConsumedLoginNeverRearmsOnFailureOrALateIdleRefresh() {
        val waiting = checkNotNull(bluetooth.loginWait("A", emptyList()))
        val pending = checkNotNull(bluetooth.loginWait("A", listOf(verifying)))
        val preparing = checkNotNull(bluetooth.copy(status = ConnectionStatus.STARTING).loginWait("A", emptyList()))
        assertTrue(waiting.canFollow(preparing, null))
        assertTrue(waiting.canFollow(waiting, "A"))
        assertTrue(pending.canFollow(waiting, null))
        assertTrue(pending.canFollow(pending, null))
        assertFalse(waiting.canFollow(pending, null))
        assertFalse(waiting.canFollow(waiting, null))
        assertFalse(waiting.canFollow(waiting, "B"))
        assertFalse(preparing.canFollow(waiting, null))
    }

    @Test fun pendingPresenceRequiresAReadySelectionConsumedByTheServer() {
        val pending = checkNotNull(bluetooth.loginWait("A", listOf(verifying)))
        val preparing = checkNotNull(bluetooth.copy(status = ConnectionStatus.STARTING).loginWait("A", emptyList()))
        val waiting = checkNotNull(bluetooth.loginWait("A", emptyList()))
        assertFalse(pending.canFollow(preparing, null))
        assertFalse(pending.canFollow(waiting, "A"))
        assertFalse(pending.canFollow(waiting, "B"))
        assertFalse(pending.canFollow(waiting.copy(device = "B"), null))
        assertFalse(pending.canFollow(waiting.copy(connection = simulator), null))
    }

    @Test fun interruptedWaitShowsTheSpecificBluetoothBlockWithoutRearming() {
        val previous = checkNotNull(bluetooth.loginWait("A", emptyList()))
        for (block in listOf(ConnectionStatus.BLUETOOTH_OFF, ConnectionStatus.NEEDS_PERMISSION,
            ConnectionStatus.UNSUPPORTED)) {
            val disconnected = bluetooth.mode.afterFailure("transport failed") { block }
            assertEquals(block, disconnected.status)
            assertNull(disconnected.problem)
            assertTrue(disconnected.needsSetup)
            val next = checkNotNull(disconnected.loginWait("A", emptyList()))
            assertNull(next.loginTarget)
            assertFalse(next.canFollow(previous, null))
        }
        assertFalse(bluetooth.needsSetup)
        assertFalse(bluetooth.copy(status = ConnectionStatus.STARTING).needsSetup)
    }

    @Test fun unexplainedFailureKeepsRetryAndLoopbackNeverQueriesBluetooth() {
        val failed = bluetooth.mode.afterFailure("test failure") { null }
        assertEquals(ConnectionStatus.FAILED, failed.status)
        assertEquals("test failure", failed.problem)
        assertTrue(failed.needsSetup)
        val loopback = simulator.mode.afterFailure("test failure") { error("Bluetooth queried") }
        assertEquals(failed.copy(mode = ConnectionMode.LOOPBACK), loopback)
    }

    private val handoff = EnrollmentHandoff { 0L }
    private val selection = LoginSelection(handoff).apply { target = "A" }
    private val link = BleConnection()
    private val waiting = checkNotNull(bluetooth.loginWait("A", emptyList()))

    @Test fun backImmediatelyBeforeAdmissionClearsTheSelectionAndDeniesTheRequest() {
        assertFalse(waiting.mustLockOnBack(selection::cancelWaiting))
        assertNull(selection.target)
        assertFalse(selection.admitBluetooth(link, "A"))
    }

    @Test fun backDuringFreshFirstRegistrationAlsoCancelsAutomaticAdmission() {
        handoff.prepare(link, "A", firstRegistration = true).invoke()
        assertFalse(waiting.mustLockOnBack(selection::cancelWaiting))
        assertNull(selection.target)
        assertTrue(link.live)
        assertFalse(selection.admitBluetooth(link, "A"))
    }

    @Test fun backBeforeRegistrationCallbackPreventsLateAutomaticAdmission() {
        val complete = handoff.prepare(link, "A", firstRegistration = true)
        assertFalse(waiting.mustLockOnBack(selection::cancelWaiting))
        complete()
        assertFalse(selection.admitBluetooth(link, "A"))
        selection.target = "A"
        assertTrue(selection.admitBluetooth(link, "A"))
    }

    @Test fun cancellingASelectionDoesNotDropAnotherDevicesHandoff() {
        handoff.prepare(link, "B", firstRegistration = true).invoke()
        assertFalse(waiting.mustLockOnBack(selection::cancelWaiting))
        assertTrue(selection.admitBluetooth(link, "B"))
    }

    @Test fun backAfterConsumptionBeforeUiRefreshLocksEvenWithTheOldWaitingScreen() {
        assertTrue(selection.admitBluetooth(link, "A"))
        assertNull(selection.target)
        assertTrue(waiting.mustLockOnBack(selection::cancelWaiting))
        assertFalse(selection.admitBluetooth(link, "A"))
    }

    @Test fun backAfterProofFailureCannotRearmOrReuseTheSelection() {
        assertTrue(selection.admitBluetooth(link, "A"))
        val checking = checkNotNull(bluetooth.loginWait("A", listOf(verifying)))
        val failed = checkNotNull(bluetooth.loginWait("A", listOf(Screen("验证未通过"))))
        assertFalse(failed.canFollow(checking, selection.target))
        assertTrue(checking.mustLockOnBack(selection::cancelWaiting))
        assertNull(selection.target)
        assertFalse(selection.admitBluetooth(link, "A"))
    }

    @Test fun narrowWaitingTitleBreaksBetweenClausesAndKeepsTheFullSpokenLabel() {
        assertEquals("蓝牙已就绪，正在等待这台 Mac", waiting.title())
        assertEquals("蓝牙已就绪\n正在等待这台 Mac", waiting.title(stacked = true))
        val pending = checkNotNull(bluetooth.loginWait("A", listOf(verifying)))
        assertEquals("正在核验 Mac 身份", pending.title(stacked = true))
        val loopback = checkNotNull(simulator.loginWait("A", emptyList()))
        assertEquals(loopback.title(), loopback.title(stacked = true))
    }

    @Test fun animationNeedsVisibleFocusedWindowAndSystemMotion() {
        assertTrue(animateRipples(true, true, true, true))
        assertFalse(animateRipples(false, true, true, true))
        assertFalse(animateRipples(true, false, true, true))
        assertFalse(animateRipples(true, true, false, true))
        assertFalse(animateRipples(true, true, true, false))
    }
}
