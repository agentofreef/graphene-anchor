package local.grapheneanchor.phone

import org.junit.Assert.*
import org.junit.Test

class ApprovalPromptsTest {
    private val prompts = ApprovalPrompts(500)
    private fun screen(permission: Permission, started: Long? = null, until: Long? = null) =
        Screen(permission.name, Request("1234ABCD", "volume", permission, "mac", null, {}, {},
            approvalUntil = until), started)

    @Test fun requestsNeverJoinThePageOrReplacePresence() {
        val presence = screen(Permission.PRESENCE, 21)
        val disk = screen(Permission.OPEN_SESSION, 31)
        for (permission in Permission.entries - Permission.PRESENCE) {
            val pending = screen(permission)
            val page = prompts.update(listOf(presence, disk, pending), 10)
            assertEquals(listOf(presence, disk), page)
            assertSame(pending, prompts.current)
        }
        val verifying = presence.copy(startedAt = 0)
        assertEquals(listOf(verifying), prompts.update(listOf(verifying), 20))
        assertNull(prompts.current)
    }

    @Test fun replacementDoesNotInheritConsentOrTapDelay() {
        val first = screen(Permission.OPEN_SESSION)
        val second = first.copy(request = first.request!!.copy())
        assertEquals(first, second)
        prompts.update(listOf(first), 0)
        prompts.update(listOf(second), 500)
        assertSame(second, prompts.current)
        assertFalse(prompts.decide(first, true, 1200))
        assertFalse(prompts.decide(second, true, 999))
        assertTrue(prompts.decide(second, true, 1000))
        prompts.update(listOf(second), 1300)
        assertFalse(prompts.decide(second, true, 1400))
        assertFalse(prompts.decide(second, false, 1400))
    }

    @Test fun firstProofIsNeverAnotherDecision() {
        val request = screen(Permission.CREATE_SESSION)
        val verifying = request.copy(startedAt = 0)
        val active = request.copy(startedAt = 1)
        prompts.update(listOf(request), 0)
        assertTrue(prompts.update(listOf(verifying), 1000).isEmpty())
        assertSame(verifying, prompts.current)
        assertFalse(prompts.decide(request, true, 1100))
        assertFalse(prompts.decide(verifying, true, 2000))
        assertEquals(listOf(active), prompts.update(listOf(active), 2100))
        assertNull(prompts.current)
    }

    @Test fun concurrentRequestsDoNotSwitchUnderTheFinger() {
        val first = screen(Permission.OPEN_SESSION)
        val other = screen(Permission.EXPORT_VOLUME)
        prompts.update(listOf(first), 0)
        prompts.update(listOf(other, first), 450)
        assertSame(first, prompts.current)
        assertTrue(prompts.decide(first, true, 500))
        prompts.update(listOf(other, first.copy(startedAt = 0)), 600)
        assertSame(other, prompts.current)
        assertFalse(prompts.decide(other, true, 601))
        assertTrue(prompts.decide(other, false, 601))
    }

    @Test fun timeoutAndLockInvalidateThePrompt() {
        val pending = screen(Permission.ATTACH_USB, until = 800)
        prompts.update(listOf(pending), 0)
        assertFalse(prompts.decide(pending, true, 800))
        prompts.update(listOf(Screen("已锁定")), 801)
        assertNull(prompts.current)
        assertFalse(prompts.decide(pending, false, 802))
    }
}
