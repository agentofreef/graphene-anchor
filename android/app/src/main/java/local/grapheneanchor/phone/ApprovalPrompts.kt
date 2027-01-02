package local.grapheneanchor.phone

/** UI only. ApprovalServer owns admission, deadlines and the final decision. */
internal class ApprovalPrompts(private val tapDelay: Long) {
    var current: Screen? = null
        private set
    var pendingCount = 0
        private set
    var readyAt = 0L
        private set
    private var submitted = false

    // Pending and first-proof screens belong to the dialog, never the page.
    // Presence is automatic. Pairing stays modal until the registration handoff.
    fun update(screens: List<Screen>, now: Long): List<Screen> {
        val (dialogs, page) = screens.partition {
            val permission = it.request?.permission
            permission != null && permission != Permission.PRESENCE &&
                (permission == Permission.PAIR || (it.startedAt ?: 0L) <= 0L)
        }
        val pending = dialogs.filter { it.startedAt == null }
        pendingCount = pending.size
        val candidates = pending.ifEmpty { dialogs }
        val previous = current
        val next = candidates.firstOrNull { it.request === previous?.request } ?: candidates.firstOrNull()
        if (next?.request !== previous?.request || next?.startedAt != previous?.startedAt) {
            submitted = false
            readyAt = now + tapDelay
        }
        current = next
        return page
    }

    // A refreshed view or another request with identical text cannot reuse a tap.
    fun decide(screen: Screen, allow: Boolean, now: Long): Boolean {
        if (screen !== current || submitted) return false
        val request = screen.request ?: return false
        if (allow && (screen.startedAt != null || now < readyAt || now >= (request.approvalUntil ?: Long.MAX_VALUE))) {
            return false
        }
        submitted = true
        return true
    }
}
