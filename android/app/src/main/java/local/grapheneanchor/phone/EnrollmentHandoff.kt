package local.grapheneanchor.phone

import android.os.SystemClock.elapsedRealtime

// Called under ApprovalServer's session lock after signature and registry checks.
// Only the just-enrolled Mac may proceed to its first presence check without
// opening the login screen, once, on the original physical connection.
internal class EnrollmentHandoff(private val now: () -> Long = ::elapsedRealtime) {
    private class Attempt(val link: BleConnection, val device: String) {
        var until: Long? = null
    }

    private var attempt: Attempt? = null

    // Prepare and complete under the same server lock, on either side of the
    // registry commit. Only the original, still-pending attempt can become live.
    fun prepare(link: BleConnection, label: String, firstRegistration: Boolean): () -> Unit {
        if (!firstRegistration) {
            drop(link)
            return {}
        }
        val pending = Attempt(link, label)
        attempt = pending
        return {
            if (attempt === pending && pending.until == null && link.live) pending.until = now() + 5_000
        }
    }

    fun cancel(label: String) {
        if (attempt?.device == label) attempt = null
    }

    fun drop(link: BleConnection) {
        if (attempt?.link === link) attempt = null
    }

    fun admit(link: BleConnection, label: String, selected: String?): Boolean {
        val current = attempt
        val fresh = current?.link === link && current.device == label && current.until?.let { now() < it } == true
        drop(link)
        return link.live && (selected == label || fresh)
    }
}
