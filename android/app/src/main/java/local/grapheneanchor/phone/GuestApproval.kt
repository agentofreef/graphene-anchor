package local.grapheneanchor.phone

import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.TimeoutException

// Owned by exactly one OPEN session. Access, including the liveness callback, is
// serialized by ApprovalServer. An old request can never migrate to a reopened disk.
internal class GuestVolume(
    val opening: PhoneProtocol,
    private val presence: PhoneProtocol,
    private val link: BleConnection?,
    private val ready: () -> Boolean
) {
    private val used = mutableSetOf<ByteBuffer>()

    init {
        require(opening.permission.opensVolume && presence.permission == Permission.PRESENCE)
        require(opening.samePeers(presence))
    }

    fun bind(request: PhoneProtocol, currentPresence: PhoneProtocol, connection: BleConnection?) {
        val manifest = requireNotNull(request.guest)
        require(currentPresence === presence && connection === link && request.samePeers(opening))
        require(manifest.matches(opening))
        checkLive()
        require(used.add(manifest.nonce))
    }

    fun checkLive() = check(link?.live != false && ready())
}

// The Mac starts its approval timer before sending the manifest. A pending
// stream can therefore close on timeout just before our own alarm fires.
internal class TransferApproval private constructor(val until: Long, private val backup: Boolean) {
    private enum class State { PENDING, AWAITING_FIRST_PROOF, GRANTED }

    companion object {
        const val WINDOW_MS = 60_000L
        fun begin(permission: Permission, now: Long) =
            if (permission.locksOnDenial) TransferApproval(now + WINDOW_MS, permission.isBackup) else null
    }

    private var state = State.PENDING

    fun commit(now: Long) {
        check(state == State.PENDING && now < until)
        state = if (backup) State.AWAITING_FIRST_PROOF else State.GRANTED
    }

    // Receipt commitment starts the proof deadline. Only a successful ordinary
    // proof write permits the backup control to close without locking presence.
    fun firstProofDelivered() {
        check(state == State.AWAITING_FIRST_PROOF)
        state = State.GRANTED
    }

    fun locksOnEnd(byUser: Boolean, timedOut: Boolean) = byUser || timedOut || state != State.GRANTED
}

// EOF and a failed liveness check can beat the scheduled alarm to the session
// lock. After approval use the current proof and data limits, not the 60 s prompt.
internal fun authorizationTimedOut(
    now: Long, controlDeadline: Long, dataDeadline: Long, alarmFired: Boolean, failure: Throwable?
) = alarmFired || now >= minOf(controlDeadline, dataDeadline) ||
    failure is SocketTimeoutException || failure is TimeoutException
