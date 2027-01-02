package local.grapheneanchor.phone

import java.io.DataInputStream
import java.io.OutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// The verified GAD3 connection has one writer. No page traffic is legal on this link.
internal class SessionVolumeProtocol(
    private val permission: Permission,
    private val volume: ByteArray,
    private val release: PageKeyRelease,
    private val stateLock: Any,
    private val checkFinalizeLocked: () -> Unit,
    private val checkRelease: () -> Unit
) {
    private enum class Finalization { PENDING, COMMIT_AUTHORIZED, RECEIPT_AUTHORIZED }

    private var finalization = Finalization.PENDING

    private fun authorizeFinalize(input: DataInputStream, expected: Finalization, next: Finalization) {
        checkRelease()
        require(input.available() == 0)
        synchronized(stateLock) {
            check(finalization == expected)
            checkFinalizeLocked()
            finalization = next
        }
    }

    // Keep the provider's HMAC state out of the long-lived connection loop.
    private fun derive(master: ByteArray, frame: ByteArray) {
        require(volume.size == 32 && volume.any { it != 0.toByte() })
        require(master.size == 32 && master.any { it != 0.toByte() })
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(master, mac.algorithm))
        check(mac.macLength == 32)
        mac.update("GA05/work".toByteArray(Charsets.US_ASCII))
        mac.update(volume)
        mac.update(1.toByte())
        mac.doFinal(frame, 1)
        check(frame.any { it != 0.toByte() })
        frame[0] = PhoneProtocol.ALLOW
    }

    fun serve(
        master: ByteArray, commit: (() -> Unit)?, input: DataInputStream, output: OutputStream,
        connected: () -> Unit, finalizing: (Boolean) -> Unit
    ): Nothing {
        val frame = ByteArray(33)
        try {
            try {
                require(permission.volumeFormat == VolumeFormat.GA05 && permission.createsVolume == (commit != null))
                derive(master, frame)
            } finally {
                master.fill(0)
            }
            release.publish(frame, output) {
                checkRelease()
                require(input.available() == 0)
            }
        } finally {
            frame.fill(0)
            release.revoke()
        }
        connected()
        if (commit != null) {
            require(input.readUnsignedByte() == 4)
            finalizing(true)
            authorizeFinalize(input, Finalization.PENDING, Finalization.COMMIT_AUTHORIZED)
            commit()
            authorizeFinalize(input, Finalization.COMMIT_AUTHORIZED, Finalization.RECEIPT_AUTHORIZED)
            output.write(PhoneProtocol.ALLOW.toInt())
            finalizing(false)
        }
        input.readUnsignedByte()
        error("Unexpected GA05 data")
    }
}
