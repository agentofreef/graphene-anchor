package local.grapheneanchor.phone

import android.os.SystemClock.elapsedRealtime
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.HexFormat
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal class PairingWindow private constructor(
    val mode: Mode,
    val deadline: Long,
    private val scope: ByteArray,
    private val mac: ByteArray? = null,
    val name: String? = null,
    private var key: ByteArray? = null,
    private var aad: ByteArray? = null
) {
    enum class Mode { MANUAL, QR }

    companion object {
        const val BLUETOOTH_PEER = "蓝牙"
        private const val LIFETIME = 60_000L
        private val random = SecureRandom()

        fun manual() = PairingWindow(Mode.MANUAL, elapsedRealtime() + LIFETIME,
            "GrapheneAnchor/enroll".toByteArray().sha256())

        private fun validPeer(peer: String) = peer == BLUETOOTH_PEER || peer == "127.0.0.1"

        fun canFinishForPresence(saved: Boolean, registeredKey: ByteArray, peer: String,
                                 permission: Permission, clientKey: ByteArray, source: String) =
            saved && permission == Permission.PRESENCE && validPeer(peer) && peer == source &&
                MessageDigest.isEqual(registeredKey, clientKey)

        fun bleMetadata(psm: Int, nonce: ByteArray, pin: ByteArray, window: PairingWindow? = null): ByteArray? {
            if (psm !in 0x80..0xff || nonce.size != 16 || pin.size != 97) return null
            val salt = nonce.copyOf()
            val header = ByteBuffer.allocate(54).put("GBL1".toByteArray()).putShort(psm.toShort())
                .put(salt).put((salt + pin).sha256()).array()
            return if (window == null) header else window.withReceipt(header, salt)
        }

        private fun decode(value: String, sizes: IntRange = 32..32): ByteArray {
            val bytes = Base64.getDecoder().decode(value)
            require(bytes.size in sizes && bytes.any { it != 0.toByte() })
            require(Base64.getEncoder().encodeToString(bytes) == value)
            return bytes
        }

        fun fromMac(text: String): PairingWindow {
            require(text.length <= 256 && text.all { it.code in 33..126 })
            val fields = text.split(':')
            require(fields.size == 8 && fields[0] == "GAQR2")
            require(fields[1] == "B" && fields[2] == "0" && fields[3] == "0")
            val mac = decode(fields[4])
            val ticket = decode(fields[5])
            val expiry = ByteBuffer.wrap(ticket).long
            val start = elapsedRealtime()
            val now = System.currentTimeMillis()
            require(expiry > now && expiry <= now + LIFETIME + 5_000)
            require((8 until ticket.size).any { ticket[it] != 0.toByte() })
            val name = decode(fields[7], 1..64).decodeToString(throwOnInvalidSequence = true)
            require(name.isNotBlank() && name.codePoints().noneMatch { point ->
                when (Character.getType(point)) {
                    Character.CONTROL.toInt(), Character.FORMAT.toInt(),
                    Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt() -> true
                    else -> false
                }
            })
            val key = decode(fields[6])
            require(!key.contentEquals(mac) && !key.contentEquals(ticket))
            return PairingWindow(Mode.QR, start + minOf(expiry - now, LIFETIME), ticket, mac,
                name, key, text.toByteArray(Charsets.UTF_8))
        }
    }

    val target: String? = mac?.let { HexFormat.of().withUpperCase().formatHex(it, 0, 8) }
    @Volatile private var closed = false
    private var bleReceipt: ByteArray? = null

    fun live(): Boolean {
        if (closed) return false
        if (elapsedRealtime() < deadline) return true
        // The expiry task may still be queued after sleep.
        clear()
        return false
    }

    fun supportsTransport(overBluetooth: Boolean) = mode == Mode.MANUAL || overBluetooth

    @Synchronized private fun withReceipt(header: ByteArray, salt: ByteArray): ByteArray? {
        if (!live()) return null
        if (mode == Mode.MANUAL) return header
        val receipt = bleReceipt ?: return null
        // Bind each lookup to its nonce without copying the raw ticket into the GATT value.
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(salt)
        return header + digest.digest(scope) + receipt
    }

    @Synchronized fun prepareBle(pin: ByteArray) {
        check(live() && mode == Mode.QR && bleReceipt == null)
        try {
            require(pin.size == 97)
            val nonce = ByteArray(12).also(random::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(checkNotNull(key), "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(checkNotNull(aad))
            bleReceipt = (nonce + cipher.doFinal(ByteArray(4) + pin)).also { check(it.size == 129) }
        } finally {
            eraseKey()
        }
    }

    fun permits(permission: Permission, known: Boolean, overBluetooth: Boolean): Boolean =
        live() && supportsTransport(overBluetooth) && when (mode) {
            Mode.MANUAL -> permission == Permission.PAIR && (!overBluetooth || known)
            Mode.QR -> permission == Permission.PAIR
        }

    fun acceptsSource(source: String) = when (mode) {
        Mode.MANUAL -> validPeer(source)
        Mode.QR -> source == BLUETOOTH_PEER
    }

    fun accepts(clientKey: ByteArray, ticket: ByteArray, source: String) =
        live() && acceptsSource(source) &&
            (mac == null || MessageDigest.isEqual(mac, clientKey.sha256())) && MessageDigest.isEqual(scope, ticket)

    private fun eraseKey() {
        key?.fill(0)
        aad?.fill(0)
        key = null
        aad = null
    }

    @Synchronized fun clear() {
        closed = true
        scope.fill(0)
        bleReceipt?.fill(0)
        bleReceipt = null
        eraseKey()
    }
}
