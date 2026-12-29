package local.grapheneanchor.phone

import android.os.SystemClock.elapsedRealtime
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.HexFormat
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal fun privateAddress(text: String): InetAddress {
    val parts = text.split('.')
    require(parts.size == 4)
    val octets = ByteArray(4) { index ->
        val number = parts[index].toInt()
        require(number in 0..255 && number.toString() == parts[index])
        number.toByte()
    }
    return InetAddress.getByAddress(octets).also { require(it.isSiteLocalAddress) }
}

internal class PairingWindow private constructor(
    val mode: Mode,
    val deadline: Long,
    private val scope: ByteArray,
    private val mac: ByteArray? = null,
    val address: InetAddress? = null,
    val port: Int = 0,
    val name: String? = null,
    private var key: ByteArray? = null,
    private var aad: ByteArray? = null
) {
    enum class Mode { MANUAL, QR, CODE }

    companion object {
        private const val LIFETIME = 60_000L
        private val random = SecureRandom()

        fun manual() = PairingWindow(Mode.MANUAL, elapsedRealtime() + LIFETIME,
            "GrapheneAnchor/enroll".toByteArray().sha256())

        fun canFinishForPresence(saved: Boolean, registeredKey: ByteArray, peer: String,
                                 permission: Permission, clientKey: ByteArray, source: String) =
            saved && permission == Permission.PRESENCE && peer == source &&
                MessageDigest.isEqual(registeredKey, clientKey)

        fun code(): PairingWindow {
            val deadline = elapsedRealtime() + LIFETIME
            val ticket = ByteArray(32).also(random::nextBytes)
            ByteBuffer.wrap(ticket).putLong(System.currentTimeMillis() + LIFETIME)
            return PairingWindow(Mode.CODE, deadline, ticket)
        }

        fun digits(binding: ByteArray): String {
            require(binding.size == 32)
            val value = ByteBuffer.wrap(binding).int.toLong() and 0xffff_ffffL
            return (value % 100_000_000).toString().padStart(8, '0')
        }

        fun instance(pin: ByteArray): String {
            require(pin.size == 97)
            val nonce = ByteArray(12).also(random::nextBytes)
            val encoder = Base64.getUrlEncoder().withoutPadding()
            val commitment = (nonce + pin.copyOf(32)).sha256()
            return "GA-" + encoder.encodeToString(nonce) + encoder.encodeToString(commitment)
        }

        private fun decode(value: String, sizes: IntRange = 32..32): ByteArray {
            val bytes = Base64.getDecoder().decode(value)
            require(bytes.size in sizes && bytes.any { it != 0.toByte() })
            require(Base64.getEncoder().encodeToString(bytes) == value)
            return bytes
        }

        fun fromMac(text: String): PairingWindow {
            require(text.length <= 256 && text.startsWith("GAQR2:M:") && text.all { it.code in 33..126 })
            val fields = text.split(':')
            require(fields.size == 8)
            val address = privateAddress(fields[2])
            val port = fields[3].toInt()
            require(port in 1024..65535 && port.toString() == fields[3])
            val mac = decode(fields[4])
            val ticket = decode(fields[5])
            val expiry = ByteBuffer.wrap(ticket).long
            val start = elapsedRealtime()
            val now = System.currentTimeMillis()
            require(expiry > now && expiry <= now + LIFETIME + 5_000)
            require(ticket.drop(8).any { it != 0.toByte() })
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
                address, port, name, key, text.toByteArray(Charsets.US_ASCII))
        }
    }

    val target: String? = mac?.let { HexFormat.of().withUpperCase().formatHex(it, 0, 8) }
    @Volatile var peer: String? = address?.hostAddress
        private set
    @Volatile var loginCode: String? = null
        private set
    @Volatile private var closed = false

    fun live() = !closed && elapsedRealtime() < deadline

    @Synchronized fun seal(phone: InetAddress, pin: ByteArray): ByteArray {
        check(live() && mode == Mode.QR)
        try {
            require(phone is Inet4Address && phone.isSiteLocalAddress && phone != address && pin.size == 97)
            val nonce = ByteArray(12).also(random::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(checkNotNull(key), "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(checkNotNull(aad))
            return (nonce + cipher.doFinal(phone.address + pin)).also { check(it.size == 129) }
        } finally {
            eraseKey()
        }
    }

    @Synchronized fun issue(source: String, binding: ByteArray, pin: ByteArray): ByteArray {
        check(live() && mode == Mode.CODE && peer == null && pin.size == 97)
        privateAddress(source)
        loginCode = digits(binding)
        peer = source
        return scope + pin
    }

    fun permits(permission: Permission, known: Boolean): Boolean = live() && when (mode) {
        Mode.MANUAL -> if (known) permission == Permission.PRESENCE else permission == Permission.PAIR
        Mode.QR, Mode.CODE -> permission == Permission.PAIR
    }

    fun accepts(clientKey: ByteArray, ticket: ByteArray, source: String) =
        live() && (mode == Mode.MANUAL || peer == source) &&
            (mac == null || MessageDigest.isEqual(mac, clientKey.sha256())) && MessageDigest.isEqual(scope, ticket)

    private fun eraseKey() {
        key?.fill(0)
        aad?.fill(0)
        key = null
        aad = null
    }

    fun hideCode() {
        loginCode = null
    }

    @Synchronized fun clear() {
        closed = true
        hideCode()
        peer = null
        scope.fill(0)
        eraseKey()
    }
}
