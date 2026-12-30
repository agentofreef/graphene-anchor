package local.grapheneanchor.phone

import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object PairingChecks {
    fun run() {
        check(Permission.entries.filter { it.permitsContinuation } ==
            listOf(Permission.CREATE, Permission.OPEN, Permission.PRESENCE))
        check(ContinuationProof.acceptsWindow(300L, 1_299L, 1))
        check(!ContinuationProof.acceptsWindow(300L, 300L, 1))
        check(!ContinuationProof.acceptsWindow(300L, 1_301L, 1))
        check(!ContinuationProof.acceptsWindow(300L, 1_299L, 0))
        check(!ContinuationProof.acceptsWindow(300L, 1_299L, 1_201))
        check(BackgroundDuration.parse("0") == null && BackgroundDuration.parse("-1") == null)
        check(BackgroundDuration.parse("0010") == 10 && BackgroundDuration.parse("60") == 60)
        check(BackgroundDuration.parse("1200") == 1200 && BackgroundDuration.DEFAULT_SECONDS == 1200)
        check(BackgroundDuration.parse("١٢٠٠") == 1200)
        check(BackgroundDuration.parse((BackgroundDuration.MAX_SECONDS + 1).toString()) == null)
        check(BackgroundDuration.parse("") == null && BackgroundDuration.parse("1.5") == null)
        check(BackgroundDuration.parse(" 60") == null && BackgroundDuration.parse("99999999999999") == null)
        val now = System.currentTimeMillis()
        val signingKey = ByteArray(65) { 4 }
        val key = ByteArray(32) { 7 }
        val ticket = ByteBuffer.wrap(ByteArray(32) { 9 }).putLong(now + 60_000).array()
        val pin = ByteArray(97) { it.toByte() }
        val mac = "192.168.1.2"
        val phone = InetAddress.getByAddress(byteArrayOf(-64, -88, 1, 3))
        val other = "192.168.1.4"
        fun encoded(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
        val fields = listOf("GAQR2", "M", mac, "49152", encoded(signingKey.sha256()),
            encoded(ticket), encoded(key), encoded("测试 Mac".toByteArray()))
        val invitation = fields.joinToString(":")
        val scanned = PairingWindow.fromMac(invitation)
        check(scanned.name == "测试 Mac" && scanned.port == 49152)
        val payload = scanned.seal(phone, pin)
        check(payload.size == 129 && runCatching { scanned.seal(phone, pin) }.isFailure)
        fun open(aad: String) = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, payload, 0, 12))
            updateAAD(aad.toByteArray())
            doFinal(payload, 12, payload.size - 12)
        }
        check(open(invitation).contentEquals(phone.address + pin))
        check(runCatching { open(invitation + " ") }.isFailure)
        check(scanned.accepts(signingKey, ticket, mac))
        check(!scanned.accepts(signingKey, ticket, other))
        check(!scanned.accepts(ByteArray(65), ticket, mac))
        check(!scanned.accepts(signingKey, key, mac))
        check(scanned.permits(Permission.PAIR, true))
        check(!scanned.permits(Permission.PRESENCE, true))
        scanned.clear()
        check(!scanned.accepts(signingKey, ticket, mac))
        fun reject(index: Int, value: String) {
            val changed = fields.toMutableList().apply { set(index, value) }.joinToString(":")
            check(runCatching { PairingWindow.fromMac(changed) }.isFailure)
        }
        reject(0, "GAQR1")
        for (address in listOf("127.0.0.1", "8.8.8.8", "172.32.0.1", "10.0.0.01", "10.0.0.256",
            "169.254.1.1", "10.0.0.+1", "localhost", "10.0.0.1:1")) reject(2, address)
        for (port in listOf("1023", "65536", "01024", "+1234")) reject(3, port)
        for (index in 4..6) {
            reject(index, encoded(ByteArray(32)))
            reject(index, fields[index].dropLast(1))
        }
        for (expiry in listOf(now - 1, now + 120_000)) {
            reject(5, encoded(ByteBuffer.wrap(ticket.copyOf()).putLong(expiry).array()))
        }
        for (name in listOf("", "bad\n", "bad\u202e", "bad\uDB40\uDC01", "测".repeat(22))) {
            reject(7, encoded(name.toByteArray()))
        }
        reject(7, encoded(byteArrayOf(-1)))
        val login = PairingWindow.code()
        check(login.loginCode == null && !login.accepts(signingKey, ticket, mac))
        val binding = ByteArray(32) { -1 }
        val response = login.issue(mac, binding, pin)
        val issued = response.copyOfRange(0, 32)
        check(response.size == 129 && response.copyOfRange(32, 129).contentEquals(pin))
        check(ByteBuffer.wrap(issued).long > now && login.loginCode == "94967295")
        check(runCatching { login.issue(mac, binding, pin) }.isFailure)
        check(login.accepts(signingKey, issued, mac) && !login.accepts(signingKey, issued, other))
        check(!login.accepts(signingKey, ticket, mac) && !login.permits(Permission.PRESENCE, true))
        check(login.permits(Permission.PAIR, true) && login.permits(Permission.PAIR, false))
        fun handoff(saved: Boolean = true, permission: Permission = Permission.PRESENCE,
                    client: ByteArray = signingKey, source: String = mac) =
            PairingWindow.canFinishForPresence(saved, signingKey, mac, permission, client, source)
        check(handoff())
        check(!handoff(saved = false) && !handoff(permission = Permission.PAIR))
        check(!handoff(client = ByteArray(65)) && !handoff(source = other))
        login.clear()
        check(login.loginCode == null && !login.accepts(signingKey, issued, mac))
        check(PairingWindow.digits(ByteArray(32).apply { this[3] = 1 }) == "00000001")
        val discovery = PairingWindow.instance(pin)
        val decoder = Base64.getUrlDecoder()
        check(discovery.matches(Regex("GA-[A-Za-z0-9_-]{59}")))
        val nonce = decoder.decode(discovery.substring(3, 19))
        check(decoder.decode(discovery.substring(19)).contentEquals((nonce + pin.copyOf(32)).sha256()))
        val manual = PairingWindow.manual()
        check(manual.accepts(signingKey, "GrapheneAnchor/enroll".toByteArray().sha256(), "127.0.0.1"))
        check(!manual.accepts(signingKey, issued, mac))
        check(manual.permits(Permission.PAIR, true) && manual.permits(Permission.PAIR, false))
        check(manual.permits(Permission.PRESENCE, true) && !manual.permits(Permission.PRESENCE, false))
    }
}
