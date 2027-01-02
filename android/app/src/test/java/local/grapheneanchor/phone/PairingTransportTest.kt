package local.grapheneanchor.phone

import java.nio.ByteBuffer
import java.util.Base64
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingTransportTest {
    @Test fun rejectsLanAndNonCanonicalBluetoothInvitations() {
        val ticket = ByteBuffer.wrap(ByteArray(32) { 9 }).putLong(System.currentTimeMillis() + 60_000).array()
        val fields = listOf(ByteArray(32) { 4 }, ticket, ByteArray(32) { 7 }, "Test Mac".toByteArray())
            .joinToString(":") { Base64.getEncoder().encodeToString(it) }
        for (transport in listOf("M:192.168.1.2:49152", "M:0:0", "B:192.168.1.2:49152", "B:00:0", "B:0:+0")) {
            assertThrows(transport, IllegalArgumentException::class.java) {
                PairingWindow.fromMac("GAQR2:$transport:$fields")
            }
        }
    }

    @Test fun enrollmentHandoffRequiresTheSameBluetoothOrLabPeer() {
        val key = ByteArray(65) { 4 }
        fun accepts(peer: String, source: String) =
            PairingWindow.canFinishForPresence(true, key, peer, Permission.PRESENCE, key, source)

        val bluetooth = PairingWindow.BLUETOOTH_PEER
        assertTrue(accepts(bluetooth, bluetooth))
        assertTrue(accepts("127.0.0.1", "127.0.0.1"))
        assertFalse(accepts(bluetooth, "127.0.0.1"))
        assertFalse(accepts("192.168.1.2", "192.168.1.2"))
    }
}
