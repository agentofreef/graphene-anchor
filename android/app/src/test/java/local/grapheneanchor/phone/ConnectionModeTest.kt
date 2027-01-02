package local.grapheneanchor.phone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionModeTest {
    private val preferences = listOf(null, "WIFI", "LOOPBACK", "BLUETOOTH", "unknown")

    @Test fun phonesIgnoreEverySavedTransport() {
        for (saved in preferences) {
            assertEquals(ConnectionMode.BLUETOOTH, ConnectionMode.initial(saved, "tokay", "tokay"))
            assertEquals(ConnectionMode.BLUETOOTH, ConnectionMode.initial(saved, "unknown", "unknown"))
        }
    }

    @Test fun onlyDebugEmulatorsUseLoopbackRegardlessOfPreference() {
        val product = "sdk_gphone64_arm64"
        for (saved in preferences) {
            for (hardware in listOf("ranchu", "goldfish")) {
                assertEquals(ConnectionMode.LOOPBACK, ConnectionMode.initial(saved, hardware, product, debug = true))
                assertEquals(ConnectionMode.BLUETOOTH, ConnectionMode.initial(saved, hardware, product, debug = false))
                assertEquals(ConnectionMode.BLUETOOTH, ConnectionMode.initial(saved, hardware, "tokay", debug = true))
            }
            assertEquals(ConnectionMode.BLUETOOTH, ConnectionMode.initial(saved, "tokay", product, debug = true))
        }
    }

    @Test fun onlyUnregisteredReadyBluetoothScans() {
        for (mode in ConnectionMode.entries) {
            for (status in ConnectionStatus.entries) {
                val connection = ConnectionState(mode, status)
                assertEquals(mode == ConnectionMode.BLUETOOTH && status == ConnectionStatus.READY,
                    connection.canScan(emptyMap()))
                assertFalse(connection.canScan(mapOf("original" to null)))
                assertFalse(connection.canScan(mapOf("original" to ClientRegistry.Revocation.FAILED)))
            }
        }
    }

    @Test fun manualEnrollmentRequiresTheSameSingleActiveRegistrationExceptForFirstLabSetup() {
        val original = mapOf("original" to null)
        for (mode in ConnectionMode.entries) {
            val connection = ConnectionState(mode, ConnectionStatus.READY)
            assertEquals(mode == ConnectionMode.LOOPBACK, connection.canEnrollManually(null, emptyMap()))
            assertTrue(connection.canEnrollManually("original", original))
            assertFalse(connection.canEnrollManually(null, original))
            assertFalse(connection.canEnrollManually("other", original))
            assertFalse(connection.canEnrollManually("original", emptyMap()))
            assertFalse(connection.canEnrollManually("original", original + ("other" to null)))
            for (revocation in ClientRegistry.Revocation.entries) {
                assertFalse(connection.canEnrollManually("original", mapOf("original" to revocation)))
            }
            for (status in ConnectionStatus.entries.filterNot { it == ConnectionStatus.READY }) {
                val unavailable = ConnectionState(mode, status)
                assertFalse(unavailable.canEnrollManually("original", original))
                assertFalse(unavailable.canEnrollManually(null, emptyMap()))
            }
        }
    }
}
