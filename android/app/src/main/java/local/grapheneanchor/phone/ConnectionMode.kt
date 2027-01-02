package local.grapheneanchor.phone

internal enum class ConnectionMode {
    BLUETOOTH, LOOPBACK;

    fun afterFailure(reason: String, bluetoothBlock: () -> ConnectionStatus?): ConnectionState {
        if (this == BLUETOOTH) bluetoothBlock()?.let { return ConnectionState(this, it) }
        return ConnectionState(this, ConnectionStatus.FAILED, reason)
    }

    companion object {
        // Legacy preferences cannot enable a transport. Emulator markers never establish trust.
        @Suppress("UNUSED_PARAMETER")
        fun initial(saved: String?, hardware: String, product: String, debug: Boolean = BuildConfig.DEBUG): ConnectionMode {
            val emulator = (hardware == "ranchu" || hardware == "goldfish") && product.startsWith("sdk_gphone")
            return if (debug && emulator) LOOPBACK else BLUETOOTH
        }
    }
}

internal enum class ConnectionStatus {
    STARTING, READY, NEEDS_PERMISSION, UNSUPPORTED, BLUETOOTH_OFF, FAILED
}

internal data class ConnectionState(
    val mode: ConnectionMode,
    val status: ConnectionStatus,
    val problem: String? = null
) {
    val needsSetup get() = !ready && status != ConnectionStatus.STARTING
    val ready get() = status == ConnectionStatus.READY

    fun canScan(devices: Map<String, ClientRegistry.Revocation?>) =
        ready && mode == ConnectionMode.BLUETOOTH && devices.isEmpty()

    fun canEnrollManually(device: String?, devices: Map<String, ClientRegistry.Revocation?>): Boolean {
        if (!ready) return false
        if (device == null) return mode == ConnectionMode.LOOPBACK && devices.isEmpty()
        return devices.keys.singleOrNull() == device && devices[device] == null
    }
}

internal data class LoginWait(val device: String, val connection: ConnectionState, val verifying: Boolean) {
    val showSignal get() = connection.ready || connection.status == ConnectionStatus.STARTING
    val loopback get() = connection.mode == ConnectionMode.LOOPBACK
    val loginTarget get() = device.takeIf { connection.ready && !verifying }
    val ripples get() = !loopback && loginTarget != null

    // A consumed selection requires teardown even if Back beats the next UI snapshot.
    fun mustLockOnBack(cancelWaiting: (String) -> Boolean) = connection.ready && !cancelWaiting(device)

    // A proof can fail before the UI receives its first verification update.
    // Never arm a consumed selection again on a later idle snapshot.
    fun canFollow(previous: LoginWait, serverTarget: String?): Boolean = when {
        previous.device != device || previous.connection.mode != connection.mode -> false
        verifying -> previous.connection.ready && serverTarget == null
        previous.verifying -> false
        !previous.connection.ready -> true
        else -> connection.ready && serverTarget == device
    }
}

// ApprovalServer publishes a zero start time only after admitting a request.
// A positive time means the first proof was sent and the online page takes over.
internal fun ConnectionState.loginWait(device: String, screens: List<Screen>): LoginWait? {
    val sessions = screens.filter { it.request != null }
    if (sessions.isEmpty()) return LoginWait(device, this, verifying = false)
    val pending = sessions.singleOrNull() ?: return null
    if (!ready || pending.startedAt != 0L || pending.request?.permission != Permission.PRESENCE ||
        pending.request.device != device) return null
    return LoginWait(device, this, verifying = true)
}
