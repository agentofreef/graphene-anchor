package local.grapheneanchor.phone

import android.net.Network
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.SystemClock.elapsedRealtime
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

internal class PairingLan(
    val network: Network,
    val local: InetAddress,
    val discovery: () -> NsdManager,
    val reachable: (InetAddress) -> Boolean
)

internal class PairingBootstrap(
    private val lan: PairingLan,
    private val window: PairingWindow,
    private val identity: PhoneIdentity,
    private val timer: ScheduledExecutorService,
    private val available: () -> Boolean
) {
    private val registered = CompletableFuture<Boolean>()
    private var registration: Registration? = null
    private var listener: ServerSocket? = null
    private var transport: Socket? = null
    @Volatile private var closed = false

    private class Registration(
        val manager: NsdManager,
        val name: String,
        val ready: CompletableFuture<Boolean>
    ) : NsdManager.RegistrationListener {
        val removed = CompletableFuture<Boolean>()

        override fun onServiceRegistered(info: NsdServiceInfo) {
            ready.complete(name == info.serviceName)
        }

        override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {
            ready.complete(false)
        }

        override fun onServiceUnregistered(info: NsdServiceInfo) {
            removed.complete(true)
        }

        override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) {
            removed.complete(false)
        }
    }

    @Synchronized private fun stopAdvertising(): CompletableFuture<Boolean>? {
        registered.cancel(false)
        listener?.let { runCatching { it.close() } }
        listener = null
        val service = registration ?: return null
        registration = null
        runCatching { service.manager.unregisterService(service) }.onFailure { service.removed.complete(false) }
        return service.removed
    }

    @Synchronized fun close() {
        closed = true
        stopAdvertising()
        transport?.closeAsync()
        transport = null
    }

    private fun requireActive(peer: InetAddress? = null) {
        check(!closed && window.live() && available())
        if (peer != null) check(lan.reachable(peer))
        check(!closed && window.live())
    }

    private fun exchange(socket: Socket, action: () -> Unit) {
        socket.use {
            synchronized(this) {
                check(!closed && transport == null)
                transport = socket
            }
            val timeout = timer.schedule({ socket.closeAsync() }, 5, TimeUnit.SECONDS)
            try {
                socket.soTimeout = 5_000
                action()
            } finally {
                timeout.cancel(false)
            }
        }
    }

    fun run() {
        try {
            requireActive()
            when (window.mode) {
                PairingWindow.Mode.QR -> callback()
                PairingWindow.Mode.CODE -> listen()
                PairingWindow.Mode.MANUAL -> error("No bootstrap")
            }
        } finally {
            close()
        }
    }

    private fun callback() {
        val peer = checkNotNull(window.address)
        val payload = window.seal(lan.local, identity.rawPin)
        val socket = Socket(Proxy.NO_PROXY)
        exchange(socket) {
            lan.network.bindSocket(socket)
            socket.bind(InetSocketAddress(lan.local, 0))
            requireActive(peer)
            socket.connect(InetSocketAddress(peer, window.port), 4_000)
            check(socket.localAddress == lan.local && socket.inetAddress == peer)
            requireActive(peer)
            socket.outputStream.write(payload)
            socket.outputStream.flush()
            socket.shutdownOutput()
        }
    }

    private fun listen() {
        val server = ServerSocket()
        val socket = server.use {
            server.bind(InetSocketAddress(lan.local, 0), 1)
            check(server.localPort in 1024..65535 && server.localPort !in 39443..39444)
            val service = Registration(lan.discovery(), PairingWindow.instance(identity.rawPin), registered)
            val info = NsdServiceInfo().apply {
                network = lan.network
                serviceType = "_ga-pair._tcp"
                serviceName = service.name
                port = server.localPort
            }
            requireActive()
            synchronized(this) {
                check(!closed)
                listener = server
                registration = service
                service.manager.registerService(info, NsdManager.PROTOCOL_DNS_SD, service)
            }
            check(registered.get(minOf(10_000L, window.deadline - elapsedRealtime()), TimeUnit.MILLISECONDS))
            requireActive()
            server.accept()
        }
        exchange(socket) {
            val removed = checkNotNull(stopAdvertising())
            check(socket.localAddress == lan.local)
            val peer = socket.inetAddress
            requireActive(peer)
            identity.wrap(socket).use { secure ->
                secure.soTimeout = 5_000
                val binding = identity.binding(secure)
                try {
                    check(removed.get(2, TimeUnit.SECONDS))
                    requireActive(peer)
                    val payload = window.issue(checkNotNull(peer.hostAddress), binding, identity.rawPin)
                    try {
                        requireActive(peer)
                        secure.outputStream.write(payload)
                        secure.outputStream.flush()
                    } finally {
                        payload.fill(0)
                    }
                } finally {
                    binding.fill(0)
                }
            }
        }
    }
}
