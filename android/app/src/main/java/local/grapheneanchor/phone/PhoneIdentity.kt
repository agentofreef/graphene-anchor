package local.grapheneanchor.phone

import android.net.ssl.SSLSockets
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.math.BigInteger
import java.net.Socket
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.HexFormat
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509KeyManager

private const val STORE = "AndroidKeyStore"
private const val TLS = "ga01.tls"
private const val PROOF = "ga01.proof"

internal class PublicPin(bytes: ByteArray) {
    val id = HexFormat.of().withUpperCase().formatHex(bytes.sha256(), 0, 8)
}

internal class PhoneIdentity private constructor(
    private val tls: KeyStore.PrivateKeyEntry,
    val proof: KeyStore.PrivateKeyEntry
) {
    val proofKey = point(proof.certificate.publicKey as ECPublicKey)
    private val material = tls.certificate.encoded.sha256() + proofKey
    val rawPin get() = material.copyOf()
    val pin = PublicPin(material)

    companion object {
        fun exporterLabel(bluetooth: Boolean) =
            if (bluetooth) "EXPORTER-GrapheneAnchor-BLE-v1" else "EXPORTER-Channel-Binding"

        fun point(key: ECPublicKey): ByteArray {
            require(key.params.curve.field.fieldSize == 256)
            return byteArrayOf(4) + key.w.affineX.coordinate() + key.w.affineY.coordinate()
        }

        @Synchronized
        fun load(directory: File): PhoneIdentity {
            val pin = File(directory, "phone.pin")
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            fun entry(alias: String): KeyStore.PrivateKeyEntry {
                if (!store.containsAlias(alias)) {
                    check(!pin.exists())
                    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .apply {
                            if (alias == TLS) setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
                            else setDigests(KeyProperties.DIGEST_SHA256)
                        }
                        .setUnlockedDeviceRequired(true)
                        .build()
                    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
                        initialize(spec)
                        generateKeyPair()
                    }
                }
                return store.getEntry(alias, null) as KeyStore.PrivateKeyEntry
            }
            val tls = entry(TLS)
            val proof = entry(PROOF)
            check(!tls.certificate.publicKey.encoded.contentEquals(proof.certificate.publicKey.encoded))
            val identity = PhoneIdentity(tls, proof)
            val material = identity.material
            if (pin.exists()) {
                check(pin.readBytes().contentEquals(material))
            } else {
                val staging = File(directory, "phone.pin.tmp")
                staging.writeBytes(material)
                Files.move(staging.toPath(), pin.toPath())
            }
            return identity
        }

        private fun BigInteger.coordinate(): ByteArray {
            val bytes = toByteArray()
            val size = minOf(32, bytes.size)
            return ByteArray(32).also { bytes.copyInto(it, 32 - size, bytes.size - size) }
        }
    }

    fun wrap(transport: Socket): SSLSocket {
        val context = SSLContext.getInstance("TLSv1.3")
        context.init(arrayOf(TlsKeyManager(tls)), null, null)
        val socket = context.socketFactory.createSocket(transport, "127.0.0.1", transport.port, true) as SSLSocket
        socket.useClientMode = false
        socket.enabledProtocols = arrayOf("TLSv1.3")
        SSLSockets.setUseSessionTickets(socket, false)
        return socket
    }

    fun binding(socket: SSLSocket, bluetooth: Boolean = false): ByteArray {
        socket.startHandshake()
        check(socket.session.protocol == "TLSv1.3")
        return checkNotNull(SSLSockets.exportKeyingMaterial(socket, exporterLabel(bluetooth), null, 32))
    }
}

private class TlsKeyManager(private val entry: KeyStore.PrivateKeyEntry) : X509KeyManager {
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?) =
        TLS.takeIf { keyType == "EC" }

    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?) =
        arrayOf(TLS).takeIf { keyType == "EC" }

    override fun getPrivateKey(alias: String?): PrivateKey? = entry.privateKey.takeIf { alias == TLS }

    override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
        arrayOf(entry.certificate as X509Certificate).takeIf { alias == TLS }

    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) = null
    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = null
}
