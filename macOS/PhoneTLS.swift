import Foundation
import Network
import Security

enum PhoneTLS {
    static func port(for pin: PhonePin, service: NWEndpoint.Port) throws -> NWEndpoint.Port {
        guard service == 39443 || service == 39444 else { throw PhoneError.binding }
        if pin.isSimulator { return service }
        guard let ports = pin.bluetoothPorts,
              let port = NWEndpoint.Port(rawValue: service == 39443 ? ports.control : ports.data) else {
            throw LabError("请先在 Mac 客户端通过蓝牙连接原安全机。")
        }
        return port
    }

    static func exporter(bluetooth: Bool) -> String {
        bluetooth ? "EXPORTER-GrapheneAnchor-BLE-v1" : "EXPORTER-Channel-Binding"
    }

    static func connection(pin: PhonePin, port: NWEndpoint.Port, queue: DispatchQueue,
                           monitorIdle: Bool = false) throws -> NWConnection {
        let endpoint = try self.port(for: pin, service: port)
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        sec_protocol_options_set_tls_tickets_enabled(options, false)
        sec_protocol_options_set_verify_block(options, { _, peer, complete in
            let trust = sec_trust_copy_ref(peer).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                  let leaf = chain.first else { return complete(false) }
            complete(pin.matchesCertificate(SecCertificateCopyData(leaf) as Data))
        }, queue)
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        if monitorIdle {
            tcp.enableKeepalive = true
            tcp.keepaliveIdle = 1
            tcp.keepaliveInterval = 1
            tcp.keepaliveCount = 2
            tcp.connectionDropTime = 3
        }
        // Only the local BLE bridge and the dedicated simulator forwarder terminate TCP.
        let parameters = NWParameters(tls: tls, tcp: tcp)
        parameters.requiredInterfaceType = .loopback
        return NWConnection(host: .ipv4(.loopback), port: endpoint, using: parameters)
    }

    static func binding(_ connection: NWConnection, bluetooth: Bool) throws -> Data {
        let label = exporter(bluetooth: bluetooth)
        guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
              let binding = sec_protocol_metadata_create_secret(tls.securityProtocolMetadata, label.utf8.count, label, 32)
        else { throw PhoneError.binding }
        return Data(binding as DispatchData)
    }
}

struct PhoneInbox {
    private var storage = Data()
    private var received = 0
    private var consumed = 0
    var available: Int { received - consumed }
    var remaining: Int { storage.count - received }

    mutating func prepare(_ size: Int) throws {
        guard storage.isEmpty, size > 0 else { throw PhoneError.order }
        storage = try PhoneMemory.buffer(count: size)
    }

    mutating func append(_ data: Data) -> Bool {
        guard !data.isEmpty, data.count <= remaining else { return false }
        storage.withUnsafeMutableBytes { target in
            data.withUnsafeBytes { target[received..<(received + data.count)].copyBytes(from: $0) }
        }
        received += data.count
        return true
    }

    mutating func take(_ size: Int) throws -> Data {
        guard size > 0, size <= available else { throw PhoneError.order }
        if size == storage.count {
            let result = storage
            self = PhoneInbox()
            return result
        }
        var result = try PhoneMemory.buffer(count: size)
        let end = consumed + size
        result.withUnsafeMutableBytes { (output: UnsafeMutableRawBufferPointer) in
            storage.withUnsafeBytes { (source: UnsafeRawBufferPointer) in
                output.copyBytes(from: source[consumed..<end])
            }
        }
        consumed = end
        if consumed == storage.count { clear() }
        return result
    }

    mutating func clear() {
        storage.wipeBlock()
        self = PhoneInbox()
    }
}
