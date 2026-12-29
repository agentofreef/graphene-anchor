import AppKit
import Combine
import CryptoKit
import Network
import Security
import dnssd

private struct CodeService {
    static let type = "_ga-pair._tcp"
    static let domain = "local."
    private let nonce: Data
    private let commitment: Data

    init(_ name: String) throws {
        guard name.utf8.count == 62, name.hasPrefix("GA-"), name.utf8.allSatisfy({ $0 < 128 })
        else { throw PhoneError.pairing }
        nonce = try Self.decode(name.dropFirst(3).prefix(16), padding: "")
        commitment = try Self.decode(name.suffix(43), padding: "=")
    }

    private static func decode(_ component: Substring, padding: String) throws -> Data {
        guard !component.contains("+"), !component.contains("/"), !component.contains("=")
        else { throw PhoneError.pairing }
        let standard = component.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + padding
        guard let bytes = Data(base64Encoded: standard), bytes.base64EncodedString() == standard
        else { throw PhoneError.pairing }
        return bytes
    }

    func matches(_ leafHash: Data) -> Bool {
        leafHash.count == 32 && Data(SHA256.hash(data: nonce + leafHash)) == commitment
    }

    static func permits(_ remote: IPv4Address, port: UInt16, local: IPv4Address, mask: UInt32) -> Bool {
        let hostBits = ~mask
        guard port >= 1024, port != 39443, port != 39444, mask != 0, hostBits & (hostBits &+ 1) == 0,
              PhonePin.privateIPv4(remote.rawValue.map(String.init).joined(separator: ".")) != nil else { return false }
        let source = local.rawValue.reduce(UInt32.zero) { ($0 << 8) | UInt32($1) }
        let target = remote.rawValue.reduce(UInt32.zero) { ($0 << 8) | UInt32($1) }
        return source != target && source & mask == target & mask &&
            target & hostBits != 0 && target & hostBits != hostBits
    }
}

@MainActor
private final class CodeResolver {
    private var query: DNSServiceRef?
    private let index: UInt32
    private var port: UInt16 = 0
    private let completion: ((IPv4Address, UInt16)?) -> Void

    init(index: UInt32, completion: @escaping ((IPv4Address, UInt16)?) -> Void) {
        self.index = index
        self.completion = completion
    }

    func resolve(_ name: String) {
        var request: DNSServiceRef?
        let status = DNSServiceResolve(&request, DNSServiceFlags(kDNSServiceFlagsForceMulticast), index,
                                       name, CodeService.type, CodeService.domain, {
            reference, flags, interface, error, _, host, port, _, _, context in
            guard let context else { return }
            let owner = Unmanaged<CodeResolver>.fromOpaque(context).takeUnretainedValue()
            let identifier = UInt(bitPattern: reference)
            let target = error == 0 ? host.flatMap { String(validatingCString: $0) } : nil
            MainActor.assumeIsolated {
                guard owner.isCurrent(identifier) else { return }
                owner.cancel()
                guard interface == owner.index, flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0,
                      let target, target.lowercased().hasSuffix(".local.") else { return owner.completion(nil) }
                owner.port = UInt16(bigEndian: port)
                owner.lookup(target)
            }
        }, Unmanaged.passUnretained(self).toOpaque())
        schedule(request, status)
    }

    private func lookup(_ host: String) {
        var request: DNSServiceRef?
        let status = DNSServiceGetAddrInfo(&request, DNSServiceFlags(kDNSServiceFlagsForceMulticast), index,
                                           DNSServiceProtocol(kDNSServiceProtocol_IPv4), host, {
            reference, flags, interface, error, _, address, _, context in
            guard let context else { return }
            let owner = Unmanaged<CodeResolver>.fromOpaque(context).takeUnretainedValue()
            let identifier = UInt(bitPattern: reference)
            let remote = error == 0 ? address.flatMap(CodeResolver.ipv4) : nil
            MainActor.assumeIsolated {
                guard owner.isCurrent(identifier) else { return }
                owner.cancel()
                guard interface == owner.index, flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0,
                      flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0, let remote else { return owner.completion(nil) }
                owner.completion((remote, owner.port))
            }
        }, Unmanaged.passUnretained(self).toOpaque())
        schedule(request, status)
    }

    nonisolated static func ipv4(_ address: UnsafePointer<sockaddr>) -> IPv4Address? {
        guard address.pointee.sa_family == AF_INET, Int(address.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size
        else { return nil }
        let bytes = UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in.self).sin_addr
        return withUnsafeBytes(of: bytes) { IPv4Address(Data($0)) }
    }

    private func schedule(_ request: DNSServiceRef?, _ status: DNSServiceErrorType) {
        guard status == 0, let request else { return completion(nil) }
        query = request
        guard DNSServiceSetDispatchQueue(request, .main) == 0 else {
            cancel()
            return completion(nil)
        }
    }

    private func isCurrent(_ identifier: UInt) -> Bool {
        identifier != 0 && UInt(bitPattern: query) == identifier
    }

    func cancel() {
        guard let request = query else { return }
        query = nil
        DNSServiceRefDeallocate(request)
    }
}

final class PairingCodeChallenge {
    let ticket: PairingTicket
    private let lock = NSLock()
    private let deadline: ContinuousClock.Instant
    private var pending: (pin: PhonePin, number: UInt32)?

    convenience init(pin: PhonePin, ticket: PairingTicket, binding: Data) throws {
        try self.init(pin: pin, ticket: ticket, binding: binding, deadline: ticket.deadline)
    }

    private init(pin: PhonePin, ticket: PairingTicket, binding: Data, deadline: ContinuousClock.Instant) throws {
        guard binding.count == 32, ContinuousClock.now < deadline else { throw PhoneError.binding }
        self.ticket = ticket
        self.deadline = deadline
        let value = binding.prefix(4).reduce(UInt32.zero) { ($0 << 8) | UInt32($1) }
        pending = (pin, value % 100_000_000)
    }

    fileprivate static func decode(_ bytes: Data, address: String, leafHash: Data, binding: Data,
                                   until limit: ContinuousClock.Instant) throws -> PairingCodeChallenge {
        guard bytes.count == 32 + PhonePin.size else { throw PhoneError.pairing }
        let ticket = try PairingTicket(received: Data(bytes.prefix(32)))
        let pin = try PhonePin(Data(bytes.suffix(PhonePin.size)), address: address)
        guard pin.certificateHash == leafHash else { throw PhoneError.binding }
        return try PairingCodeChallenge(pin: pin, ticket: ticket, binding: binding, deadline: min(ticket.deadline, limit))
    }

    func consume(_ input: String) throws -> PhonePin {
        let attempt = lock.withLock {
            defer { pending = nil }
            return pending
        }
        guard let attempt, input.utf8.count == 8, input.utf8.allSatisfy({ (48...57).contains($0) }),
              input.utf8.reduce(UInt32.zero, { $0 * 10 + UInt32($1 - 48) }) == attempt.number,
              ContinuousClock.now < deadline else { throw PhoneError.pairing }
        return attempt.pin
    }

    fileprivate func invalidate() {
        lock.withLock { pending = nil }
    }
}

@MainActor
final class PairingCodeBrowser {
    private struct Link: Equatable {
        let local: IPv4Address
        let interface: NWInterface
        let mask: UInt32
    }

    private var monitor: NWPathMonitor?
    private var browser: NWBrowser?
    private var resolver: CodeResolver?
    private var connection: NWConnection?
    private var timeout: Task<Void, Never>?
    private var selection: Task<Void, Never>?
    private var observers = Set<AnyCancellable>()
    private var deadline = ContinuousClock.now
    private var completion: ((Result<PairingCodeChallenge, Error>) -> Void)?
    private weak var challenge: PairingCodeChallenge?
    private var leafHash: Data?

    deinit {
        timeout?.cancel()
        selection?.cancel()
        monitor?.cancel()
        browser?.cancel()
        if let resolver { Task { @MainActor in resolver.cancel() } }
        connection?.cancel()
        challenge?.invalidate()
    }

    func start(localAddress: String, completion: @escaping (Result<PairingCodeChallenge, Error>) -> Void) {
        cancel()
        self.completion = completion
        deadline = .now + .seconds(60)
        guard let local = PhonePin.privateIPv4(localAddress), active else { return fail() }
        expire(at: deadline)
        let monitor = NWPathMonitor()
        self.monitor = monitor
        monitor.pathUpdateHandler = { [weak self, weak monitor] path in
            MainActor.assumeIsolated {
                guard let self, let monitor, self.monitor === monitor else { return }
                guard self.active, self.browser == nil, self.connection == nil, self.completion != nil,
                      path.status == .satisfied, path.supportsIPv4,
                      let link = Self.link(for: local, on: path) else { return self.fail() }
                self.browse(link)
            }
        }
        monitor.start(queue: .main)
        let workspace = NSWorkspace.shared.notificationCenter
        for (center, name) in [(NotificationCenter.default, NSApplication.willResignActiveNotification),
                               (workspace, NSWorkspace.sessionDidResignActiveNotification),
                               (workspace, NSWorkspace.willSleepNotification),
                               (workspace, NSWorkspace.screensDidSleepNotification)] {
            center.publisher(for: name).sink { [weak self] _ in self?.fail() }.store(in: &observers)
        }
    }

    private var active: Bool { NSApp?.isActive == true && .now < deadline }

    private static func link(for local: IPv4Address, on path: NWPath) -> Link? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return nil }
        defer { freeifaddrs(head) }
        let matches = sequence(first: head) { $0.pointee.ifa_next }.compactMap { entry -> Link? in
            let link = entry.pointee
            guard let address = link.ifa_addr, CodeResolver.ipv4(address) == local,
                  link.ifa_flags & UInt32(IFF_UP | IFF_LOOPBACK | IFF_POINTOPOINT) == UInt32(IFF_UP),
                  let netmask = link.ifa_netmask, let mask = CodeResolver.ipv4(netmask),
                  let name = link.ifa_name, let interface = path.availableInterfaces.first(where: {
                      $0.name == String(cString: name) && ($0.type == .wifi || $0.type == .wiredEthernet)
                  }) else { return nil }
            return Link(local: local, interface: interface, mask: mask.rawValue.reduce(UInt32.zero) { ($0 << 8) | UInt32($1) })
        }
        return matches.count == 1 ? matches.first : nil
    }

    private func browse(_ link: Link) {
        let parameters = NWParameters.tcp
        parameters.requiredInterface = link.interface
        (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        let browser = NWBrowser(for: .bonjour(type: CodeService.type, domain: CodeService.domain), using: parameters)
        self.browser = browser
        browser.stateUpdateHandler = { [weak self, weak browser] state in
            MainActor.assumeIsolated {
                guard let self, let browser, self.browser === browser else { return }
                switch state {
                case .setup, .ready: break
                default: self.fail()
                }
            }
        }
        browser.browseResultsChangedHandler = { [weak self, weak browser] results, _ in
            MainActor.assumeIsolated {
                guard let self, let browser, self.browser === browser else { return }
                guard !results.isEmpty || self.selection != nil else { return }
                guard results.count == 1, let result = results.first, result.interfaces == [link.interface],
                      case .service(let name, _, _, _) = result.endpoint,
                      let service = try? CodeService(name), self.resolver == nil else { return self.fail() }
                self.selection?.cancel()
                self.selection = Task { [weak self, weak browser] in
                    try? await Task.sleep(for: .seconds(1))
                    guard !Task.isCancelled, let self, let browser, self.browser === browser else { return }
                    guard self.active, browser.browseResults == results else { return self.fail() }
                    self.resolve(name, service: service, result: result, link: link)
                }
            }
        }
        browser.start(queue: .main)
    }

    private func resolve(_ name: String, service: CodeService, result: NWBrowser.Result, link: Link) {
        guard let index = UInt32(exactly: link.interface.index), index != 0 else { return fail() }
        let resolver = CodeResolver(index: index) { [weak self, weak browser] resolved in
            guard let self, let browser, self.browser === browser else { return }
            self.resolver = nil
            guard self.active, browser.browseResults == [result], let (remote, port) = resolved,
                  let path = self.monitor?.currentPath, path.status == .satisfied,
                  Self.link(for: link.local, on: path) == link,
                  CodeService.permits(remote, port: port, local: link.local, mask: link.mask),
                  let destination = NWEndpoint.Port(rawValue: port) else { return self.fail() }
            self.browser = nil
            browser.cancel()
            self.connect(remote, port: destination, service: service, link: link)
        }
        self.resolver = resolver
        resolver.resolve(name)
    }

    private func connect(_ remote: IPv4Address, port: NWEndpoint.Port, service: CodeService, link: Link) {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        sec_protocol_options_set_tls_tickets_enabled(options, false)
        sec_protocol_options_set_verify_block(options, { [weak self, weak monitor] _, peer, complete in
            let trust = sec_trust_copy_ref(peer).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                  let leaf = chain.first else { return complete(false) }
            let hash = Data(SHA256.hash(data: SecCertificateCopyData(leaf) as Data))
            MainActor.assumeIsolated {
                guard let self, let monitor, self.monitor === monitor, self.active,
                      self.connection != nil, self.leafHash == nil, service.matches(hash)
                else { return complete(false) }
                self.leafHash = hash
                complete(true)
            }
        }, .main)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        parameters.requiredInterface = link.interface
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(link.local), port: .any)
        parameters.preferNoProxies = true
        guard let internet = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options
        else { return fail() }
        internet.version = .v4
        internet.hopLimit = 1
        let connection = NWConnection(host: .ipv4(remote), port: port, using: parameters)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection else { return }
                switch state {
                case .setup, .preparing: break
                case .ready: self.receive(connection, link: link, remote: remote, port: port)
                default: self.fail()
                }
            }
        }
        connection.start(queue: .main)
    }

    private func receive(_ connection: NWConnection, link: Link, remote: IPv4Address, port: NWEndpoint.Port) {
        guard active, let leafHash, let path = connection.currentPath, path.status == .satisfied,
              path.usesInterfaceType(link.interface.type), Self.link(for: link.local, on: path) == link,
              case .hostPort(.ipv4(let source), _) = path.localEndpoint, source.rawValue == link.local.rawValue,
              case .hostPort(.ipv4(let peer), let peerPort) = path.remoteEndpoint,
              peer.rawValue == remote.rawValue, peerPort == port,
              let binding = try? PhoneTLS.binding(connection) else { return fail() }
        let address = remote.rawValue.map(String.init).joined(separator: ".")
        let limit = 32 + PhonePin.size + 1
        connection.receive(minimumIncompleteLength: limit, maximumLength: limit) {
            [weak self, weak connection] bytes, context, complete, error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection else { return }
                guard self.active, error == nil, complete, context?.isFinal == true, let bytes,
                      let challenge = try? PairingCodeChallenge.decode(bytes, address: address, leafHash: leafHash,
                                                                      binding: binding, until: self.deadline)
                else { return self.fail() }
                self.connection = nil
                connection.cancel()
                self.leafHash = nil
                self.challenge = challenge
                self.expire(at: min(self.deadline, challenge.ticket.deadline))
                let callback = self.completion
                self.completion = nil
                callback?(.success(challenge))
            }
        }
    }

    private func expire(at deadline: ContinuousClock.Instant) {
        timeout?.cancel()
        timeout = Task { [weak self] in
            try? await Task.sleep(until: deadline, clock: .continuous)
            if !Task.isCancelled { self?.fail() }
        }
    }

    private func fail() {
        let callback = completion
        cancel()
        callback?(.failure(PhoneError.pairing))
    }

    func cancel() {
        completion = nil
        timeout?.cancel()
        timeout = nil
        selection?.cancel()
        selection = nil
        observers.removeAll()
        monitor?.cancel()
        monitor = nil
        browser?.cancel()
        browser = nil
        resolver?.cancel()
        resolver = nil
        connection?.cancel()
        connection = nil
        leafHash = nil
        challenge?.invalidate()
        challenge = nil
    }
}

extension PairingCodeChallenge {
    static func selfCheck() throws {
        guard let local = PhonePin.privateIPv4("192.168.1.130") else { throw PhoneError.pairing }
        func allowed(_ host: String, _ port: UInt16 = 49152, mask: UInt32 = 0xffffff80) -> Bool {
            guard let remote = IPv4Address(host) else { return false }
            return CodeService.permits(remote, port: port, local: local, mask: mask)
        }
        guard allowed("192.168.1.129"), allowed("192.168.1.254", 65535), allowed("192.168.1.160", 32768),
              !allowed("192.168.1.127"), !allowed("192.168.1.128"), !allowed("192.168.1.130"),
              !allowed("192.168.1.255"), !allowed("192.169.1.131", mask: 0xff000000),
              !allowed("192.168.1.131", mask: 0), !allowed("192.168.1.131", mask: 0xffff00ff),
              [0, 443, 1023, 39443, 39444].allSatisfy({ !allowed("192.168.1.131", $0) })
        else { throw PhoneError.pairing }

        let name = "GA-AAECAwQFBgcICQoLsAr_em_dQfM1FeDn4UWS9tcoziCyTqUHUFPf9MrlG7k"
        let service = try CodeService(name)
        let certificate = Data("diagnostic".utf8)
        let digest = Data(SHA256.hash(data: certificate))
        let changed = try CodeService("GA-B" + name.dropFirst(4))
        guard service.matches(digest), !service.matches(Data(repeating: 0, count: 32)), !changed.matches(digest),
              (try? CodeService(name + "=")) == nil,
              (try? CodeService(name.dropLast() + "l")) == nil,
              (try? CodeService(name.replacingOccurrences(of: "_", with: "/"))) == nil,
              (try? CodeService("GB-" + name.dropFirst(3))) == nil else { throw PhoneError.binding }

        let key = P256.Signing.PrivateKey().publicKey
        let frame = try PairingTicket().bytes + digest + key.x963Representation
        let address = "192.168.1.50"
        let binding = Data([0, 0, 0, 7]) + Data(repeating: 255, count: 28)
        func parse(_ bytes: Data, hash: Data = digest, host: String = address,
                   until deadline: ContinuousClock.Instant = .now + .seconds(60)) throws -> PairingCodeChallenge {
            try PairingCodeChallenge.decode(bytes, address: host, leafHash: hash, binding: binding, until: deadline)
        }
        let challenge = try parse(frame)
        let pin = try challenge.consume("00000007")
        guard pin.address == address, pin.material == frame.suffix(PhonePin.size),
              challenge.ticket.bytes == frame.prefix(32),
              (try? challenge.consume("00000007")) == nil,
              (try? parse(frame.dropLast())) == nil, (try? parse(frame + Data([0]))) == nil,
              (try? parse(Data(repeating: 0, count: 32) + pin.material)) == nil,
              (try? parse(frame.prefix(64) + Data(count: 65))) == nil,
              (try? parse(frame, until: .now)) == nil,
              (try? parse(frame, hash: Data(repeating: 1, count: 32))) == nil,
              (try? parse(frame, host: "127.0.0.1")) == nil,
              (try? PairingCodeChallenge(pin: pin, ticket: challenge.ticket, binding: binding.dropLast())) == nil
        else { throw PhoneError.pairing }

        for wrong in ["00000008", "7", "00000007 ", "0000000７"] {
            let attempt = try parse(frame)
            guard (try? attempt.consume(wrong)) == nil, (try? attempt.consume("00000007")) == nil
            else { throw PhoneError.order }
        }
        let cancelled = try parse(frame)
        cancelled.invalidate()
        let unsigned = try PairingCodeChallenge(pin: pin, ticket: challenge.ticket, binding: Data(repeating: 255, count: 32))
        guard (try? cancelled.consume("00000007")) == nil,
              try unsigned.consume("94967295").material == pin.material else { throw PhoneError.order }
    }
}
