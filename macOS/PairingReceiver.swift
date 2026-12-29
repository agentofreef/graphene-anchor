import Foundation
import Network

@MainActor
final class PairingReceiver {
    private var listener: NWListener?
    private var invitation: PairingInvitation?
    private var incoming: [ObjectIdentifier: NWConnection] = [:]

    func start(address: String, name: String, ticket: PairingTicket, identity: MacIdentity,
               ready: @escaping (PairingInvitation) -> Void,
               completion: @escaping (Result<PhonePin, Error>) -> Void) throws {
        guard listener == nil, let local = PhonePin.privateIPv4(address) else { throw PhoneError.pairing }
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(local), port: .any)
        (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        let server = try NWListener(using: parameters)
        listener = server
        server.stateUpdateHandler = { [weak self, weak server] state in
            Task { @MainActor in
                guard let self, let server, self.listener === server else { return }
                do {
                    switch state {
                    case .ready:
                        guard let port = server.port else { throw PhoneError.pairing }
                        let invitation = try PairingInvitation(ticket: ticket, identity: identity, address: address,
                                                               port: port.rawValue, name: name)
                        self.invitation = invitation
                        ready(invitation)
                    case .waiting, .failed, .cancelled:
                        throw LabError("无法接收扫码回执。请允许本地网络访问，检查 Wi-Fi 后刷新二维码。")
                    default: break
                    }
                } catch {
                    self.cancel()
                    completion(.failure(error))
                }
            }
        }
        server.newConnectionHandler = { [weak self, weak server] connection in
            Task { @MainActor [connection] in
                guard let self, let server, self.listener === server, self.incoming.count < 4,
                      self.invitation != nil, .now < ticket.deadline,
                      case .hostPort(.ipv4(let source), _) = connection.endpoint else {
                    connection.cancel()
                    return
                }
                let peer = source.rawValue.map(String.init).joined(separator: ".")
                guard PhonePin.privateIPv4(peer) != nil else { connection.cancel(); return }
                self.incoming[ObjectIdentifier(connection)] = connection
                connection.start(queue: .main)
                self.read(connection, buffered: Data(), peer: peer, completion: completion)
                Task { @MainActor [weak self, weak connection] in
                    try? await Task.sleep(for: .seconds(3))
                    if let connection { self?.discard(connection) }
                }
            }
        }
        server.start(queue: .main)
    }

    private func read(_ connection: NWConnection, buffered: Data, peer: String,
                      completion: @escaping (Result<PhonePin, Error>) -> Void) {
        let limit = PairingInvitation.receiptSize
        connection.receive(minimumIncompleteLength: 1, maximumLength: limit + 1 - buffered.count) {
            [weak self, weak connection] bytes, _, complete, error in
            Task { @MainActor in
                guard let self, let connection, let invitation = self.invitation,
                      self.incoming[ObjectIdentifier(connection)] != nil else { return }
                let frame = buffered + (bytes ?? Data())
                guard error == nil, frame.count <= limit, .now < invitation.ticket.deadline else {
                    return self.discard(connection)
                }
                if !complete {
                    return self.read(connection, buffered: frame, peer: peer, completion: completion)
                }
                self.discard(connection)
                guard let phone = try? invitation.consume(frame, from: peer) else { return }
                self.cancel()
                completion(.success(phone))
            }
        }
    }

    private func discard(_ connection: NWConnection) {
        incoming.removeValue(forKey: ObjectIdentifier(connection))?.cancel()
    }

    func cancel() {
        listener?.cancel()
        listener = nil
        invitation = nil
        for connection in incoming.values { connection.cancel() }
        incoming.removeAll()
    }
}
