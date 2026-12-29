import AppKit
import CoreImage.CIFilterBuiltins
import CryptoKit

private let pairingContext = CIContext(options: [.cacheIntermediates: false])

struct PairingTicket: Equatable {
    private static var milliseconds: UInt64 { UInt64(Date().timeIntervalSince1970 * 1_000) }
    let bytes: Data
    let deadline: ContinuousClock.Instant

    init() throws {
        let expiry = (Self.milliseconds + 60_000).bigEndian
        bytes = try withUnsafeBytes(of: expiry) { Data($0) } + PhoneProof.randomBytes().suffix(24)
        deadline = .now + .seconds(60)
    }

    init(received: Data) throws {
        guard received.count == 32, received.suffix(24).contains(where: { $0 != 0 }) else { throw PhoneError.pairing }
        let expiry = received.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        let current = Self.milliseconds
        guard expiry > current, expiry - current <= 65_000 else {
            throw LabError("手机校验码已过期，请检查两端时间并重新生成。")
        }
        bytes = received
        deadline = .now + .milliseconds(Int64(min(expiry - current, 60_000)))
    }

    func remainingSeconds(at now: ContinuousClock.Instant = .now) -> Int64 {
        guard now < deadline else { return 0 }
        let remaining = now.duration(to: deadline).components
        return remaining.seconds + (remaining.attoseconds > 0 ? 1 : 0)
    }
}

final class PairingInvitation {
    static let receiptSize = 12 + 4 + PhonePin.size + 16
    let ticket: PairingTicket
    let payload: String
    private var key: SymmetricKey?

    init(ticket: PairingTicket, identity: MacIdentity, address: String, port: UInt16, name: String) throws {
        guard PhonePin.privateIPv4(address) != nil, port >= 1024, .now < ticket.deadline else { throw PhoneError.pairing }
        self.ticket = ticket
        let rawKey = try PhoneProof.randomBytes()
        key = SymmetricKey(data: rawKey)
        var displayName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        while displayName.utf8.count > 64 { displayName.removeLast() }
        if displayName.isEmpty || displayName.rangeOfCharacter(from: .controlCharacters.union(.newlines)) != nil {
            displayName = "Mac"
        }
        let fields = [Data(SHA256.hash(data: identity.publicKey)), ticket.bytes, rawKey, Data(displayName.utf8)]
        payload = "GAQR2:M:\(address):\(port):" + fields.map { $0.base64EncodedString() }.joined(separator: ":")
    }

    func consume(_ receipt: Data, from peer: String, at now: ContinuousClock.Instant = .now) throws -> PhonePin {
        guard now < ticket.deadline, let key, receipt.count == Self.receiptSize,
              let source = PhonePin.privateIPv4(peer) else { throw PhoneError.pairing }
        let box = try AES.GCM.SealedBox(combined: receipt)
        let plaintext = try AES.GCM.open(box, using: key, authenticating: Data(payload.utf8))
        guard plaintext.prefix(4) == source.rawValue else { throw PhoneError.pairing }
        let pin = try PhonePin(Data(plaintext.dropFirst(4)), address: peer)
        self.key = nil
        return pin
    }

    func image() -> NSImage? {
        let generator = CIFilter.qrCodeGenerator()
        generator.message = Data(payload.utf8)
        generator.correctionLevel = "M"
        guard let code = generator.outputImage else { return nil }

        let side: CGFloat = 440
        let scale = floor(side / (code.extent.width + 8))
        let scaled = code.samplingNearest().transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let inset = floor((side - scaled.extent.width) / 2)
        let bounds = CGRect(x: -inset, y: -inset, width: side, height: side)
        let framed = scaled.composited(over: CIImage(color: .white).cropped(to: bounds))
        guard let image = pairingContext.createCGImage(framed, from: bounds) else { return nil }
        return NSImage(cgImage: image, size: NSSize(width: 220, height: 220))
    }
}
