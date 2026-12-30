import CryptoKit
import Foundation

enum AuthorizationDiagnostics {
    static func run() throws {
        try checkFreezeSettings()
        try checkVerificationCode()
        let signer = P256.Signing.PrivateKey()
        let certificate = try PhoneProof.randomBytes()
        let pin = try PhonePin(Data(SHA256.hash(data: certificate)) + signer.publicKey.x963Representation)
        let identity = MacIdentity.temporary()
        let settings = try MachineSettings().newPhoneVolume(for: pin)
        let moved = try PhonePin(pin.material, address: "192.168.1.35")
        try settings.requirePhone(moved)
        let other = try PhonePin(pin.certificateHash + identity.publicKey)
        var missing = settings
        missing.phoneFingerprint = nil
        guard (try? settings.requirePhone(other)) == nil, (try? missing.requirePhone(pin)) == nil else { throw PhoneError.pairing }
        try MachineSettings().requirePhone(pin)
        try checkPairing(moved, identity: identity, other: other)
        try checkMacInfo()
        try checkCleanupRetry()
        let scope = try PhoneProof.randomBytes()
        let binding = try PhoneProof.randomBytes()
        func proof() throws -> PhoneProof {
            try PhoneProof(pin: pin, workspace: scope, binding: binding, permission: .diagnostic,
                           identity: identity, manifest: Data())
        }
        func answer(_ request: Data, allow: UInt8 = 1) throws -> Data {
            let payload = request + Data([allow])
            let signature = try signer.signature(for: payload).derRepresentation
            return payload + Data([UInt8(signature.count)]) + signature
        }
        func mustReject(_ reason: String, _ state: inout PhoneProof, _ bytes: Data) throws {
            guard (try? state.consume(bytes)) == nil, (try? state.issue(at: .now)) == nil else {
                throw LabError("未永久作废异常会话：\(reason)。")
            }
            print("通过：\(reason) → 会话作废")
        }
        var first = try proof()
        let request = try first.issue(at: .now)
        let response = try answer(request)
        guard pin.matchesCertificate(certificate), !pin.matchesCertificate(binding),
              first.header.count == 165, request.count == PhoneProof.signedLength - 1,
              first.matchesPrefix(Data(response.prefix(64))) else { throw PhoneError.proof }
        try first.consume(response)
        var duplicate = first
        try mustReject("重复确认", &duplicate, response)
        let second = try first.issue(at: .now)
        guard second.suffix(32) != request.suffix(32) else { throw PhoneError.challenge }
        try mustReject("跨轮重放", &first, response)
        var fresh = try proof()
        let latest = try fresh.issue(at: .now)
        var foreign = fresh
        try mustReject("跨会话重放", &foreign, response)
        for (field, offset) in [("操作", 4), ("手机", 5), ("资源", 37), ("会话", 69), ("通道", 101),
                                ("设备", 133), ("序号", 172), ("挑战值", 173)] {
            var attempt = fresh
            var altered = latest
            altered[offset] ^= 1
            try mustReject(field + "不符", &attempt, answer(altered))
        }
        var denied = fresh
        try mustReject("明确拒绝", &denied, answer(latest, allow: 0))
        let valid = try answer(latest)
        var extra = fresh
        try mustReject("附加字节", &extra, valid + Data([0]))
        var truncated = fresh
        try mustReject("截断帧", &truncated, Data(valid.dropLast()))
        var damaged = fresh
        var badSignature = valid
        badSignature[badSignature.count - 1] ^= 1
        try mustReject("无效签名", &damaged, badSignature)
        try fresh.consume(valid)
        var late = try proof()
        let lateReply = try answer(late.issue(at: .now))
        Thread.sleep(forTimeInterval: 1.01)
        try mustReject("超过 1 秒的正确答复", &late, lateReply)
        var stalled = try proof()
        guard (try? stalled.issue(at: .now - .seconds(1))) == nil else { throw PhoneError.order }
        try checkContinuation(pin: pin, identity: identity, signer: signer)
        try checkEpoch()
        try checkInbox()
        try BlockBridge.checkInterruptedWrite()
        print("通过：证书固定、有效答复、调度迟到、休眠和关联撤权、分段收包、磁盘半包中断。")
    }

    private static func checkContinuation(pin: PhonePin, identity: MacIdentity, signer: P256.Signing.PrivateKey) throws {
        let temporary = P256.Signing.PrivateKey()
        let scope = try PhoneProof.randomBytes()
        let binding = try PhoneProof.randomBytes()
        func session(_ operation: PhonePermission) throws -> PhoneProof {
            let manifest = operation.isFile ? Data([1]) : Data()
            let workspace = operation.isFile ? Data(SHA256.hash(data: manifest)) : scope
            return try PhoneProof(pin: pin, workspace: workspace, binding: binding, permission: operation,
                                  identity: identity, manifest: manifest)
        }
        func signed(_ message: Data, by key: P256.Signing.PrivateKey) throws -> Data {
            let signature = try key.signature(for: message).derRepresentation
            return Data([UInt8(signature.count)]) + signature
        }
        func normal(_ state: inout PhoneProof, at scheduled: ContinuousClock.Instant = .now) throws {
            let payload = try state.issue(at: scheduled) + Data([1])
            let frame = try payload + signed(payload, by: signer)
            guard try !state.receive(frame.dropLast()), try state.receive(frame.suffix(1)),
                  state.continuationDeadline == nil else { throw PhoneError.proof }
        }
        func grant(_ revision: Int64, _ offset: Int64) -> Data {
            var body = Data("GAB1".utf8)
            withUnsafeBytes(of: revision.bigEndian) { body.append(contentsOf: $0) }
            withUnsafeBytes(of: offset.bigEndian) { body.append(contentsOf: $0) }
            return body + temporary.publicKey.x963Representation
        }
        func delegated(_ request: Data, _ body: Data, header: Data? = nil) throws -> Data {
            let payload = request + Data([1])
            let original = try signed(body + (header ?? request.prefix(165)), by: signer)
            let live = try signed(body + payload, by: temporary)
            return payload + Data([0]) + body + original + live
        }
        func reject(_ state: PhoneProof, _ frame: Data, _ reason: String) throws {
            var attempt = state
            guard (try? attempt.consume(frame)) == nil, (try? attempt.issue(at: .now)) == nil else {
                throw LabError("限时验证未拒绝：\(reason)。")
            }
        }
        let body = grant(7, 60_000)
        for operation in [PhonePermission.presence, .createVolume, .openVolume] {
            var state = try session(operation)
            let start = ContinuousClock.now - .milliseconds(200)
            let first = try state.issue(at: start)
            try reject(state, delegated(first, body), "首轮")
            let payload = first + Data([1])
            try state.consume(payload + signed(payload, by: signer))
            let request = try state.issue(at: .now)
            let frame = try delegated(request, body)
            guard frame.count < 512, frame[206] == 0, body.count == 85 else { throw PhoneError.proof }
            for (index, byte) in frame.enumerated() {
                guard try state.receive(Data([byte])) == (index == frame.count - 1) else { throw PhoneError.proof }
            }
            guard state.continuationDeadline == start + .seconds(60) else { throw PhoneError.order }
            let next = try state.issue(at: .now)
            try reject(state, frame, "旧挑战")
            try reject(state, delegated(next, grant(6, 60_000)), "旧版本")
            try reject(state, delegated(next, grant(7, 61_000)), "同版本改时限")
            try state.consume(delegated(next, body))
            guard state.continuationDeadline == start + .seconds(60) else { throw PhoneError.order }
            let renewal = try state.issue(at: .now)
            let renewed = grant(8, 90_000)
            try state.consume(delegated(renewal, renewed))
            guard state.continuationDeadline == start + .seconds(90) else { throw PhoneError.order }
            try normal(&state)
            let resumed = try state.issue(at: .now)
            try reject(state, delegated(resumed, renewed), "停止后复用")
            try reject(state, delegated(resumed, body), "停止后回退")
            try state.consume(delegated(resumed, grant(9, 45_000)))
            guard state.continuationDeadline == start + .seconds(45) else { throw PhoneError.order }
        }
        for operation in [PhonePermission.diagnostic, .pair, .protectFile, .previewFile, .exportFiles] {
            var state = try session(operation)
            try normal(&state)
            let request = try state.issue(at: .now)
            try reject(state, delegated(request, body), "操作 \(operation.rawValue)")
        }
        var state = try session(.presence)
        try normal(&state, at: .now - .milliseconds(200))
        let request = try state.issue(at: .now)
        let frame = try delegated(request, body)
        for index in [4, 5, 37, 69, 101, 133] {
            var foreign = state.header
            foreign[index] ^= 1
            try reject(state, delegated(request, body, header: foreign), "授权头 \(index)")
        }
        for invalid in [grant(0, 1000), grant(-1, 1000), grant(1, 0), grant(1, -1),
                        grant(1, 1), grant(1, 1_202_000), grant(1, .max)] {
            try reject(state, delegated(request, invalid), "版本或到期时间")
        }
        let originalLength = 292
        let liveLength = originalLength + 1 + Int(frame[originalLength])
        var incomplete = state
        var badGrant = Data(frame.prefix(liveLength))
        badGrant[liveLength - 1] ^= 1
        guard (try? incomplete.receive(badGrant)) == nil, (try? incomplete.receive(frame)) == nil else {
            throw PhoneError.proof
        }
        var invalidPoint = body
        invalidPoint.replaceSubrange(21..<85, with: Data(count: 64))
        try reject(state, delegated(request, invalidPoint), "无效公钥")
        for index in [172, 173, 205, 206, 207, 226, 227, liveLength - 1, frame.count - 1] {
            var altered = frame
            altered[index] ^= 1
            try reject(state, altered, "篡改 \(index)")
        }
        for index in [originalLength, liveLength] {
            for length: UInt8 in [0, 7, 73, 255] {
                var attempt = state
                let fragment = frame.prefix(index) + Data([length])
                guard (try? attempt.receive(fragment)) == nil else { throw PhoneError.proof }
            }
        }
        try reject(state, frame.dropLast(), "截断")
        try reject(state, frame + Data([0]), "多余字节")
        try reject(state, frame + frame, "超长")
        try state.consume(delegated(request, grant(1, 1_200_100)))
        try checkContinuationGroup(pin: pin, identity: identity, presence: state.header, volume: session(.openVolume).header)
        var limited = try session(.presence)
        let start = ContinuousClock.now
        try normal(&limited, at: start)
        let scheduled = start + PhoneAuthorization.period
        let cutoff = start + .milliseconds(150)
        let pending = try limited.issue(at: .now)
        try limited.consume(delegated(pending, grant(1, 150)))
        guard limited.responseDeadline(for: scheduled) == cutoff,
              limited.responseDeadline(for: .now) == cutoff else { throw PhoneError.order }
        var idle = limited
        let last = try limited.issue(at: .now)
        let lateRenewal = try delegated(last, grant(2, 10_000))
        let power = PhonePower.shared
        guard let epoch = power.currentEpoch, power.bindPresence(epoch, until: limited.responseDeadline(for: scheduled)),
              power.bindWorkspace(epoch, until: scheduled) else { throw PhoneError.order }
        Thread.sleep(forTimeInterval: 0.16)
        try reject(limited, lateRenewal, "原时限后续时")
        guard (try? idle.issue(at: .now)) == nil, !power.accepts(epoch),
              !power.bindPresence(epoch, until: scheduled), !power.bindWorkspace(epoch, until: scheduled) else {
            throw PhoneError.order
        }
        power.revoke(ifCurrent: epoch)
        guard let nextEpoch = power.currentEpoch, power.bindPresence(nextEpoch, until: scheduled) else {
            throw PhoneError.order
        }
        let link = PhoneBlockLink(pin: pin, volume: scope, identity: identity, permission: .openVolume,
                                  epoch: nextEpoch, deadline: scheduled, lost: {})
        defer { link.close() }
        let shortStart = ContinuousClock.now
        var disk = try session(.openVolume)
        try normal(&disk, at: shortStart)
        let diskRequest = try disk.issue(at: .now)
        try disk.consume(delegated(diskRequest, grant(1, 150)))
        link.renew(until: disk.responseDeadline(for: scheduled))
        guard power.accepts(nextEpoch) else { throw PhoneError.order }
        Thread.sleep(forTimeInterval: 0.16)
        guard !power.accepts(nextEpoch) else { throw PhoneError.order }
        link.renew(until: scheduled)
        guard !power.accepts(nextEpoch) else { throw PhoneError.order }
        print("通过：限时验证分片、首轮与操作限制、会话绑定、双签名、过期、续时及停止后重放拒绝。")
    }

    private static func checkContinuationGroup(pin: PhonePin, identity: MacIdentity, presence: Data, volume: Data) throws {
        guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        let group = PhoneContinuationGroup()
        let peer = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: identity.publicKey)
        let otherMac = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: MacIdentity.temporary().publicKey)
        let otherPhone = PhoneContinuationGroup.Binding(epoch: epoch, phone: try PhoneProof.randomBytes(), mac: identity.publicKey)
        let stale = PhoneContinuationGroup.Binding(epoch: UUID(), phone: pin.fingerprint, mac: identity.publicKey)
        try group.admit(peer, header: volume, permission: .openVolume)
        guard (try? group.establish(peer, header: volume)) == nil else { throw PhoneError.order }
        try group.admit(peer, header: presence, permission: .presence)
        guard (try? group.requireNewWork(in: epoch, phone: peer.phone)) == nil else { throw PhoneError.order }
        try group.establish(peer, header: presence)
        try group.requireNewWork(in: epoch, phone: peer.phone)
        guard (try? group.requireNewWork(in: epoch, phone: otherPhone.phone)) == nil,
              (try? group.requireNewWork(in: stale.epoch, phone: peer.phone)) == nil else { throw PhoneError.order }
        guard (try? group.update(peer, header: volume, continuing: true)) == nil,
              (try? group.update(peer, header: presence, continuing: true)) == nil else { throw PhoneError.order }
        try group.establish(peer, header: volume)
        let scheduledBeforeClick = ContinuousClock.now
        let intent = try group.beginIntent(in: epoch, phone: peer.phone)
        group.recordNormalPresence(header: presence, scheduled: scheduledBeforeClick)
        guard try !group.isFresh(intent) else { throw PhoneError.order }
        group.recordNormalPresence(header: presence, scheduled: intent.after)
        group.recordNormalPresence(header: volume, scheduled: .now)
        guard try !group.isFresh(intent), (try? group.requireFresh(intent)) == nil else { throw PhoneError.order }
        group.recordNormalPresence(header: presence, scheduled: intent.after + .milliseconds(1))
        guard try group.isFresh(intent, at: intent.after + .milliseconds(2)) else { throw PhoneError.order }
        let timeout = intent.after + PhoneAuthorization.period + PhoneAuthorization.responseLimit
        guard (try? group.isFresh(intent, at: timeout)) == nil else { throw PhoneError.order }
        let pending = try PhoneProof.randomBytes()
        try group.admit(peer, header: pending, permission: .previewFile)
        guard (try? group.establish(peer, header: pending)) == nil,
              (try? group.update(peer, header: presence, continuing: true)) == nil else { throw PhoneError.order }
        group.remove(peer, header: pending)
        for foreign in [otherMac, otherPhone, stale] {
            guard (try? group.update(foreign, header: volume, continuing: true)) == nil else { throw PhoneError.order }
        }
        let waiting = try group.beginIntent(in: epoch, phone: peer.phone)
        try group.update(peer, header: presence, continuing: true)
        guard (try? group.requireNewWork(in: epoch, phone: peer.phone)) == nil,
              (try? group.beginIntent(in: epoch, phone: peer.phone)) == nil,
              (try? group.requireFresh(intent)) == nil,
              (try? group.isFresh(waiting)) == nil else { throw PhoneError.order }
        try group.update(peer, header: volume, continuing: true)
        try group.update(peer, header: presence, continuing: false)
        guard !group.allowsNewWork(in: epoch),
              (try? group.requireNewWork(in: epoch, phone: peer.phone)) == nil,
              (try? group.admit(peer, header: pending, permission: .createVolume)) == nil,
              (try? group.establish(peer, header: volume)) == nil else { throw PhoneError.order }
        try group.update(peer, header: volume, continuing: false)
        try group.requireNewWork(in: epoch, phone: peer.phone)
        let retry = try group.beginIntent(in: epoch, phone: peer.phone)
        group.recordNormalPresence(header: presence, scheduled: retry.after + .milliseconds(1))
        guard try group.isFresh(retry, at: retry.after + .milliseconds(2)) else { throw PhoneError.order }
        guard group.allowsNewWork(in: epoch), (try? group.isFresh(waiting)) == nil else { throw PhoneError.order }
        let beforeVolume = try group.beginIntent(in: epoch, phone: peer.phone)
        try group.update(peer, header: volume, continuing: true)
        try group.update(peer, header: volume, continuing: false)
        group.recordNormalPresence(header: presence, scheduled: .now)
        guard (try? group.isFresh(beforeVolume)) == nil else { throw PhoneError.order }
        let replaced = try group.beginIntent(in: epoch, phone: peer.phone)
        group.remove(peer, header: presence)
        guard (try? group.requireNewWork(in: epoch, phone: peer.phone)) == nil,
              (try? group.update(peer, header: volume, continuing: true)) == nil else { throw PhoneError.order }
        let replacement = try PhoneProof.randomBytes()
        try group.admit(peer, header: replacement, permission: .presence)
        try group.establish(peer, header: replacement)
        group.recordNormalPresence(header: replacement, scheduled: .now)
        guard (try? group.isFresh(replaced)) == nil else { throw PhoneError.order }
        print("通过：操作后须由原在线会话的新普通挑战确认，拒绝在途应答、超时、限时验证及会话替换。")
        print("通过：限时验证仅限已建立的同组会话，拒绝跨设备、跨代次和新增授权。")
    }

    private static func checkFreezeSettings() throws {
        let old = Data(#"{"name":"旧设置","sharedNetwork":true,"clock":"system"}"#.utf8)
        let decoder = JSONDecoder()
        var settings = try decoder.decode(MachineSettings.self, from: old)
        guard settings.effectiveFreezePolicy == .stop else { throw PhoneError.order }
        for policy in FreezePolicy.allCases {
            settings.freezePolicy = policy
            let encoded = try JSONEncoder().encode(settings)
            guard try decoder.decode(MachineSettings.self, from: encoded).effectiveFreezePolicy == policy else {
                throw PhoneError.order
            }
        }
        let invalid = Data(#"{"name":"无效","sharedNetwork":true,"clock":"system","freezePolicy":"unknown"}"#.utf8)
        guard (try? decoder.decode(MachineSettings.self, from: invalid)) == nil else { throw PhoneError.order }
        print("通过：旧工作区默认停机，冻结策略可持久化，拒绝未知策略。")
    }

    private static func checkVerificationCode() throws {
        let invalid = ["", "ABC1234", "ABCD12345", "ABCD 1234", "ABC 1234", "ABCG1234", "ＡBCD1234", "ABCD１２３４"]
        guard PhoneAuthorization.groupedVerificationCode("aBcD1234") == "ABCD 1234",
              PhoneAuthorization.groupedVerificationCode("0000ef09") == "0000 EF09",
              PhoneAuthorization.groupedVerificationCode("01234567") == "0123 4567",
              invalid.allSatisfy({ PhoneAuthorization.groupedVerificationCode($0) == nil }) else {
            throw LabError("GA03 核对码分组或格式校验失败。")
        }
    }

    private static func checkPairing(_ phone: PhonePin, identity: MacIdentity, other: PhonePin) throws {
        let original = try PhonePin(stored: phone.stored)
        let moved = try PhonePin(phone.material, address: "192.168.1.36")
        let replacement = try PhonePin(other.material, address: phone.address)
        let simulator = try PhonePin(phone.material)
        try moved.requireSameDevice(as: original)
        try simulator.requireSameDevice(as: PhonePin(stored: simulator.stored))
        guard (try? replacement.requireSameDevice(as: original)) == nil,
              (try? simulator.requireSameDevice(as: original)) == nil,
              (try? original.requireSameDevice(as: simulator)) == nil else { throw PhoneError.pairing }
        print("通过：原安全机可变更地址，拒绝同地址换机和模拟器与真机互换。")
        let ticket = try PairingTicket()
        let next = try PairingTicket()
        let invite = try PairingInvitation(ticket: ticket, identity: identity, address: "192.168.1.34",
                                           port: 50999, name: "测试 Mac")
        let fields = invite.payload.components(separatedBy: ":")
        let digest = Data(SHA256.hash(data: identity.publicKey))
        let candidate = try PhonePin(phone.material, address: phone.address)
        let request = try PhoneProof(pin: candidate, workspace: ticket.bytes, binding: PhoneProof.randomBytes(),
                                     permission: .pair, identity: identity, manifest: Data())
        guard candidate.stored == phone.stored, fields.count == 8,
              fields.prefix(4) == ["GAQR2", "M", "192.168.1.34", "50999"],
              fields[4] == digest.base64EncodedString(), fields[5] == ticket.bytes.base64EncodedString(),
              let key = Data(base64Encoded: fields[6]), key.count == 32, key != ticket.bytes,
              Data(base64Encoded: fields[7]) == Data("测试 Mac".utf8), invite.image() != nil,
              request.header[37..<69] == ticket.bytes, request.header.suffix(32) == digest,
              next.bytes.suffix(24) != ticket.bytes.suffix(24),
              ticket.remainingSeconds() > 0, ticket.remainingSeconds(at: ticket.deadline) == 0,
              try PairingTicket(received: ticket.bytes).bytes == ticket.bytes,
              (try? PairingTicket(received: Data(count: 32))) == nil,
              (try? PairingTicket(received: Data(repeating: 255, count: 32))) == nil,
              (try? PairingTicket(received: ticket.bytes.dropLast())) == nil,
              PhoneProof.manualEnrollment != ticket.bytes, !PhonePermission.pair.needsData,
              !PhonePermission.presence.needsData, PhonePermission.presence.rawValue == 8,
              PhonePermission.openVolume.needsData else { throw PhoneError.pairing }
        let invalid = [Data(invite.payload.utf8), phone.material.dropLast(), phone.material + Data([0])]
        guard invalid.allSatisfy({ (try? PhonePin($0, address: phone.address)) == nil }),
              (try? PhonePin(phone.material, address: "8.8.8.8")) == nil else { throw PhoneError.pairing }
        let plaintext = Data([192, 168, 1, 35]) + phone.material
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), authenticating: Data(invite.payload.utf8))
        guard let receipt = sealed.combined, receipt.count == 129 else { throw PhoneError.pairing }
        var tampered = receipt
        tampered[50] ^= 1
        let refreshed = try PairingInvitation(ticket: next, identity: identity, address: "192.168.1.34",
                                              port: 50999, name: "测试 Mac")
        guard (try? refreshed.consume(receipt, from: phone.address)) == nil,
              (try? invite.consume(tampered, from: phone.address)) == nil,
              (try? invite.consume(receipt + Data([0]), from: phone.address)) == nil,
              (try? invite.consume(receipt.dropLast(), from: phone.address)) == nil,
              (try? invite.consume(receipt, from: moved.address)) == nil,
              (try? invite.consume(receipt, from: phone.address, at: ticket.deadline)) == nil,
              try invite.consume(receipt, from: phone.address).stored == phone.stored,
              (try? invite.consume(receipt, from: phone.address)) == nil else { throw PhoneError.pairing }
        print("通过：一次性扫码回执、来源与邀请绑定、过期、换码、篡改和重放拒绝。")
        try PairingCodeChallenge.selfCheck()
        print("通过：手动校验码匹配、错码与复用拒绝；登记和在线验证无数据权限。")
    }

    private static func checkMacInfo() throws {
        let fields = ["model": "Test Mac", "fileVault": "开启", "bootVolume": "系统盘"]
        let frame = try MacInfoFrame.encode(fields)
        guard frame.prefix(4) == Data("INF1".utf8),
              frame[4...5].reduce(0, { $0 * 256 + Int($1) }) == frame.count - 6,
              try JSONDecoder().decode([String: String].self, from: frame.dropFirst(6)) == fields,
              (try? MacInfoFrame.encode(["user_name": "forbidden"])) == nil,
              (try? MacInfoFrame.encode(["model": "line\nbreak"])) == nil,
              (try? MacInfoFrame.encode(["model": String(repeating: "0", count: 257)])) == nil else {
            throw PhoneError.binding
        }
        print("通过：设备详情字段、长度限制与敏感字段拒绝。")
    }

    private static func checkCleanupRetry() throws {
        var attempts = 0
        do {
            try PlatformCleanupFailure.confirm {
                attempts += 1
                if attempts < 3 { throw PhoneError.order }
            }
            throw PhoneError.order
        } catch let pending as PlatformCleanupFailure {
            guard (try? pending.retryDetach()) == nil else { throw PhoneError.order }
            try pending.retryDetach()
            guard attempts == 3 else { throw PhoneError.order }
        }
        print("通过：模拟临时卷卸载连续失败后仍可重试同一清理操作。")
    }

    private static func checkEpoch() throws {
        let power = PhonePower.shared
        let device = PhoneAuthorization()
        let files = PhoneAuthorization()
        guard let epoch = power.join(device), power.bindWorkspace(epoch, until: .now + .seconds(3)),
              power.join(files, requiring: epoch) == epoch else { throw PhoneError.order }
        power.revoke(ifCurrent: epoch)
        var published = false
        let stale: Void? = try? power.publish(epoch, until: .now + .seconds(1)) { published = true }
        guard stale == nil, !published else { throw PhoneError.order }
        guard !power.accepts(epoch), power.join(files, requiring: epoch) == nil,
              let newer = power.join(device), newer != epoch else { throw PhoneError.order }
        power.revoke(ifCurrent: epoch)
        guard power.accepts(newer), power.bindWorkspace(newer, until: .now + .milliseconds(20)) else { throw PhoneError.order }
        Thread.sleep(forTimeInterval: 0.03)
        guard !power.accepts(newer), power.join(files) == nil,
              !power.bindWorkspace(newer, until: .now + .seconds(1)) else { throw PhoneError.order }
        power.revoke(sleeping: true)
        guard power.join(files) == nil else { throw PhoneError.order }
        power.revoke(sleeping: false)
        guard !power.accepts(newer), let fresh = power.join(device),
              power.bindPresence(fresh, until: .now + .milliseconds(20)),
              power.bindWorkspace(fresh, until: .now + .seconds(3)) else { throw PhoneError.order }
        Thread.sleep(forTimeInterval: 0.03)
        guard !power.accepts(fresh), !power.bindPresence(fresh, until: .now + .seconds(1)) else { throw PhoneError.order }
        power.revoke(ifCurrent: fresh)
    }

    private static func checkInbox() throws {
        var inbox = PhoneInbox()
        try inbox.prepare(1024)
        guard inbox.append(Data(repeating: 7, count: 300)), !inbox.append(Data(count: 725)),
              (try? inbox.take(301)) == nil, try inbox.take(32) == Data(repeating: 7, count: 32),
              inbox.append(Data(repeating: 7, count: 724)), try inbox.take(992) == Data(repeating: 7, count: 992),
              !inbox.append(Data([1])) else { throw PhoneError.order }
    }
}
