import CryptoKit
import Foundation
import Network

enum AuthorizationDiagnostics {
    static func run() throws {
        try checkFreezeSettings()
        try checkVerificationCode()
        _ = try WorkspaceAccess.guestHelper()
        _ = try WorkspaceAccess.guestHelper(kind: .setup)
        _ = try WorkspaceAccess.guestHelper(kind: .monitor)
        try checkWorkspaceOperations()
        let signer = P256.Signing.PrivateKey()
        let certificate = try PhoneProof.randomBytes()
        let pin = try PhonePin(Data(SHA256.hash(data: certificate)) + signer.publicKey.x963Representation)
        let identity = MacIdentity.temporary()
        let settings = try MachineSettings().newPhoneVolume(for: pin)
        try checkPhoneFormats(pin)
        let bluetooth = try PhonePin(bluetooth: pin.material)
        try settings.requirePhone(bluetooth)
        let other = try PhonePin(pin.certificateHash + identity.publicKey)
        var missing = settings
        missing.phoneFingerprint = nil
        guard (try? settings.requirePhone(other)) == nil, (try? missing.requirePhone(pin)) == nil else { throw PhoneError.pairing }
        try MachineSettings().requirePhone(pin)
        try checkPairing(bluetooth, identity: identity, other: other)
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
        try checkCryptoServices()
        try checkContinuation(pin: pin, identity: identity, signer: signer)
        try checkEpoch()
        try checkInbox()
        try BlockBridge.checkInterruptedWrite()
        print("通过：证书固定、有效答复、调度迟到、休眠和关联撤权、分段收包、磁盘半包中断。")
    }

    private static func checkCryptoServices() throws {
        let first = try PhoneCryptoClient(lost: {})
        let second = try PhoneCryptoClient(lost: {})
        defer { first.invalidate(); second.invalidate() }
        let ticket = try first.ticket()
        let other = try second.ticket()
        guard ticket != other, first.servicePID > 0, second.servicePID > 0, first.servicePID != second.servicePID,
              (try? PhoneCryptoClient(lost: {})) == nil else {
            throw LabError("两个系统盘未使用独立且限量的 XPC 服务。")
        }
        guard (try? first.ticket()) == nil else { throw LabError("同一 XPC 连接重复签发了会话标识。") }
        first.invalidate()
        let timeout = ContinuousClock.now + .seconds(2)
        while ContinuousClock.now < timeout {
            let replacement: PhoneCryptoClient
            do { replacement = try PhoneCryptoClient(lost: {}) }
            catch PhoneError.order { Thread.sleep(forTimeInterval: 0.01); continue }
            defer { replacement.invalidate() }
            let renewed = try replacement.ticket()
            guard second.available, replacement.servicePID > 0, replacement.servicePID != second.servicePID,
                  renewed != ticket, renewed != other else { throw LabError("XPC 重连未隔离旧会话。") }
            print("通过：两个已签名 XPC 分进程签发独立凭证，拒绝第三个连接，单路重连不影响另一路。")
            return
        }
        throw LabError("XPC 会话结束后未能重新连接。")
    }

    private static func checkWorkspaceOperations() throws {
        let volume = Data(repeating: 1, count: 32)
        let header = Data(repeating: 2, count: 32)
        let nonce = Data(repeating: 3, count: 32)
        let digest = Data(SHA256.hash(data: Data("abc".utf8)))
        let file = WorkspaceManifest.Entry(size: 3, source: "/in/a", destination: "/out/a", digest: digest)
        for permission in [PhonePermission.importToGuest, .exportFromGuest] {
            let manifest = try WorkspaceManifest(permission, volume: volume, diskHeader: header,
                                                 entries: [file], nonce: nonce)
            // Independently encoded by Android GuestManifest.selfCheck().
            var expected = Data("GAX1".utf8) + Data([permission.rawValue])
            expected.append(volume)
            expected.append(header)
            expected.append(nonce)
            expected.append(contentsOf: [0, 1, 0, 0, 0, 0, 0, 0, 0, 3])
            expected.append(digest)
            expected.append(contentsOf: "\0\u{5}/in/a\0\u{6}/out/a".utf8)
            let second = try WorkspaceManifest(permission, volume: volume, diskHeader: header, entries: [file])
            guard manifest.bytes == expected, manifest.digest != second.digest,
                  !permission.needsData, permission.locksOnDenial, !permission.permitsContinuation,
                  (try? WorkspaceManifest(permission, volume: volume, diskHeader: header, entries: [file, file])) == nil
            else { throw PhoneError.binding }
        }
        let usb = WorkspaceManifest.Entry(size: 0, source: "USB 键盘 · VID 046D PID C52B · 实例 \(UUID().uuidString)",
                                          destination: "虚拟机", digest: Data())
        _ = try WorkspaceManifest(.attachUSB, volume: volume, diskHeader: header, entries: [usb])
        guard (try? WorkspaceManifest(.attachUSB, volume: volume, diskHeader: header, entries: [file])) == nil,
              (try? WorkspaceManifest(.exportFromGuest, volume: volume, diskHeader: header, entries: [usb])) == nil,
              (try? WorkspaceManifest(.openSession, volume: volume, diskHeader: header, entries: [file])) == nil
        else { throw PhoneError.binding }
        let directory = WorkspaceManifest.Entry(size: 0, source: "/in/demo", destination: "/My Shared Files/demo", digest: digest)
        func folder(_ entries: [WorkspaceManifest.Entry]) throws -> WorkspaceManifest {
            try WorkspaceManifest(.shareFolder, volume: volume, diskHeader: header, entries: entries, nonce: nonce)
        }
        let shared = try folder([directory])
        guard shared.bytes[4] == 16, !shared.permission.needsData, shared.permission.locksOnDenial,
              !shared.permission.permitsContinuation,
              (try? folder([directory, directory])) == nil, (try? folder([file])) == nil,
              (try? folder([.init(size: 1, source: directory.source, destination: directory.destination, digest: digest)])) == nil,
              (try? folder([.init(size: 0, source: "/in/demo", destination: "/out/demo", digest: digest)])) == nil,
              (try? folder([.init(size: 0, source: "/in/demo", destination: directory.destination, digest: Data())])) == nil
        else { throw PhoneError.binding }
        print("通过：文件批次、只读共享和 USB 审批绑定具体操作、工作区、磁盘会话和清单。")
    }

    private static func checkContinuation(pin: PhonePin, identity: MacIdentity, signer: P256.Signing.PrivateKey) throws {
        let temporary = P256.Signing.PrivateKey()
        let scope = try PhoneProof.randomBytes()
        let binding = try PhoneProof.randomBytes()
        func session(_ operation: PhonePermission) throws -> PhoneProof {
            let manifest = operation.requiresManifest ? Data([1]) : Data()
            let workspace = operation.requiresManifest ? Data(SHA256.hash(data: manifest)) : scope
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
        let witnessStart = ContinuousClock.now
        var local = try session(.openLocal)
        try normal(&local, at: witnessStart)
        var witness = try PhoneProof(witnessing: local.header, pin: pin, clientKey: identity.publicKey)
        var expired = witness
        var tampered = witness
        var mismatched = try PhoneProof(witnessing: session(.openLocal).header, pin: pin, clientKey: identity.publicKey)
        let firstFrame = local.signedRound
        var invalid = firstFrame
        invalid[invalid.count - 1] ^= 1
        guard try witness.witness(local.signedRound, first: witnessStart) == witnessStart + .seconds(3),
              (try? expired.witness(local.signedRound, first: witnessStart - .seconds(1))) == nil,
              (try? tampered.witness(invalid, first: witnessStart)) == nil,
              (try? mismatched.witness(local.signedRound, first: witnessStart)) == nil,
              (try? PhoneProof(witnessing: session(.openVolume).header, pin: pin, clientKey: identity.publicKey)) == nil,
              (try? PhoneProof(witnessing: local.header, pin: pin, clientKey: MacIdentity.temporary().publicKey)) == nil else {
            throw LabError("独立验签未能拒绝过期、错会话、错格式或错设备。")
        }
        let elapsed = ContinuousClock.now - witnessStart
        if elapsed < .seconds(2) { Thread.sleep(forTimeInterval: (.seconds(2) - elapsed) / .seconds(1)) }
        let requestForWitness = try local.issue(at: witnessStart + .seconds(2))
        try local.consume(delegated(requestForWitness, grant(1, 2_850)))
        var replayed = witness
        guard (try? replayed.witness(firstFrame, first: witnessStart)) == nil,
              try witness.witness(local.signedRound, first: witnessStart) == witnessStart + .milliseconds(2_850)
        else { throw LabError("XPC 续期的签名或截止时间不正确。") }
        print("通过：已签名 XPC 的会话标识单次签发、重连换号，独立验签拒绝错设备、过期和重放。")
        let diskOperations: [PhonePermission] = [.createVolume, .openVolume, .createLocal, .openLocal,
                                                 .createSession, .openSession]
        for operation in [.presence] + diskOperations {
            var state = try session(operation)
            let start = ContinuousClock.now - .milliseconds(200)
            let first = try state.issue(at: start)
            guard first[4] == operation.rawValue else { throw PhoneError.proof }
            for counterpart in diskOperations where counterpart != operation {
                var other = first + Data([1])
                other[4] = counterpart.rawValue
                try reject(state, other + signed(other, by: signer), "跨格式或操作的首轮审批")
            }
            try reject(state, delegated(first, body), "首轮")
            let payload = first + Data([1])
            try state.consume(payload + signed(payload, by: signer))
            if operation.isLocalDisk {
                var witness = try PhoneProof(witnessing: state.header, pin: pin, clientKey: identity.publicKey)
                var wrongHeader = state.header
                let otherFormat: PhoneDiskFormat = operation.isSessionDisk ? .ga04 : .ga05
                wrongHeader[4] = (operation.isCreatingDisk ? otherFormat.createPermission : otherFormat.openPermission).rawValue
                var wrong = try PhoneProof(witnessing: wrongHeader, pin: pin, clientKey: identity.publicKey)
                guard try witness.witness(state.signedRound, first: start) == start + .seconds(3),
                      (try? wrong.witness(state.signedRound, first: start)) == nil else { throw PhoneError.proof }
            }
            let request = try state.issue(at: .now)
            for counterpart in diskOperations where counterpart != operation {
                var other = state.header
                other[4] = counterpart.rawValue
                try reject(state, delegated(request, body, header: other), "跨格式或操作的续期")
            }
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
        for operation in [PhonePermission.diagnostic, .pair, .protectFile, .previewFile, .exportFiles,
                          .importToGuest, .exportFromGuest, .attachUSB, .shareFolder] {
            var state = try session(operation)
            try normal(&state)
            let request = try state.issue(at: .now)
            try reject(state, delegated(request, body), "操作 \(operation.rawValue)")
        }
        var state = try session(.presence)
        let selectedAt = ContinuousClock.now
        try normal(&state, at: selectedAt - .milliseconds(200))
        let request = try state.issue(at: .now)
        let frame = try delegated(request, body)
        for index in [4, 5, 37, 69, 101, 133] {
            var foreign = state.header
            foreign[index] ^= 1
            try reject(state, delegated(request, body, header: foreign), "授权头 \(index)")
        }
        for invalid in [grant(0, 1000), grant(-1, 1000), grant(1, 0), grant(1, -1),
                        grant(1, 200), grant(1, 10_802_000), grant(1, .max)] {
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
        for minutes: Int64 in [5, 10, 20, 30, 60, 120, 180] {
            var attempt = state
            let duration = minutes * 60_000
            let reply = try delegated(request, grant(1, duration + 200))
            guard (try? attempt.consume(reply)) != nil,
                  attempt.continuationDeadline == selectedAt + .milliseconds(duration) else {
                throw LabError("后台验证未正确接受 \(minutes) 分钟的时限。")
            }
        }
        print("通过：后台验证七档时长均按首轮偏移计算，拒绝过期或剩余超过 3 小时的答复。")
        for operation in diskOperations {
            try checkContinuationGroup(pin: pin, identity: identity, presence: state.header,
                                       volume: session(operation).header, permission: operation)
        }
        print("通过：GA02、GA04、GA05 创建和打开仅限已接通的同组会话续期，拒绝跨设备、跨代次和新增授权。")
        print("通过：操作后须由原在线会话的新普通挑战确认，拒绝在途应答、超时、限时验证及会话替换。")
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
        let lease = PhonePower.WorkspaceLease()
        guard let epoch = power.currentEpoch, power.bindPresence(epoch, until: limited.responseDeadline(for: scheduled)),
              power.bindWorkspace(epoch, lease: lease, until: scheduled) else { throw PhoneError.order }
        Thread.sleep(forTimeInterval: 0.16)
        try reject(limited, lateRenewal, "原时限后续时")
        guard (try? idle.issue(at: .now)) == nil, !power.accepts(epoch),
              !power.bindPresence(epoch, until: scheduled), !power.bindWorkspace(epoch, lease: lease, until: scheduled) else {
            throw PhoneError.order
        }
        power.revoke(ifCurrent: epoch)
        guard let nextEpoch = power.currentEpoch, power.bindPresence(nextEpoch, until: scheduled) else {
            throw PhoneError.order
        }
        let link = try PhoneBlockLink(pin: pin, volume: scope, identity: identity, permission: .openVolume,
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

    private static func checkContinuationGroup(pin: PhonePin, identity: MacIdentity, presence: Data,
                                               volume: Data, permission: PhonePermission) throws {
        guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        let group = PhoneContinuationGroup()
        let peer = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: identity.publicKey)
        let otherMac = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: MacIdentity.temporary().publicKey)
        let otherPhone = PhoneContinuationGroup.Binding(epoch: epoch, phone: try PhoneProof.randomBytes(), mac: identity.publicKey)
        let stale = PhoneContinuationGroup.Binding(epoch: UUID(), phone: pin.fingerprint, mac: identity.publicKey)
        try group.admit(peer, header: volume, permission: permission)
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
              (try? group.admit(peer, header: pending, permission: .createLocal)) == nil,
              (try? group.admit(peer, header: pending, permission: .createSession)) == nil,
              (try? group.admit(peer, header: pending, permission: .openSession)) == nil,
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
    }

    private static func checkPhoneFormats(_ pin: PhonePin) throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let fresh = try MachineSettings().newPhoneVolume(for: pin)
        let encoded = try encoder.encode(fresh)
        guard var fields = try JSONSerialization.jsonObject(with: encoded) as? [String: Any],
              fields.removeValue(forKey: "phoneDiskFormat") as? String == "GA05",
              try decoder.decode(MachineSettings.self, from: encoded) == fresh else {
            throw LabError("新建工作区未持久化 GA05。")
        }
        let old = try decoder.decode(MachineSettings.self, from: JSONSerialization.data(withJSONObject: fields))
        fields["phoneDiskFormat"] = "GA04"
        let local = try decoder.decode(MachineSettings.self, from: JSONSerialization.data(withJSONObject: fields))
        guard PhoneDiskFormat.newVolumeDefault == .ga05, fresh.phoneFormat == .ga05,
              old.phoneFormat == .ga02, local.phoneFormat == .ga04,
              (try? fresh.newPhoneVolume(for: pin, format: .ga02)) == nil,
              (try? fresh.newPhoneVolume(for: pin, format: .ga04)) == nil,
              PhoneStorage.sessionFileSize == PhoneStorage.fileSize + 512 * 1024 * 1024,
              try decoder.decode(MachineSettings.self, from: encoder.encode(old)) == old else {
            throw LabError("新卷默认格式、元数据空间或旧盘配置异常。")
        }
        for invalidFormat: Any in ["unknown", "ga05", "GA05 ", "GA06", NSNull(), true] {
            fields["phoneDiskFormat"] = invalidFormat
            let invalid = try JSONSerialization.data(withJSONObject: fields)
            guard (try? decoder.decode(MachineSettings.self, from: invalid)) == nil else {
                throw LabError("未拒绝未知系统盘格式。")
            }
        }
        guard let base = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw PhoneError.order }
        defer { free(base) }
        let folder = URL(fileURLWithPath: String(cString: base), isDirectory: true)
            .appending(path: "GA-format-\(UUID().uuidString)", directoryHint: .isDirectory)
        guard mkdir(folder.path, 0o700) == 0 else { throw PhoneError.order }
        defer { try? FileManager.default.removeItem(at: folder) }
        let cases: [(MachineSettings, String, UInt8)] = [
            (old, "System.ga02", 2), (local, "System.ga04", 9), (fresh, "System.ga05", 11)
        ]
        for (settings, name, code) in cases {
            let format = settings.phoneFormat
            let create = format.createPermission
            let openDisk = format.openPermission
            let retry = try settings.newPhoneVolume(for: pin)
            guard retry.phoneFormat == .ga05, retry.phoneVolumeID?.count == 32,
                  retry.phoneVolumeID != settings.phoneVolumeID, retry.phoneFingerprint == pin.fingerprint,
                  (try? retry.requireSameDisk(as: settings)) == nil,
                  create.rawValue == code, openDisk.rawValue == code + 1,
                  create.isCreatingDisk, !create.isOpeningDisk, openDisk.isOpeningDisk, !openDisk.isCreatingDisk,
                  [create, openDisk].allSatisfy({ $0.isLocalDisk == (code != 2) && $0.isSessionDisk == (code == 11)
                      && $0.needsData && $0.permitsContinuation && !$0.isFile }) else {
                throw LabError("重试未使用新 GA05 卷，或系统盘审批操作不符。")
            }
            let disk = MachineRecord(folder: folder, settings: settings).diskURL
            guard disk.lastPathComponent == name else { throw PhoneError.order }
            let fd = open(disk.path, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW_ANY, 0o600)
            guard fd >= 0 else { throw PhoneError.order }
            defer { close(fd); unlink(disk.path) }
            func accepted(_ candidate: MachineSettings) -> Bool {
                (try? MachineStore.requirePhoneDisk(at: folder, format: candidate.phoneFormat)) != nil
            }
            let size = code == 11 ? PhoneStorage.sessionFileSize : PhoneStorage.fileSize
            let wrongSize = code == 11 ? PhoneStorage.fileSize : PhoneStorage.sessionFileSize
            guard format.fileSize == size, ftruncate(fd, wrongSize) == 0, !accepted(settings),
                  ftruncate(fd, size - 1) == 0, !accepted(settings), ftruncate(fd, size + 1) == 0, !accepted(settings),
                  ftruncate(fd, size) == 0, accepted(settings) else {
                throw LabError("未按配置校验系统盘文件名与长度。")
            }
            guard fchmod(fd, 0o644) == 0, !accepted(settings), fchmod(fd, 0o600) == 0,
                  accepted(settings) else { throw LabError("未按权限校验系统盘。") }
            var extras = ["System.ga99", "Disk.img", EncryptedDisk.fileName]
            for (other, otherName, _) in cases where otherName != name {
                guard !accepted(other), (try? other.requireSameDisk(as: settings)) == nil else {
                    throw LabError("允许了同一卷 ID 的跨格式打开或编辑。")
                }
                extras.append(otherName)
            }
            for extraName in extras {
                let extra = folder.appending(path: extraName)
                try Data([1]).write(to: extra, options: .withoutOverwriting)
                guard !accepted(settings), unlink(extra.path) == 0 else { throw LabError("未拒绝混合系统盘。") }
            }
            var edited = settings
            edited.name = "改名"
            try edited.requireSameDisk(as: settings)
            guard try decoder.decode(MachineSettings.self, from: encoder.encode(edited)).phoneFormat == settings.phoneFormat
            else { throw PhoneError.order }
        }
        print("通过：GA05 新建与重试、GA02 / GA04 兼容、审批区分及跨格式编辑、错盘、混盘和长度异常拒绝。")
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
        func stored(_ prefix: [UInt8]) -> Data {
            let payload = Data(prefix) + phone.material
            return Data(SHA256.hash(data: payload)) + payload
        }
        let route = try BluetoothPorts(control: 51001, data: 51002)
        let connected = try PhonePin(bluetooth: phone.material, ports: route)
        let simulator = try PhonePin(stored: phone.material)
        let replacement = try PhonePin(bluetooth: other.material)
        for bytes in [stored([1, 192, 168, 1, 35]), stored([2, 10, 0, 0, 1]), connected.stored] {
            let saved = try PhonePin(stored: bytes)
            try connected.requireSameDevice(as: saved)
            guard saved.isBluetooth, !saved.isSimulator, saved.fingerprint == phone.fingerprint,
                  saved.stored == stored([2, 0, 0, 0, 0]), saved.bluetoothPorts == nil,
                  (try? saved.ipcAddress()) == nil, (try? PhoneTLS.port(for: saved, service: 39443)) == nil,
                  (try? PhoneTLS.port(for: saved, service: 39444)) == nil,
                  (try? replacement.requireSameDevice(as: saved)) == nil,
                  (try? simulator.requireSameDevice(as: saved)) == nil,
                  (try? saved.requireSameDevice(as: simulator)) == nil else { throw PhoneError.pairing }
        }
        var damaged = phone.stored
        damaged[0] ^= 1
        for invalid in [damaged, phone.stored + Data([0]), stored([1, 0, 0, 0, 0]),
                        stored([2, 127, 0, 0, 1]), stored([3, 10, 0, 0, 1])] {
            guard (try? PhonePin(stored: invalid)) == nil else { throw PhoneError.pairing }
        }
        print("通过：旧绑定保留原身份，仅按蓝牙重连，不保存地址或临时端口，拒绝换机和损坏资料。")

        let peer = try PhonePin(ipc: connected.material, address: connected.ipcAddress())
        let loopback = try PhonePin(ipc: simulator.material, address: simulator.ipcAddress())
        try simulator.requireSameDevice(as: loopback)
        for endpoint in ["10.0.0.1", "192.168.1.35", "8.8.8.8", "localhost", "127.0.0.2", "::1",
                         "ble:80:51002", "ble:39443:51002", "ble:51001:39444", "ble:51001:51001",
                         "ble:051001:51002", "ble:51001:51002:3"] {
            guard (try? PhonePin(ipc: phone.material, address: endpoint)) == nil else { throw PhoneError.binding }
        }
        guard loopback.isSimulator, simulator.stored == phone.material, peer.bluetoothPorts == route,
              try PhoneTLS.port(for: peer, service: 39443).rawValue == route.control,
              try PhoneTLS.port(for: peer, service: 39444).rawValue == route.data,
              try PhoneTLS.port(for: loopback, service: 39443).rawValue == 39443,
              try PhoneTLS.port(for: loopback, service: 39444).rawValue == 39444,
              PhoneTLS.exporter(bluetooth: true) != PhoneTLS.exporter(bluetooth: false)
        else { throw PhoneError.binding }
        for pin in [peer, loopback] {
            let connection = try PhoneTLS.connection(pin: pin, port: 39443, queue: .main)
            guard case let .hostPort(.ipv4(host), _) = connection.endpoint, host == .loopback,
                  connection.parameters.requiredInterfaceType == .loopback,
                  (try? PhoneTLS.port(for: pin, service: 8080)) == nil else { throw PhoneError.binding }
        }
        print("通过：仅接受蓝牙桥接和专用模拟器回环，拒绝远端及异常端口。")
        try checkBluetoothPairing(connected, identity: identity, route: route)
    }

    private static func checkBluetoothPairing(_ phone: PhonePin, identity: MacIdentity, route: BluetoothPorts) throws {
        let ticket = try PairingTicket()
        let next = try PairingTicket()
        let invite = try PairingInvitation(bluetooth: ticket, identity: identity, name: "测试 Mac")
        let fields = invite.payload.components(separatedBy: ":")
        let digest = Data(SHA256.hash(data: identity.publicKey))
        let request = try PhoneProof(pin: phone, workspace: ticket.bytes, binding: PhoneProof.randomBytes(),
                                     permission: .pair, identity: identity, manifest: Data())
        guard fields.count == 8, fields.prefix(4) == ["GAQR2", "B", "0", "0"],
              fields[4] == digest.base64EncodedString(), fields[5] == ticket.bytes.base64EncodedString(),
              let key = Data(base64Encoded: fields[6]), key.count == 32, key != ticket.bytes,
              Data(base64Encoded: fields[7]) == Data("测试 Mac".utf8), invite.image() != nil,
              request.header[37..<69] == ticket.bytes, request.header.suffix(32) == digest,
              next.bytes.suffix(24) != ticket.bytes.suffix(24),
              ticket.remainingSeconds() > 0, ticket.remainingSeconds(at: ticket.deadline) == 0,
              PhoneProof.manualEnrollment != ticket.bytes, !PhonePermission.pair.needsData,
              !PhonePermission.presence.needsData, PhonePermission.presence.rawValue == 8,
              PhonePermission.openVolume.needsData else { throw PhoneError.pairing }
        for invalid in [Data(invite.payload.utf8), phone.material.dropLast(), phone.material + Data([0])] {
            guard (try? PhonePin(bluetooth: invalid)) == nil else { throw PhoneError.pairing }
        }
        func seal(_ prefix: Data) throws -> Data {
            let sealed = try AES.GCM.seal(prefix + phone.material, using: SymmetricKey(data: key),
                                          authenticating: Data(invite.payload.utf8))
            guard let receipt = sealed.combined, receipt.count == PairingInvitation.receiptSize else {
                throw PhoneError.pairing
            }
            return receipt
        }
        let receipt = try seal(Data(count: 4))
        let remote = try seal(Data([192, 168, 1, 35]))
        var tampered = receipt
        tampered[50] ^= 1
        let refreshed = try PairingInvitation(bluetooth: next, identity: identity, name: "测试 Mac")
        guard (try? refreshed.consumeBluetooth(receipt, ports: route)) == nil,
              (try? invite.consumeBluetooth(remote, ports: route)) == nil,
              (try? invite.consumeBluetooth(tampered, ports: route)) == nil,
              (try? invite.consumeBluetooth(receipt + Data([0]), ports: route)) == nil,
              (try? invite.consumeBluetooth(receipt.dropLast(), ports: route)) == nil,
              (try? invite.consumeBluetooth(receipt, ports: route, at: ticket.deadline)) == nil else { throw PhoneError.pairing }
        let result = try invite.consumeBluetooth(receipt, ports: route)
        guard result.stored == phone.stored, result.bluetoothPorts == route,
              (try? invite.consumeBluetooth(receipt, ports: route)) == nil else { throw PhoneError.pairing }
        print("通过：蓝牙扫码回执单次有效，拒绝非蓝牙、过期、换码、篡改和重放。")
    }

    private static func checkMacInfo() throws {
        let fields = ["model": "Test Mac", "fileVault": "开启", "bootVolume": "系统盘"]
        let frame = try MacInfoFrame.encode(fields)
        guard frame.prefix(4) == Data("INF1".utf8),
              frame[4...5].reduce(0, { $0 * 256 + Int($1) }) == frame.count - 6,
              try JSONDecoder().decode([String: String].self, from: frame.dropFirst(6)) == fields,
              (try? MacInfoFrame.encode(["ip": "10.0.0.1"])) == nil,
              (try? MacInfoFrame.encode(["mac": "00:11:22:33:44:55"])) == nil,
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
        guard let epoch = power.join(device), power.bindWorkspace(epoch, lease: .init(), until: .now + .seconds(3)),
              power.join(files, requiring: epoch) == epoch else { throw PhoneError.order }
        power.revoke(ifCurrent: epoch)
        var published = false
        let stale: Void? = try? power.publish(epoch, until: .now + .seconds(1)) { published = true }
        guard stale == nil, !published else { throw PhoneError.order }
        guard !power.accepts(epoch), power.join(files, requiring: epoch) == nil,
              let newer = power.join(device), newer != epoch else { throw PhoneError.order }
        power.revoke(ifCurrent: epoch)
        let lease = PhonePower.WorkspaceLease()
        guard power.accepts(newer), power.bindWorkspace(newer, lease: lease, until: .now + .milliseconds(20)) else { throw PhoneError.order }
        Thread.sleep(forTimeInterval: 0.03)
        guard !power.accepts(newer), power.join(files) == nil,
              !power.bindWorkspace(newer, lease: lease, until: .now + .seconds(1)) else { throw PhoneError.order }
        power.revoke(sleeping: true)
        guard power.join(files) == nil else { throw PhoneError.order }
        power.revoke(sleeping: false)
        guard !power.accepts(newer), let fresh = power.join(device),
              power.bindPresence(fresh, until: .now + .milliseconds(20)),
              power.bindWorkspace(fresh, lease: .init(), until: .now + .seconds(3)) else { throw PhoneError.order }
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
