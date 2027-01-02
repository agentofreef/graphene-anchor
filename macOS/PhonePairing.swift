import CryptoKit
import Foundation
import Security
#if !LAB_INSTALLER
import SwiftUI
import SystemConfiguration
#endif

private func shortID(_ bytes: Data) -> String {
    SHA256.hash(data: bytes).prefix(8).map { String(format: "%02X", $0) }.joined()
}

extension PhonePin {
    init(stored data: Data) throws {
        if data.count == Self.size {
            try self.init(data)
            return
        }
        let payload = data.dropFirst(32)
        guard payload.count == 1 + 4 + Self.size, payload.first == 1 || payload.first == 2,
              data.prefix(32) == Data(SHA256.hash(data: payload)) else { throw PhoneError.pairing }
        // Validate the old field without turning it into a route. Both versions
        // identify a real phone and need a fresh BLE connection.
        let legacy = Array(payload.dropFirst().prefix(4))
        guard legacy[0] == 10 || (legacy[0] == 172 && (16...31).contains(legacy[1])) ||
              (legacy[0] == 192 && legacy[1] == 168) || (payload.first == 2 && legacy.allSatisfy({ $0 == 0 })) else {
            throw PhoneError.pairing
        }
        try self.init(bluetooth: Data(payload.suffix(Self.size)))
    }

    var stored: Data {
        if isSimulator { return material }
        let payload = Data([2, 0, 0, 0, 0]) + material
        return Data(SHA256.hash(data: payload)) + payload
    }

    func requireSameDevice(as original: PhonePin) throws {
        guard isSimulator == original.isSimulator, material == original.material else {
            throw LabError("与原安全机身份不符，未修改绑定。")
        }
    }

    fileprivate var description: String {
        "\(isSimulator ? "模拟器回环" : "Android · 蓝牙") · 资料 ID \(shortID(material))"
    }
}

final class MacIdentity {
    private static let lock = NSLock()
    private static var cached: MacIdentity?
    private let signer: (Data) throws -> Data
    let publicKey: Data
    let ephemeral: Bool
    var label: String { shortID(publicKey) }
    var groupedLabel: String {
        let id = label
        return stride(from: 0, to: id.count, by: 4).map { String(id.dropFirst($0).prefix(4)) }.joined(separator: " ")
    }

    private init(publicKey: Data, ephemeral: Bool, signer: @escaping (Data) throws -> Data) {
        self.publicKey = publicKey
        self.ephemeral = ephemeral
        self.signer = signer
    }

    static func load(pin: PhonePin) throws -> MacIdentity {
        try load(simulator: pin.isSimulator)
    }

    static func temporary() -> MacIdentity {
        let key = P256.Signing.PrivateKey()
        return MacIdentity(publicKey: key.publicKey.x963Representation, ephemeral: true) {
            try key.signature(for: $0).derRepresentation
        }
    }

    fileprivate static func load(simulator: Bool) throws -> MacIdentity {
        let mode = ProcessInfo.processInfo.environment["GA_SIMULATOR_MEMORY_SIGNING"]
        guard mode == nil || (mode == "1" && simulator) else {
            throw LabError("临时签名只允许回环模拟器。真机请取消 GA_SIMULATOR_MEMORY_SIGNING 并重启。")
        }
        return try lock.withLock {
            if let cached {
                guard cached.ephemeral == (mode == "1") else { throw PhoneError.pairing }
                return cached
            }
            let identity: MacIdentity
            if mode == "1" {
                identity = temporary()
            } else {
                guard SecureEnclave.isAvailable else { throw LabError("此 Mac 的安全隔区不可用，无法签名。") }
                let sealed = try MachineStore.macSigningReference {
                    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                                       .privateKeyUsage, nil) else {
                        throw LabError("无法设置 Mac 签名身份的访问权限。")
                    }
                    return try SecureEnclave.P256.Signing.PrivateKey(accessControl: access).dataRepresentation
                }
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sealed)
                identity = MacIdentity(publicKey: key.publicKey.x963Representation, ephemeral: false) {
                    try key.signature(for: $0).derRepresentation
                }
            }
            cached = identity
            return identity
        }
    }

    func sign(_ message: Data) throws -> Data { try signer(message) }
}

enum PhonePairing {
    static func handleCommand(_ arguments: [String], store: MachineStore) throws -> Bool {
        switch arguments.first {
        case "phone-status":
            guard arguments.count == 1 else { throw LabError("用法：phone-status") }
            let pin = try store.phonePinData().map(PhonePin.init(stored:))
            print(pin.map { "已保存 \($0.description)（未在线验证登记）" } ?? "未绑定 Android 手机。")
            let identity = try MacIdentity.load(simulator: pin?.isSimulator == true)
            print("Mac 签名 ID：\(identity.label)（\(identity.ephemeral ? "模拟器临时身份" : "安全隔区")）")
        case "phone-bind", "phone-address":
            throw LabError("此命令已停用。请在 Mac 客户端通过蓝牙扫码绑定或解锁。")
        case "enroll", "phone-check", "probe":
            guard try store.phonePin().isSimulator else {
                throw LabError("此命令仅限回环模拟器。真机请在 Mac 客户端通过蓝牙解锁。")
            }
            return false
        case "phone-forget":
            guard arguments == ["phone-forget", "--confirm"] else { throw LabError("确认忘记手机：phone-forget --confirm") }
            try store.updatePhonePin(nil, replacing: store.phonePinData())
            print("已忘记手机。要撤销这台 Mac，请在 Android 移除其签名 ID。")
        default:
            return false
        }
        return true
    }
}

#if !LAB_INSTALLER
@MainActor
struct PhonePairingView: View {
    @ObservedObject var desktop: Desktop
    let store: MachineStore

    private enum Page { case loading, unavailable, start, reset }

    @MainActor
    private struct Attempt {
        let epoch: UUID
        let ticket: PairingTicket
        let name: String
        var image: NSImage?

        var valid: Bool {
            NSApp.isActive && .now < ticket.deadline && PhonePower.shared.accepts(epoch)
        }
    }

    @State private var page = Page.loading
    @State private var phone = PhoneAuthorization()
    @State private var request: UUID?
    @State private var code: String?
    @State private var saved: Data?
    @State private var pin: PhonePin?
    @State private var identity: MacIdentity?
    @State private var attempt: Attempt?
    @State private var pendingRadio: UUID?
    @State private var waitingForActivation = false
    @State private var confirming = false
    @State private var registered = false
    @State private var issue: String?
    private var showingInvitation: Bool { page == .start && saved == nil && request == nil }

    var body: some View {
        GeometryReader { bounds in
            ScrollView {
                VStack(spacing: 16) {
                    AnchorIcon(size: showingInvitation ? 52 : 88)
                    VStack(spacing: 4) {
                        Text("GrapheneAnchor").font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                        AppVersionLabel()
                    }
                    content
                    if let problem = issue ?? (page == .start && request == nil ? desktop.bindingIssue : nil) {
                        Label(problem, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    }
                    VStack(spacing: 6) {
                        if pin?.isSimulator != true {
                            Text("验证后会向安全机发送本机硬件（含序列号）、系统和启动安全信息。")
                        } else if identity?.ephemeral == true {
                            Text("模拟器临时身份，退出后失效。")
                        }
                    }
                    .font(.caption).foregroundStyle(.secondary).padding(.top, 6)
                }
                .multilineTextAlignment(.center)
                .frame(maxWidth: 396).padding(.horizontal, 24).padding(.vertical, 20)
                .frame(maxWidth: .infinity, minHeight: bounds.size.height)
            }
        }
        .frame(minWidth: 560, minHeight: 440)
        .onAppear(perform: refresh)
        .onDisappear(perform: cancel)
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("GrapheneAnchor.lock"))) { _ in
            reload(inviting: false)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
            if pendingRadio != nil && PhoneBluetooth.shared.isRequestingPermission { return }
            guard pendingRadio != nil || request != nil else { return }
            cancel()
            issue = "Mac 已离开前台，本次配对已停止。请重新发起。"
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            if waitingForActivation { startAttempt() }
        }
        .onChange(of: desktop.canPair) {
            if !desktop.canPair { cancel() }
        }
        .task(id: attempt?.ticket.deadline) {
            guard let deadline = attempt?.ticket.deadline else { return }
            try? await ContinuousClock().sleep(until: deadline)
            guard !Task.isCancelled, attempt?.ticket.deadline == deadline else { return }
            if request != nil {
                interruptEnrollment("绑定已过期。")
            } else {
                stopAttempt()
                issue = "二维码已过期，请刷新后重新扫描。"
            }
        }
        .alert("重置这台 Mac 的安全机绑定？", isPresented: $confirming, presenting: saved) { previous in
            Button("取消", role: .cancel) {}
            Button("重置绑定", role: .destructive) {
                guard page == .reset, request == nil, previous == saved else { return }
                do {
                    try desktop.resetBinding(matching: previous)
                    refresh()
                } catch { issue = error.localizedDescription }
            }
        } message: { _ in
            Text("只移除这台 Mac 保存的安全机资料，不撤销手机上的登记，也不删除工作区或迁移密钥。更换安全机后，原工作区仍需原手机才能打开。")
        }
    }

    @ViewBuilder private var content: some View {
        if desktop.verifyingBinding {
            ProgressView(pin?.isBluetooth == true ? "正在通过蓝牙验证原安全机…" : "正在验证模拟器和 Mac 身份…")
            Button("取消", action: desktop.cancelBindingVerification).keyboardShortcut(.cancelAction)
        } else if desktop.installation != nil || desktop.backupInProgress {
            ProgressView("授权已中止，正在清理…")
        } else if request != nil {
            approval
        } else if pendingRadio != nil && page == .reset {
            ProgressView("正在通过蓝牙查找原安全机…")
            Button("取消", action: cancel).keyboardShortcut(.cancelAction)
        } else {
            switch page {
            case .loading: ProgressView("正在读取安全机资料…")
            case .unavailable:
                heading("无法读取安全机资料", symbol: "lock.trianglebadge.exclamationmark")
                Button("重新读取", action: refresh)
            case .start:
                if saved != nil { login } else { registration }
            case .reset: reset
            }
            if page == .reset {
                Button("返回") { reload(inviting: false) }.keyboardShortcut(.cancelAction)
            }
        }
    }

    private func heading(_ title: String, symbol: String) -> some View {
        VStack(spacing: 14) {
            Image(systemName: symbol).font(.system(size: 40, weight: .medium))
                .symbolRenderingMode(.hierarchical).foregroundStyle(Color.accentColor).accessibilityHidden(true)
            Text(title).font(.title.bold()).accessibilityAddTraits(.isHeader)
        }
    }

    private func primary(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).frame(maxWidth: .infinity) }
            .buttonStyle(.borderedProminent).controlSize(.large).disabled(!desktop.canPair)
    }

    @ViewBuilder private var login: some View {
        Label("应用已锁定", systemImage: "lock.fill").font(.headline).foregroundStyle(.secondary)
        if let pin, let saved {
            if registered {
                Label("登记成功", systemImage: "checkmark.circle")
            }
            if let identity {
                Label("Mac ID  \(identity.groupedLabel)", systemImage: "laptopcomputer")
                    .font(.system(.body, design: .monospaced)).textSelection(.enabled)
            }
            Text(pin.isSimulator ? "请打开已配对的 Android 模拟器。" :
                    "在手机上核对 Mac ID，点「重新登录这台 Mac」，然后在这里点「解锁应用」。")
                .foregroundStyle(.secondary)
            primary("解锁应用") {
                guard page == .start, desktop.canPair, identity != nil, request == nil else { return }
                issue = nil
                // Keep the exact old bytes for the compare-and-replace after verification.
                desktop.verifyBinding(using: pin, replacing: saved)
            }
            .keyboardShortcut(.defaultAction).disabled(identity == nil)
        }
        Button("重置并重新登记…") { issue = nil; page = .reset }
            .buttonStyle(.link).disabled(!desktop.canPair)
    }

    @ViewBuilder private var reset: some View {
        heading("重新登记安全机", symbol: "lock.iphone")
        if let pin, let identity {
            LabeledContent("安全机资料 ID", value: shortID(pin.material)).monospacedDigit().textSelection(.enabled)
            LabeledContent("Mac 签名 ID", value: identity.label).monospacedDigit().textSelection(.enabled)
            Text(pin.isSimulator ? "请在模拟器中开启手动登记。" :
                    "在手机上打开「查看 Mac 详情」，点「重新登记原 Mac」。")
                .foregroundStyle(.secondary)
            primary("请求重新登记") { reenroll(pin) }
            Divider()
        }
        Text("一台 Mac 只能绑定一部安全机。更换后，原工作区仍需原手机才能打开。")
            .font(.callout).foregroundStyle(.secondary)
        Button("重置绑定并重新扫码…", role: .destructive) { confirming = true }
            .disabled(!desktop.canPair)
    }

    @ViewBuilder private var registration: some View {
        if identity == nil {
            Button("重新读取", action: refresh)
        } else {
            Text("用安全机扫码绑定").font(.title2.bold()).accessibilityAddTraits(.isHeader)
            if let attempt, let image = attempt.image {
                Image(nsImage: image).interpolation(.none)
                    .accessibilityLabel("本次 Mac 蓝牙绑定二维码").privacySensitive()
                Label(attempt.name, systemImage: "desktopcomputer").textSelection(.enabled)
                Text("允许两端使用蓝牙，等待安全机扫码。请勿分享二维码。")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                Image(systemName: "qrcode").font(.system(size: 40)).frame(height: 220).accessibilityHidden(true)
            }
            HStack(spacing: 12) {
                countdown
                Button("刷新二维码", action: startAttempt).buttonStyle(.link).disabled(!desktop.canPair)
            }
        }
    }

    @ViewBuilder private var countdown: some View {
        if let ticket = attempt?.ticket {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                Text("剩余 \(ticket.remainingSeconds()) 秒").font(.callout).monospacedDigit().foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var approval: some View {
        if attempt != nil {
            Label("已扫描", systemImage: "checkmark.circle.fill")
                .font(.title.bold()).foregroundStyle(.tint)
        }
        if let code {
            Text("等待手机确认").font(.title2.bold())
            VerificationCode(code: code)
            if let identity {
                Text("Mac 签名 ID　\(identity.label)").monospaced().textSelection(.enabled)
            }
            Text("请核对两端的完整核对码和 Mac 签名 ID，一致才在手机确认。登录不授予文件或系统盘权限。")
        } else {
            ProgressView("正在连接安全机…")
        }
        countdown
        Button("取消请求") { interruptEnrollment("已停止本次请求。") }.keyboardShortcut(.cancelAction)
    }

    private func refresh() {
        reload(inviting: true)
    }

    private func reload(inviting: Bool) {
        cancel()
        confirming = false
        saved = nil
        pin = nil
        identity = nil
        page = .loading
        registered = false
        issue = nil
        do {
            saved = try store.phonePinData()
            page = .start
            if let saved {
                guard let original = try? PhonePin(stored: saved) else {
                    throw LabError("本机保存的安全机资料无效。请核对后重置绑定，重新登记原安全机。")
                }
                pin = original
            }
            identity = try MacIdentity.load(simulator: pin?.isSimulator == true)
            if saved == nil && inviting { startAttempt() }
        } catch {
            if page == .loading { page = .unavailable }
            issue = error.localizedDescription
        }
    }

    private func startAttempt() {
        guard showingInvitation, desktop.canPair, let identity else { return }
        stopAttempt()
        issue = nil
        guard NSApp.isActive else { waitingForActivation = true; return }
        do {
            guard try store.phonePinData() == nil else { return refresh() }
            guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
            let ticket = try PairingTicket()
            let name = SCDynamicStoreCopyComputerName(nil, nil) as String? ?? "Mac"
            let invitation = try PairingInvitation(bluetooth: ticket, identity: identity, name: name)
            guard let image = invitation.image() else { throw PhoneError.pairing }
            attempt = Attempt(epoch: epoch, ticket: ticket, name: invitation.displayName, image: image)
            prepareBluetooth(original: nil, invitation: invitation, epoch: epoch)
        } catch {
            stopAttempt()
            issue = error.localizedDescription
        }
    }

    private func reenroll(_ original: PhonePin) {
        guard page == .reset, desktop.canPair, request == nil, pendingRadio == nil else { return }
        issue = nil
        do {
            guard NSApp.isActive, let epoch = PhonePower.shared.currentEpoch,
                  let saved, try store.phonePinData() == saved else { throw PhoneError.order }
            try original.requireSameDevice(as: PhonePin(stored: saved))
            if original.isSimulator {
                enroll(original, epoch: epoch)
            } else {
                prepareBluetooth(original: original, invitation: nil, epoch: epoch)
            }
        } catch { issue = error.localizedDescription }
    }

    private func prepareBluetooth(original: PhonePin?, invitation: PairingInvitation?, epoch: UUID) {
        let radio = PhoneBluetooth.shared
        let id = UUID()
        pendingRadio = id
        radio.stop()
        radio.onDisconnect = {
            guard pendingRadio == id else { return }
            interruptEnrollment(radio.disconnectReason ?? "蓝牙连接已中断。")
        }
        radio.prepare(material: original?.material, ticket: invitation?.ticket.bytes) { result in
            guard pendingRadio == id else { return }
            do {
                let peer = try result.get()
                guard NSApp.isActive, desktop.canPair, PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
                let ports = try BluetoothPorts(control: peer.controlPort, data: peer.dataPort)
                if let original, page == .reset, peer.receipt == nil {
                    enroll(try PhonePin(bluetooth: original.material, ports: ports), epoch: epoch)
                } else {
                    guard let invitation, let receipt = peer.receipt, let attempt,
                          attempt.ticket == invitation.ticket, attempt.valid else { throw PhoneError.pairing }
                    enroll(try invitation.consumeBluetooth(receipt, ports: ports), epoch: epoch)
                }
            } catch {
                stopAttempt()
                issue = error.localizedDescription
            }
        }
    }

    private func stopAttempt() {
        waitingForActivation = false
        attempt = nil
        guard pendingRadio != nil else { return }
        pendingRadio = nil
        PhoneBluetooth.shared.onDisconnect = nil
        PhoneBluetooth.shared.stop()
    }

    private func interruptEnrollment(_ reason: String) {
        cancel()
        if saved != nil { reload(inviting: false) }
        issue = "\(reason)如已在手机确认，请在「已绑定设备」核实。断开连接不会撤销登记。"
    }

    private func enroll(_ candidate: PhonePin, epoch: UUID) {
        do {
            guard NSApp.isActive, desktop.canPair, request == nil, PhonePower.shared.accepts(epoch),
                  candidate.isSimulator || candidate.bluetoothPorts != nil else { throw PhoneError.pairing }
            guard try store.phonePinData() == saved else { return reload(inviting: false) }
            let workspace: Data
            if let saved {
                guard page == .reset, attempt == nil else { throw PhoneError.pairing }
                try candidate.requireSameDevice(as: PhonePin(stored: saved))
                workspace = PhoneProof.manualEnrollment
            } else {
                guard showingInvitation, let attempt, attempt.valid, candidate.isBluetooth else { throw PhoneError.order }
                workspace = attempt.ticket.bytes
                self.attempt?.image = nil
            }
            let token = UUID()
            request = token
            code = nil
            issue = nil
            phone.connect(pin: candidate, workspace: workspace, permission: .pair, requiring: epoch,
                          prompt: { value in
                guard request == token else { return }
                code = value
            }, approved: {
                guard request == token else { return }
                request = nil
                let firstLogin = saved == nil
                do {
                    defer { phone.queue.sync { phone.reset() } }
                    guard NSApp.isActive, desktop.canPair, phone.queue.sync(execute: { phone.isValid }) else { throw PhoneError.order }
                    if firstLogin {
                        guard let attempt, attempt.valid, attempt.ticket.bytes == workspace else {
                            throw PhoneError.order
                        }
                    }
                    if candidate.stored != saved {
                        _ = try MacIdentity.load(pin: candidate)
                        try store.updatePhonePin(candidate, replacing: saved)
                    }
                    guard try store.phonePinData() == candidate.stored else { throw PhoneError.pairing }
                } catch {
                    reload(inviting: false)
                    issue = "\(error.localizedDescription) 请在手机「已绑定设备」核实登记状态。"
                    return
                }
                // The new presence request owns the same physical radio link.
                // Its own TLS challenge still has to succeed before unlocking.
                if firstLogin {
                    pendingRadio = nil
                    PhoneBluetooth.shared.onDisconnect = nil
                }
                reload(inviting: false)
                guard saved == candidate.stored, pin != nil, identity != nil else {
                    if firstLogin { PhoneBluetooth.shared.stop() }
                    return
                }
                if firstLogin {
                    desktop.verifyBinding(using: candidate, replacing: candidate.stored)
                } else {
                    registered = true
                }
            }, rejected: { reason in
                guard request == token else { return }
                interruptEnrollment(reason)
            })
        } catch {
            stopAttempt()
            issue = error.localizedDescription
        }
    }

    private func cancel() {
        stopAttempt()
        code = nil
        guard request != nil else { return }
        request = nil
        phone.queue.sync { phone.reset() }
    }
}
#endif
