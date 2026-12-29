import CryptoKit
import Foundation
import Security
#if !LAB_INSTALLER
import SwiftUI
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
        guard payload.count == 1 + 4 + Self.size, payload.first == 1,
              data.prefix(32) == Data(SHA256.hash(data: payload)) else { throw PhoneError.pairing }
        let address = payload.dropFirst().prefix(4).map(String.init).joined(separator: ".")
        try self.init(Data(payload.suffix(Self.size)), address: address)
    }

    var stored: Data {
        if isSimulator { return material }
        guard case .ipv4(let ipv4) = host else { preconditionFailure() }
        let payload = Data([1]) + ipv4.rawValue + material
        return Data(SHA256.hash(data: payload)) + payload
    }

    func requireSameDevice(as original: PhonePin) throws {
        guard isSimulator == original.isSimulator, material == original.material else {
            throw LabError("与原安全机身份不符，未修改绑定。")
        }
    }

    fileprivate var description: String {
        "\(isSimulator ? "模拟器" : "Android") · \(address) · 资料 ID \(shortID(material))"
    }
}

final class MacIdentity {
    private static let lock = NSLock()
    private static var cached: MacIdentity?
    private let signer: (Data) throws -> Data
    let publicKey: Data
    let ephemeral: Bool
    var label: String { shortID(publicKey) }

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
    fileprivate static func bind(_ pin: PhonePin, replacing previous: Data?, store: MachineStore) throws {
        _ = try MacIdentity.load(pin: pin)
        try store.updatePhonePin(pin, replacing: previous)
    }

    static func handleCommand(_ arguments: [String], store: MachineStore) throws -> Bool {
        switch arguments.first {
        case "phone-status":
            guard arguments.count == 1 else { throw LabError("用法：phone-status") }
            let pin = try store.phonePinData().map(PhonePin.init(stored:))
            print(pin.map { "已保存 \($0.description)（未在线验证登记）" } ?? "未绑定 Android 手机。")
            let identity = try MacIdentity.load(simulator: pin?.isSimulator == true)
            print("Mac 签名 ID：\(identity.label)（\(identity.ephemeral ? "模拟器临时身份" : "安全隔区")）")
        case "phone-bind":
            throw LabError("请打开 Mac 客户端，用安全机扫码或使用一次性校验码登录。")
        case "phone-address":
            guard arguments.count == 2 else { throw LabError("用法：phone-address <私网 IPv4>") }
            let previous = try store.phonePin()
            let pin = try PhonePin(previous.material, address: arguments[1])
            try bind(pin, replacing: previous.stored, store: store)
            print("已更新地址：\(pin.description)")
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

    private enum Page { case loading, unavailable, start, reset, manual }

    @MainActor
    private struct Attempt {
        let id = UUID()
        let epoch: UUID
        let local: String
        let mac: String?
        let wifi: String?
        let receiver = PairingReceiver()
        let browser = PairingCodeBrowser()
        var deadline = ContinuousClock.now + .seconds(60)
        var ticket: PairingTicket?
        var image: NSImage?
        var challenge: PairingCodeChallenge?

        func valid(on network: PairingNetworkInfo) -> Bool {
            NSApp.isActive && local == network.address && mac == network.mac && (wifi == nil || wifi == network.wifi) &&
                .now < deadline && PhonePower.shared.accepts(epoch)
        }
    }

    @State private var page = Page.loading
    @State private var phone = PhoneAuthorization()
    @State private var request: UUID?
    @State private var code: String?
    @State private var saved: Data?
    @State private var pin: PhonePin?
    @State private var identity: MacIdentity?
    @State private var address = ""
    @StateObject private var network = PairingNetworkInfo()
    @State private var attempt: Attempt?
    @State private var waitingForNetwork = false
    @State private var digits = ""
    @FocusState private var enteringCode: Bool
    @State private var confirming = false
    @State private var registered = false
    @State private var issue: String?
    private var showingInvitation: Bool { (page == .start || page == .manual) && saved == nil && request == nil }

    var body: some View {
        GeometryReader { bounds in
            ScrollView {
                VStack(spacing: 16) {
                    content
                    if let problem = issue ?? (page == .start && request == nil ? desktop.bindingIssue : nil) {
                        Label(problem, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    }
                    VStack(spacing: 6) {
                        if pin?.isSimulator != true {
                            Text("验证后会向安全机发送本机网络、硬件（含序列号）、系统和启动安全信息。")
                        } else if identity?.ephemeral == true {
                            Text("模拟器临时身份，退出后失效。")
                        }
                        Text("P0 开发版 · 仅用可丢弃的测试数据")
                    }
                    .font(.caption).foregroundStyle(.secondary).padding(.top, 6)
                }
                .multilineTextAlignment(.center).textFieldStyle(.roundedBorder)
                .frame(maxWidth: showingInvitation ? 688 : 396).padding(.horizontal, 24).padding(.vertical, 20)
                .frame(maxWidth: .infinity, minHeight: bounds.size.height)
            }
        }
        .frame(minWidth: 560, minHeight: 440)
        .onAppear(perform: refresh)
        .onDisappear { cancel(); network.stop() }
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("GrapheneAnchor.lock"))) { _ in
            reload(inviting: false)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
            guard attempt != nil || request != nil else { return }
            cancel()
            issue = "Mac 已离开前台，本次配对已停止。请重新发起。"
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            networkChanged()
        }
        .onChange(of: network.address) { networkChanged() }
        .onChange(of: network.mac) { networkChanged() }
        .onChange(of: network.wifi) { networkChanged() }
        .onChange(of: desktop.canPair) {
            if !desktop.canPair && attempt != nil { cancel() }
        }
        .task(id: attempt?.deadline) {
            guard let deadline = attempt?.deadline else { return }
            try? await ContinuousClock().sleep(until: deadline)
            guard !Task.isCancelled, attempt?.deadline == deadline else { return }
            if request != nil {
                interruptEnrollment("绑定已过期。")
            } else {
                stopAttempt()
                issue = page == .manual ? "校验码已过期，请在手机上重新生成。" : "二维码已过期，请刷新后重新扫描。"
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
            ProgressView("正在验证安全机和 Mac 身份…")
        } else if desktop.installation != nil {
            ProgressView("授权已中止，正在清理…")
        } else if request != nil {
            approval
        } else {
            switch page {
            case .loading: ProgressView("正在读取安全机资料…")
            case .unavailable:
                heading("无法读取安全机资料", symbol: "lock.trianglebadge.exclamationmark")
                Button("重新读取", action: refresh)
            case .start:
                if saved != nil { login } else { registration }
            case .reset: reset
            case .manual: registration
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

    private var addressField: some View {
        DisclosureGroup("原安全机地址已更改？") {
            TextField("原安全机的私网 IPv4", text: $address)
            Text("只验证原安全机，不更换绑定。").font(.caption).foregroundStyle(.secondary)
        }
    }

    private func phoneDetails(_ device: PhonePin, editable: Bool = false) -> some View {
        VStack(spacing: 8) {
            if editable && !device.isSimulator {
                addressField
            } else {
                LabeledContent(device.isSimulator ? "模拟器" : "安全机地址", value: device.address)
            }
            LabeledContent("安全机资料 ID", value: shortID(device.material))
        }
        .monospacedDigit().textSelection(.enabled)
    }

    @ViewBuilder private var login: some View {
        heading("工作区已锁定", symbol: "lock.fill")
        if let pin {
            if registered {
                Label("登记成功，请解锁", systemImage: "checkmark.circle")
            } else {
                Text(pin.isSimulator ? "请打开已配对的 Android 模拟器。" : "请解锁原安全机，打开 GrapheneAnchor 并开启 Wi-Fi 直连。")
                    .foregroundStyle(.secondary)
            }
            let name = pin.isSimulator ? "Android 模拟器" : "Android 安全机"
            Label("\(name) · \(shortID(pin.material))", systemImage: "iphone")
                .font(.callout.monospacedDigit()).textSelection(.enabled)
            if desktop.bindingIssue != nil && !pin.isSimulator {
                addressField
            }
            primary("解锁") { connectOriginal(pin) }.keyboardShortcut(.defaultAction)
                .disabled(identity == nil)
            Text("仅进入工作区列表。打开工作区仍需手机批准。")
                .font(.callout).foregroundStyle(.secondary)
        }
        Button("重置并重新登记…") { issue = nil; page = .reset }
            .buttonStyle(.link).disabled(!desktop.canPair)
    }

    @ViewBuilder private var reset: some View {
        heading("重新登记安全机", symbol: "lock.iphone")
        if let pin, let identity {
            Text(pin.isSimulator ? "请在模拟器的「连接设置」中选择「手动登记（含模拟器）」。" : "请在原手机的「连接设置」中开启 Wi-Fi 直连，再选「手动登记（含模拟器）」。")
                .foregroundStyle(.secondary)
            phoneDetails(pin, editable: true)
            LabeledContent("Mac 签名 ID", value: identity.label).monospacedDigit().textSelection(.enabled)
            primary("请求重新登记") { connectOriginal(pin) }
            Divider()
        }
        Text("一台 Mac 只能绑定一部安全机。更换后，原工作区仍需原手机才能打开。")
            .font(.callout).foregroundStyle(.secondary)
        Button("重置绑定并更换安全机…", role: .destructive) { confirming = true }
            .disabled(!desktop.canPair)
    }

    @ViewBuilder private var registration: some View {
        if identity == nil {
            Button("重新读取", action: refresh)
        } else {
            HStack(spacing: 24) {
                VStack(spacing: 12) {
                    if page == .manual { manualLogin } else { scanLogin }
                }
                .frame(width: 244)
                Divider()
                localDetails
            }
        }
    }

    private var scanLogin: some View {
        Group {
            Text("用安全机扫码登录").font(.title2.bold()).accessibilityAddTraits(.isHeader)
            if let image = attempt?.image {
                Image(nsImage: image).interpolation(.none)
                    .accessibilityLabel("本次 Mac 绑定二维码").privacySensitive()
                Text("等待安全机扫描…").foregroundStyle(.secondary)
            } else if attempt != nil {
                ProgressView("正在生成二维码…").frame(height: 220)
            } else {
                VStack(spacing: 12) {
                    Image(systemName: "qrcode").font(.system(size: 40)).accessibilityHidden(true)
                    Text(network.address == nil ? "请连接同一局域网" : "请刷新二维码").foregroundStyle(.secondary)
                }.frame(height: 220)
            }
            HStack(spacing: 12) {
                countdown
                Button("刷新二维码") { startAttempt(manual: false) }.buttonStyle(.link)
            }
            Button("使用校验码登录") { startAttempt(manual: true) }.buttonStyle(.link)
        }
    }

    @ViewBuilder private var manualLogin: some View {
        Text("校验码登录").font(.title2.bold()).accessibilityAddTraits(.isHeader)
        Text("在手机「绑定 Mac」中选择校验码登录，保持手机解锁。")
            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        if attempt?.challenge != nil {
            SecureField("手机上的 8 位数字", text: $digits)
                .font(.title3.monospacedDigit()).controlSize(.large)
                .focused($enteringCode).onAppear { enteringCode = true }
                .onSubmit(submitCode)
            primary("验证并请求登录", action: submitCode)
        } else if attempt != nil {
            ProgressView("正在查找安全机…").padding(.vertical, 16)
        } else {
            Button("重新查找") { startAttempt(manual: true) }
        }
        countdown
        Button("返回扫码登录") { startAttempt(manual: false) }.buttonStyle(.link).keyboardShortcut(.cancelAction)
    }

    private var localDetails: some View {
        VStack(alignment: .leading, spacing: 19) {
            Label("这台 Mac", systemImage: "desktopcomputer").font(.headline)
            detail("本机名称", network.name)
            detail("MAC 地址", network.mac ?? "不可用")
                .help("系统未提供当前链路地址时显示网卡硬件地址，可能不同于 Wi-Fi 私有地址。")
            VStack(alignment: .leading, spacing: 4) {
                Text("Wi-Fi 名称").foregroundStyle(.secondary)
                if network.canRequestWiFiAccess {
                    Button("允许显示 Wi-Fi 名称", action: network.requestWiFiAccess)
                        .buttonStyle(.link).help("仅用于显示网络名称，拒绝不影响配对。")
                } else {
                    Text(network.wifi ?? (network.wireless ? "不可用" : "未连接")).textSelection(.enabled)
                }
            }
            detail("本机 IP", network.address ?? "未取得局域网地址")
            Text("两端请连接同一可信局域网。请勿分享二维码或校验码。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: 260, alignment: .leading)
        .multilineTextAlignment(.leading)
    }

    private func detail(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).foregroundStyle(.secondary)
            Text(value).font(.body.weight(.medium)).monospacedDigit().textSelection(.enabled)
                .lineLimit(2).truncationMode(.middle).help(value)
        }
    }

    @ViewBuilder private var countdown: some View {
        if let deadline = attempt?.deadline {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                let remaining = ContinuousClock.now.duration(to: deadline).components
                let seconds = max(0, remaining.seconds + (remaining.attoseconds > 0 ? 1 : 0))
                Text("剩余 \(seconds) 秒").font(.callout).monospacedDigit().foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var approval: some View {
        if attempt != nil {
            Label(page == .manual ? "校验码已匹配" : "已扫描", systemImage: "checkmark.circle.fill")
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

    private func connectOriginal(_ current: PhonePin) {
        guard page == .start || page == .reset, let saved, saved == current.stored else { return }
        do {
            let candidate = try current.isSimulator ? current : PhonePin(current.material, address: address)
            issue = nil
            if page == .reset {
                enroll(candidate)
            } else {
                desktop.verifyBinding(using: candidate, replacing: saved)
            }
        } catch { issue = error.localizedDescription }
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
        address = ""
        page = .loading
        registered = false
        issue = nil
        do {
            saved = try store.phonePinData()
            page = .start
            if let saved {
                network.stop()
                guard let original = try? PhonePin(stored: saved) else {
                    throw LabError("本机保存的安全机资料无效。请核对后重置绑定，重新登记原安全机。")
                }
                pin = original
            }
            address = pin?.address ?? ""
            identity = try MacIdentity.load(simulator: pin?.isSimulator == true)
            if saved == nil {
                network.start()
                if inviting { startAttempt(manual: false) }
            }
        } catch {
            if page == .loading { page = .unavailable }
            issue = error.localizedDescription
        }
    }

    private func networkChanged() {
        if let attempt, !attempt.valid(on: network) {
            cancel()
            issue = "网络或主机状态已变化，请重新配对。"
        } else if waitingForNetwork, network.address != nil {
            startAttempt(manual: page == .manual)
        }
    }

    private func startAttempt(manual: Bool) {
        guard showingInvitation, desktop.canPair, let identity else { return }
        stopAttempt()
        page = manual ? .manual : .start
        issue = nil
        guard NSApp.isActive, let local = network.address else {
            waitingForNetwork = true
            return
        }
        do {
            guard try store.phonePinData() == nil else { return refresh() }
            guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
            let session = Attempt(epoch: epoch, local: local, mac: network.mac, wifi: network.wifi)
            let id = session.id
            let deadline = session.deadline
            attempt = session
            if manual {
                session.browser.start(localAddress: local) { result in
                    guard attempt?.id == id else { return }
                    do {
                        let challenge = try result.get()
                        guard attempt?.valid(on: network) == true, desktop.canPair else { throw PhoneError.order }
                        attempt?.ticket = challenge.ticket
                        attempt?.deadline = min(deadline, challenge.ticket.deadline)
                        attempt?.challenge = challenge
                    } catch {
                        stopAttempt()
                        issue = "未能连接到唯一的安全机。请检查本地网络权限，并在同一 Wi-Fi 下重新选择「校验码登录」。"
                    }
                }
            } else {
                let ticket = try PairingTicket()
                attempt?.ticket = ticket
                try session.receiver.start(address: local, name: network.name, ticket: ticket, identity: identity,
                                           ready: { invitation in
                    guard attempt?.id == id else { return }
                    guard attempt?.valid(on: network) == true, let image = invitation.image() else {
                        stopAttempt()
                        issue = "无法生成二维码，请刷新。"
                        return
                    }
                    attempt?.image = image
                }, completion: { result in
                    guard attempt?.id == id else { return }
                    switch result {
                    case .success(let candidate): enroll(candidate)
                    case .failure(let error):
                        stopAttempt()
                        issue = error.localizedDescription
                    }
                })
            }
        } catch {
            stopAttempt()
            issue = error.localizedDescription
        }
    }

    private func submitCode() {
        guard page == .manual, let challenge = attempt?.challenge, request == nil else { return }
        guard digits.utf8.count == 8, digits.utf8.allSatisfy({ (48...57).contains($0) }) else {
            issue = "请输入手机上的 8 位数字。"
            enteringCode = true
            return
        }
        do {
            let candidate = try challenge.consume(digits)
            enroll(candidate)
        } catch {
            stopAttempt()
            issue = "校验码不匹配或已过期。请在手机取消本次绑定，再重新生成。"
        }
    }

    private func stopListening() {
        attempt?.receiver.cancel()
        attempt?.browser.cancel()
        attempt?.image = nil
        attempt?.challenge = nil
        digits = ""
        enteringCode = false
        waitingForNetwork = false
    }

    private func stopAttempt() {
        stopListening()
        attempt = nil
    }

    private func interruptEnrollment(_ reason: String) {
        cancel()
        if saved != nil { reload(inviting: false) }
        issue = "\(reason)如已在手机确认，请在「已绑定设备」核实。断开连接不会撤销登记。"
    }

    private func enroll(_ candidate: PhonePin) {
        do {
            guard NSApp.isActive, desktop.canPair, request == nil else { throw PhoneError.pairing }
            guard try store.phonePinData() == saved else { return reload(inviting: false) }
            let workspace: Data
            if let saved {
                guard page == .reset, attempt == nil else { throw PhoneError.pairing }
                try candidate.requireSameDevice(as: PhonePin(stored: saved))
                workspace = PhoneProof.manualEnrollment
            } else {
                guard showingInvitation, let attempt, attempt.valid(on: network),
                      let ticket = attempt.ticket, !candidate.isSimulator else { throw PhoneError.order }
                workspace = ticket.bytes
                stopListening()
            }
            let token = UUID()
            request = token
            code = nil
            issue = nil
            phone.connect(pin: candidate, workspace: workspace, permission: .pair, requiring: attempt?.epoch,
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
                        guard let attempt, attempt.valid(on: network), attempt.ticket?.bytes == workspace else {
                            throw PhoneError.order
                        }
                    }
                    if candidate.stored != saved { try PhonePairing.bind(candidate, replacing: saved, store: store) }
                    guard try store.phonePinData() == candidate.stored else { throw PhoneError.pairing }
                } catch {
                    reload(inviting: false)
                    issue = "\(error.localizedDescription) 请在手机「已绑定设备」核实登记状态。"
                    return
                }
                reload(inviting: false)
                guard saved == candidate.stored, pin != nil else { return }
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
