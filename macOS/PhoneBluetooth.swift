import AppKit
import CoreBluetooth
import CryptoKit
import Foundation
import Network

struct BluetoothPeer {
    let controlPort: UInt16
    let dataPort: UInt16
    let receipt: Data?
}

// GBL1 selects a transport only. The pairing code consumes the sealed receipt,
// and the two TLS endpoints still authenticate the peer and bind each request.
struct BluetoothLookup {
    enum Match: Equatable {
        case reject
        case waitForReceipt
        case matched(UInt16, Data?)
    }

    private let bytes: Data
    let pairing: Bool

    init?(material: Data?, ticket: Data?) {
        switch (material, ticket) {
        case (let pin?, nil) where pin.count == 97:
            bytes = pin
            pairing = false
        case (nil, let code?) where code.count == 32:
            bytes = code
            pairing = true
        default:
            return nil
        }
    }

    func deadline(now: ContinuousClock.Instant, milliseconds: UInt64) -> ContinuousClock.Instant? {
        guard pairing else { return now + .seconds(15) }
        // Match PairingTicket's wire checks. Never add time for clock skew.
        let expiry = bytes.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard expiry > milliseconds, expiry - milliseconds <= 65_000,
              bytes.suffix(24).contains(where: { $0 != 0 }) else { return nil }
        return now + .milliseconds(Int64(min(60_000, expiry - milliseconds)))
    }

    func match(_ value: Data) -> Match {
        guard value.count == 54 || value.count == 215, value.starts(with: "GBL1".utf8) else { return .reject }
        let psm = value.dropFirst(4).prefix(2).reduce(UInt16(0)) { ($0 << 8) | UInt16($1) }
        guard (128...255).contains(psm) else { return .reject }
        var hasher = SHA256()
        hasher.update(data: value.dropFirst(6).prefix(16))
        hasher.update(data: bytes)
        let hash = hasher.finalize()
        if pairing {
            guard value.count == 215, hash == value.dropFirst(54).prefix(32) else {
                return .waitForReceipt
            }
            return .matched(psm, Data(value.suffix(129)))
        }
        return hash == value.dropFirst(22).prefix(32) ? .matched(psm, nil) : .reject
    }
}

// CoreBluetooth normally coalesces discoveries. Remember a bounded backlog
// while other phones are being checked, and never dial the same UUID twice.
struct BluetoothCandidates<Device> {
    private var seen = Set<UUID>()
    private var waiting: [Device] = []

    mutating func add(_ device: Device, id: UUID) {
        guard seen.count < 24, seen.insert(id).inserted else { return }
        waiting.append(device)
    }

    mutating func next(active: Int) -> Device? {
        guard active < 4, !waiting.isEmpty else { return nil }
        return waiting.removeFirst()
    }
}

enum BluetoothLoopback {
    static func parameters() -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let parameters = NWParameters(tls: nil, tcp: tcp)
        parameters.requiredInterfaceType = .loopback
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        parameters.acceptLocalOnly = true
        parameters.allowLocalEndpointReuse = false
        (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        return parameters
    }

    static func accepts(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(.ipv4(let address), _) = endpoint else { return false }
        return address.rawValue == IPv4Address.loopback.rawValue
    }

    static func validPorts(_ control: UInt16, _ data: UInt16) -> Bool {
        // Keep the two fixed simulator ports out of the BLE route.
        control != data && [control, data].allSatisfy { $0 >= 1024 && $0 != 39443 && $0 != 39444 }
    }
}

// didOpen carries no request ID. Keep the head until its callback, including
// on timeout: a late channel must never be assigned to the next TLS stream.
struct BluetoothOpenQueue<Local> {
    struct Request {
        let local: Local
        let dataChannel: Bool
        let deadline: ContinuousClock.Instant
    }

    static var limit: Int { 8 }
    private var waiting: [Request] = []
    private var opening: Request?
    private var firstStream = true

    var openingDeadline: ContinuousClock.Instant? { opening?.deadline }
    var nextDeadline: ContinuousClock.Instant? {
        guard let opening else { return waiting.first?.deadline }
        return min(opening.deadline, waiting.first?.deadline ?? opening.deadline)
    }

    mutating func enqueue(_ local: Local, dataChannel: Bool, active: Int, now: ContinuousClock.Instant) -> Bool {
        guard active + waiting.count + (opening == nil ? 0 : 1) < Self.limit else { return false }
        // Only the first control connection may need the system pairing dialog.
        let seconds = firstStream && !dataChannel && active == 0 ? 25 : 4
        firstStream = false
        waiting.append(Request(local: local, dataChannel: dataChannel, deadline: now + .seconds(seconds)))
        return true
    }

    mutating func beginOpening() -> ContinuousClock.Instant? {
        guard opening == nil, !waiting.isEmpty else { return nil }
        opening = waiting.removeFirst()
        return openingDeadline
    }

    mutating func didOpen(at now: ContinuousClock.Instant) -> Request? {
        guard let opening, now < opening.deadline else { return nil }
        self.opening = nil
        return opening
    }

    mutating func expireWaiting(at now: ContinuousClock.Instant) -> [Request] {
        var expired: [Request] = []
        while let head = waiting.first, head.deadline <= now {
            expired.append(waiting.removeFirst())
        }
        return expired
    }

    mutating func drain() -> [Request] {
        defer {
            waiting.removeAll()
            opening = nil
        }
        return (opening.map { [$0] } ?? []) + waiting
    }
}

private enum BluetoothIssue: String, LocalizedError {
    case invalid = "蓝牙配对资料无效，请重新生成二维码或检查安全机绑定。"
    case busy = "已有蓝牙连接或正在查找安全机，请先结束当前连接。"
    case configuration = "本应用缺少蓝牙用途说明，无法申请蓝牙许可。请检查应用包配置。"
    case permission = "未获蓝牙许可。请在「系统设置 → 隐私与安全性 → 蓝牙」允许本应用使用蓝牙。"
    case restricted = "系统策略限制了蓝牙访问，请检查这台 Mac 的访问限制。"
    case unsupported = "这台 Mac 不支持所需的低功耗蓝牙功能。"
    case power = "蓝牙已关闭，请打开 Mac 和安全机的蓝牙后重试。"
    case unavailable = "系统蓝牙服务不可用，连接已停止。请检查蓝牙后重试。"
    case missing = "未找到匹配的安全机。请解锁原手机，开启蓝牙连接并靠近 Mac。"
    case expired = "蓝牙扫码已过期，请在 Mac 生成新二维码并用安全机扫描。"
    case disconnected = "安全机蓝牙已断开，验证已停止。请解锁安全机后重新连接。"
    case channel = "无法建立加密蓝牙通道。如系统提示配对，请核对两端设备和配对码，确认后重试。"
    case listener = "无法保持本机蓝牙回环连接，验证已停止。请重新连接。"

    var errorDescription: String? { rawValue }
}

@MainActor
final class PhoneBluetooth {
    static let shared = PhoneBluetooth()
    var onDisconnect: (() -> Void)?
    private(set) var disconnectReason: String?
    var isRequestingPermission: Bool { radio?.isRequestingPermission == true }

    private var radio: BluetoothRadio?
    private init() {}

    func prepare(material: Data?, ticket: Data?, completion: @escaping (Result<BluetoothPeer, Error>) -> Void) {
        guard radio == nil else { return completion(.failure(BluetoothIssue.busy)) }
        guard let lookup = BluetoothLookup(material: material, ticket: ticket) else {
            return completion(.failure(BluetoothIssue.invalid))
        }
        let milliseconds = UInt64(Date().timeIntervalSince1970 * 1_000)
        guard let deadline = lookup.deadline(now: .now, milliseconds: milliseconds) else {
            return completion(.failure(BluetoothIssue.expired))
        }
        let current = BluetoothRadio(owner: self, lookup: lookup, deadline: deadline, completion: completion)
        disconnectReason = nil
        radio = current
        current.start()
    }

    func stop() {
        let old = radio
        radio = nil
        old?.close()
    }

    fileprivate func failed(_ current: BluetoothRadio, _ issue: BluetoothIssue) {
        guard current === radio else { return }
        let pending = current.completion
        stop()
        // Teardown must finish before either callback can start another attempt.
        if let pending {
            pending(.failure(issue))
        } else {
            disconnectReason = issue.rawValue
            onDisconnect?()
        }
    }
}

// A fresh delegate per attempt isolates late system callbacks, even when the
// user selects the same peripheral again. Both frameworks use the main queue.
@MainActor
private final class BluetoothRadio: NSObject, @preconcurrency CBCentralManagerDelegate, @preconcurrency CBPeripheralDelegate {
    private static let service = CBUUID(string: "C767B678-10C3-4F95-85EF-1A806159B581")
    private static let characteristic = CBUUID(string: "C767B678-10C3-4F95-85EF-1A806159B582")
    private unowned let owner: PhoneBluetooth
    private var lookup: BluetoothLookup?
    private let deadline: ContinuousClock.Instant
    private let pairing: Bool
    private(set) var completion: ((Result<BluetoothPeer, Error>) -> Void)?
    private(set) var isRequestingPermission = false
    private var central: CBCentralManager?
    private var scanning = false
    private var watchdog: Task<Void, Never>?

    private final class Probe {
        enum Step {
            case connecting, services, characteristics(CBService), reading(CBCharacteristic), waiting(CBCharacteristic)
        }
        let peripheral: CBPeripheral
        var step = Step.connecting
        var wake = ContinuousClock.now + .seconds(6)

        init(_ peripheral: CBPeripheral) { self.peripheral = peripheral }
    }

    private var probes: [UUID: Probe] = [:]
    private var candidates = BluetoothCandidates<CBPeripheral>()
    private var selected: CBPeripheral?
    private var psm: UInt16 = 0
    private var receipt: Data?
    private var controlListener: NWListener?
    private var dataListener: NWListener?
    private var queue = BluetoothOpenQueue<NWConnection>()
    private var pipe: PhoneBLEPipe?

    init(owner: PhoneBluetooth, lookup: BluetoothLookup, deadline: ContinuousClock.Instant,
         completion: @escaping (Result<BluetoothPeer, Error>) -> Void) {
        self.owner = owner
        self.lookup = lookup
        self.pairing = lookup.pairing
        self.deadline = deadline
        self.completion = completion
    }

    func start() {
        guard let usage = Bundle.main.object(forInfoDictionaryKey: "NSBluetoothAlwaysUsageDescription") as? String,
              !usage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return fail(.configuration) }
        switch CBManager.authorization {
        case .restricted: return fail(.restricted)
        case .denied: return fail(.permission)
        case .notDetermined: isRequestingPermission = true
        case .allowedAlways: break
        @unknown default: return fail(.permission)
        }
        NotificationCenter.default.addObserver(self, selector: #selector(becameActive),
                                               name: NSApplication.didBecomeActiveNotification, object: nil)
        schedule(deadline)
        central = CBCentralManager(delegate: self, queue: .main,
                                   options: [CBCentralManagerOptionShowPowerAlertKey: false])
    }

    private func fail(_ issue: BluetoothIssue) { owner.failed(self, issue) }

    private func schedule(_ instant: ContinuousClock.Instant) {
        watchdog?.cancel()
        watchdog = Task { [weak self] in
            do { try await ContinuousClock().sleep(until: instant) } catch { return }
            guard !Task.isCancelled, let self else { return }
            if self.completion != nil { self.checkProbes() }
            else { self.openNext() }
        }
    }

    private func inTime() -> Bool {
        guard ContinuousClock.now < deadline else {
            fail(isRequestingPermission ? .permission : (pairing ? .expired : .missing))
            return false
        }
        return true
    }

    @objc private func becameActive() {
        guard let central, completion != nil, inTime() else { return }
        centralManagerDidUpdateState(central)
        publishIfReady()
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central === self.central else { return }
        switch CBManager.authorization {
        case .notDetermined where isRequestingPermission: return
        case .allowedAlways: isRequestingPermission = false
        case .restricted: return fail(.restricted)
        default: return fail(.permission)
        }
        switch central.state {
        case .unknown where !scanning && selected == nil: return
        case .poweredOff: return fail(.power)
        case .unsupported: return fail(.unsupported)
        case .unauthorized: return fail(.permission)
        case .poweredOn:
            guard lookup != nil, !scanning, inTime() else { return }
            scanning = true
            central.scanForPeripherals(withServices: [Self.service], options: nil)
        default: fail(.unavailable)
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard central === self.central, scanning, lookup != nil else { return }
        candidates.add(peripheral, id: peripheral.identifier)
        connectNext()
    }

    private func connectNext() {
        guard scanning, lookup != nil, let central, central.state == .poweredOn,
              let peripheral = candidates.next(active: probes.count), inTime() else { return }
        let probe = Probe(peripheral)
        probes[peripheral.identifier] = probe
        peripheral.delegate = self
        central.connect(peripheral, options: [CBConnectPeripheralOptionEnableAutoReconnect: false])
        scheduleNextCheck()
    }

    private func probe(for peripheral: CBPeripheral) -> Probe? {
        guard let probe = probes[peripheral.identifier], probe.peripheral === peripheral else { return nil }
        return probe
    }

    private func discard(_ probe: Probe, disconnected: Bool = false) {
        let peripheral = probe.peripheral
        probes.removeValue(forKey: peripheral.identifier)
        peripheral.delegate = nil
        if !disconnected, let central, central.state == .poweredOn {
            central.cancelPeripheralConnection(peripheral)
        }
        connectNext()
    }

    private func scheduleNextCheck() {
        schedule(probes.values.reduce(deadline) { min($0, $1.wake) })
    }

    private func checkProbes() {
        guard inTime() else { return }
        for probe in probes.values where probe.wake <= .now {
            guard case .waiting(let characteristic) = probe.step, probe.peripheral.state == .connected else {
                discard(probe)
                continue
            }
            probe.step = .reading(characteristic)
            probe.wake = .now + .seconds(3)
            probe.peripheral.readValue(for: characteristic)
        }
        scheduleNextCheck()
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard central === self.central, let probe = probe(for: peripheral), case .connecting = probe.step,
              inTime() else { return }
        probe.step = .services
        peripheral.discoverServices([Self.service])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        guard central === self.central, let probe = probe(for: peripheral) else { return }
        discard(probe, disconnected: true)
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral,
                        timestamp: CFAbsoluteTime, isReconnecting: Bool, error: Error?) {
        centralManager(central, didDisconnectPeripheral: peripheral, error: error)
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        guard central === self.central else { return }
        if peripheral === selected { return fail(queue.openingDeadline == nil ? .disconnected : .channel) }
        if let probe = probe(for: peripheral) { discard(probe, disconnected: true) }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let probe = probe(for: peripheral), case .services = probe.step, inTime() else { return }
        guard error == nil, let services = peripheral.services?.filter({ $0.uuid == Self.service }),
              services.count == 1, let service = services.first else { return discard(probe) }
        probe.step = .characteristics(service)
        peripheral.discoverCharacteristics([Self.characteristic], for: service)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard let probe = probe(for: peripheral), case .characteristics(let expected) = probe.step,
              service === expected, inTime() else { return }
        guard error == nil, let values = service.characteristics?.filter({ $0.uuid == Self.characteristic }),
              values.count == 1, let value = values.first, value.properties == [.read] else { return discard(probe) }
        probe.step = .reading(value)
        peripheral.readValue(for: value)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let lookup, let probe = probe(for: peripheral), case .reading(let expected) = probe.step,
              characteristic === expected, inTime() else { return }
        guard error == nil, let value = characteristic.value else { return discard(probe) }
        switch lookup.match(value) {
        case .reject:
            discard(probe)
        case .waitForReceipt:
            probe.step = .waiting(characteristic)
            probe.wake = .now + .seconds(1)
            scheduleNextCheck()
        case .matched(let psm, let receipt):
            self.lookup = nil
            scanning = false
            central?.stopScan()
            selected = peripheral
            self.psm = psm
            self.receipt = receipt
            probes.removeValue(forKey: peripheral.identifier)
            for other in probes.values { discard(other) }
            candidates = BluetoothCandidates()
            schedule(deadline)
            startListeners()
        }
    }

    private func startListeners() {
        do {
            controlListener = try makeListener(dataChannel: false)
            dataListener = try makeListener(dataChannel: true)
            controlListener?.start(queue: .main)
            dataListener?.start(queue: .main)
        } catch {
            fail(.listener)
        }
    }

    private func makeListener(dataChannel: Bool) throws -> NWListener {
        let listener = try NWListener(using: BluetoothLoopback.parameters())
        listener.stateUpdateHandler = { [weak self] state in
            MainActor.assumeIsolated {
                guard let self, self.central != nil else { return }
                switch state {
                case .setup: break
                case .ready: self.publishIfReady()
                case .waiting, .failed, .cancelled: self.fail(.listener)
                @unknown default: self.fail(.listener)
                }
            }
        }
        // Limit outstanding deliveries to the main queue as well as live pipes.
        listener.newConnectionLimit = 1
        listener.newConnectionHandler = { [weak self, weak listener] local in
            MainActor.assumeIsolated {
                guard let self, self.central != nil, let listener else { return local.cancel() }
                listener.newConnectionLimit = 1
                guard self.completion == nil, BluetoothLoopback.accepts(local.endpoint), self.connected()
                else { return local.cancel() }
                if let pipe = self.pipe { return pipe.attach(local, dataChannel: dataChannel) }
                guard self.queue.enqueue(local, dataChannel: dataChannel, active: 0, now: .now)
                else { return local.cancel() }
                self.openNext()
            }
        }
        return listener
    }

    private func connected() -> Bool {
        guard CBManager.authorization == .allowedAlways else {
            fail(.permission)
            return false
        }
        guard central?.state == .poweredOn, selected?.state == .connected else {
            fail(.disconnected)
            return false
        }
        return true
    }

    private func publishIfReady() {
        // A system permission panel can temporarily deactivate an ad-hoc app.
        // Only deliver a peer in the foreground, under the original deadline.
        guard let completion, let controlListener, let dataListener,
              controlListener.state == .ready, dataListener.state == .ready,
              NSApp?.isActive == true, inTime(), connected() else { return }
        guard let control = controlListener.port?.rawValue, let data = dataListener.port?.rawValue,
              BluetoothLoopback.validPorts(control, data) else { return fail(.listener) }
        let peer = BluetoothPeer(controlPort: control, dataPort: data, receipt: receipt)
        self.completion = nil
        receipt = nil
        watchdog?.cancel()
        watchdog = nil
        NotificationCenter.default.removeObserver(self)
        completion(.success(peer))
    }

    private func openNext() {
        guard pipe == nil else { return }
        let now = ContinuousClock.now
        if let deadline = queue.openingDeadline, now >= deadline { return fail(.channel) }
        for expired in queue.expireWaiting(at: now) { expired.local.cancel() }
        let start = queue.beginOpening() != nil
        if let deadline = queue.nextDeadline { schedule(deadline) }
        guard start, connected() else { return }
        // The central API only accepts a PSM. The Android peripheral must
        // publish it with listenUsingL2capChannel() to require LE encryption.
        selected?.openL2CAPChannel(psm)
    }

    func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        guard peripheral === selected, completion == nil, error == nil, let channel,
              channel.peer?.identifier == peripheral.identifier, channel.psm == psm,
              channel.inputStream != nil, channel.outputStream != nil,
              connected(), let request = queue.didOpen(at: .now) else {
            channel?.inputStream?.close()
            channel?.outputStream?.close()
            if peripheral === selected { fail(.channel) }
            return
        }
        watchdog?.cancel()
        watchdog = nil
        let pipe = PhoneBLEPipe(channel: channel) { [weak self] in
            guard let self, self.pipe != nil else { return }
            self.fail(.disconnected)
        }
        self.pipe = pipe
        pipe.start()
        pipe.attach(request.local, dataChannel: request.dataChannel)
        for expired in queue.expireWaiting(at: .now) { expired.local.cancel() }
        for pending in queue.drain() { pipe.attach(pending.local, dataChannel: pending.dataChannel) }
    }

    func close() {
        NotificationCenter.default.removeObserver(self)
        watchdog?.cancel()
        watchdog = nil
        completion = nil
        receipt = nil
        lookup = nil
        controlListener?.cancel()
        dataListener?.cancel()
        controlListener = nil
        dataListener = nil
        for request in queue.drain() { request.local.cancel() }
        let active = pipe
        pipe = nil
        active?.close()
        central?.delegate = nil
        if let central, central.state == .poweredOn, scanning { central.stopScan() }
        for probe in probes.values { discard(probe) }
        selected?.delegate = nil
        if let central, central.state == .poweredOn, let selected {
            central.cancelPeripheralConnection(selected)
        }
        selected = nil
        central = nil
    }
}
